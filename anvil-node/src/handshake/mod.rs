//! The handshake state machine: drive one P2P v1 handshake over one socket.
//!
//! Outbound messages are exactly: our `version`, our `verack`, and `pong`
//! replies to pings. Nothing else is ever sent, and the socket closes when
//! the caller drops it.

pub mod wire;

use crate::clock::Clock;
use crate::error::{Phase, ProbeError, ProtocolViolation};
use crate::report::{PeerInfo, SessionReport};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use wire::Command;

/// Handshake read-loop cap: a legitimate peer finishes the handshake in a
/// handful of frames; more means a flood and the probe stops reading.
const MAX_HANDSHAKE_FRAMES: usize = 64;

/// Post-handshake drain window: `wtxidrelay`/`sendaddrv2`/`ping` follow the
/// peer's verack within milliseconds, so a short grace window suffices.
const DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Post-handshake drain frame cap.
const DRAIN_MAX_FRAMES: usize = 16;

/// Everything [`run`] needs besides the socket and the peer address. The
/// clock flows in so tests can control every read (the clock seam's
/// hermetic-testing contract).
pub struct HandshakeParams<'a> {
    /// The clock seam used for every deadline read.
    pub clock: &'a dyn Clock,
    /// Network magic of the requested chain profile.
    pub magic: [u8; 4],
    /// Shared probe deadline: every read and write is bounded by it.
    pub deadline: Instant,
    /// Latency of the successful TCP connect, reported through unchanged.
    pub connect_latency: Duration,
    /// Wall clock for our version message (Unix seconds).
    pub timestamp: u64,
    /// OS-entropy nonce for our version message.
    pub nonce: u64,
}

/// Drive the handshake: send our `version`, wait for the peer's `version`,
/// answer with our `verack`, wait for the peer's `verack`, then drain
/// briefly for optional post-handshake messages.
pub fn run(
    stream: &mut TcpStream,
    peer: SocketAddr,
    params: &HandshakeParams,
) -> Result<SessionReport, ProbeError> {
    let mut observed = Observed::default();
    write_all(
        stream,
        &wire::version_frame(params.magic, params.timestamp, params.nonce, peer),
        params.deadline,
        Phase::SendVersion,
        params.clock,
    )?;

    let mut state = State::AwaitingPeerVersion;
    for _ in 0..MAX_HANDSHAKE_FRAMES {
        // The read's phase follows the state, so a stall names where it died.
        let read_phase = match &state {
            State::AwaitingPeerVersion => Phase::AwaitPeerVersion,
            State::AwaitingVerack(_) => Phase::AwaitVerack,
        };
        let frame = read_frame(
            stream,
            params.magic,
            params.deadline,
            read_phase,
            params.clock,
        )?;
        match frame.command {
            Command::Version => match state {
                State::AwaitingPeerVersion => {
                    let fields = wire::parse_version(&frame.payload)?;
                    write_all(
                        stream,
                        &wire::verack_frame(params.magic),
                        params.deadline,
                        Phase::SendVerack,
                        params.clock,
                    )?;
                    state = State::AwaitingVerack(fields);
                }
                State::AwaitingVerack(_) => {
                    return Err(ProbeError::Protocol(ProtocolViolation::DuplicateVersion));
                }
            },
            Command::Verack => match state {
                State::AwaitingPeerVersion => {
                    return Err(ProbeError::Protocol(ProtocolViolation::VerackBeforeVersion));
                }
                State::AwaitingVerack(peer_info) => {
                    return drain(stream, params, peer_info, observed);
                }
            },
            Command::WtxidRelay => observed.wtxidrelay = true,
            Command::SendAddrV2 => observed.sendaddrv2 = true,
            Command::Ping => {
                let nonce = wire::ping_nonce(&frame.payload)?;
                observed.ping_received = true;
                write_all(
                    stream,
                    &wire::pong_frame(params.magic, nonce),
                    params.deadline,
                    Phase::SendPong,
                    params.clock,
                )?;
            }
            // A pong to a ping we did not send, or any other command name:
            // read (bounded), then skipped. Nothing pre-handshake interprets
            // these payloads.
            Command::Pong | Command::Unrecognized(_) => {}
        }
    }
    Err(ProbeError::Protocol(ProtocolViolation::FrameFlood {
        max: MAX_HANDSHAKE_FRAMES,
    }))
}

/// Handshake progress; `AwaitingVerack` carries the parsed peer info, which
/// makes "verack without version" unrepresentable.
enum State {
    AwaitingPeerVersion,
    AwaitingVerack(PeerInfo),
}

/// Messages observed during the handshake and drain. Any combination of the
/// three is a legal observation (the peer may send any subset), so this is
/// a plain record, not a state machine.
#[derive(Default)]
struct Observed {
    wtxidrelay: bool,
    sendaddrv2: bool,
    ping_received: bool,
}

/// Read optional post-handshake messages for a short grace window: record
/// `wtxidrelay`/`sendaddrv2`, answer pings, skip everything else. The drain
/// ends on deadline, peer hangup, or the frame cap; a malformed frame still
/// fails the probe (a peer sending garbage is evidence, not noise).
fn drain(
    stream: &mut TcpStream,
    params: &HandshakeParams,
    peer_info: PeerInfo,
    mut observed: Observed,
) -> Result<SessionReport, ProbeError> {
    let grace_end = params.clock.monotonic_now().checked_add(DRAIN_GRACE);
    let deadline = match grace_end {
        Some(grace_end) => params.deadline.min(grace_end),
        None => params.deadline,
    };
    for _ in 0..DRAIN_MAX_FRAMES {
        match read_frame(stream, params.magic, deadline, Phase::Drain, params.clock) {
            Ok(frame) => match frame.command {
                Command::Ping => {
                    let nonce = wire::ping_nonce(&frame.payload)?;
                    observed.ping_received = true;
                    write_all(
                        stream,
                        &wire::pong_frame(params.magic, nonce),
                        deadline,
                        Phase::SendPong,
                        params.clock,
                    )?;
                }
                Command::WtxidRelay => observed.wtxidrelay = true,
                Command::SendAddrV2 => observed.sendaddrv2 = true,
                // Anything else post-handshake (sendcmpct, sendheaders, a
                // repeat, an unknown name) is outside the probe's contract:
                // read, bounded, skipped.
                Command::Version | Command::Verack | Command::Pong | Command::Unrecognized(_) => {}
            },
            // Grace over or peer hung up: both end the drain normally.
            Err(ProbeError::Timeout { phase: _ }) | Err(ProbeError::PeerClosed) => break,
            Err(why) => return Err(why),
        }
    }
    Ok(SessionReport {
        connect_latency: params.connect_latency,
        peer: peer_info,
        wtxidrelay: observed.wtxidrelay,
        sendaddrv2: observed.sendaddrv2,
        ping_received: observed.ping_received,
    })
}

/// Read one frame: bounded header parse against the profile magic, bounded
/// payload read, checksum verification. The length cap is checked before
/// the payload is allocated.
fn read_frame(
    stream: &mut TcpStream,
    magic: [u8; 4],
    deadline: Instant,
    phase: Phase,
    clock: &dyn Clock,
) -> Result<wire::Frame, ProbeError> {
    let mut header_bytes = [0u8; wire::HEADER_LEN];
    read_exact(stream, &mut header_bytes, deadline, phase, clock)?;
    let header = wire::parse_header(&header_bytes, magic)?;
    let mut payload = vec![
        0u8;
        usize::try_from(header.payload_len)
            .expect("u32 always fits usize on supported platforms")
    ];
    read_exact(stream, &mut payload, deadline, phase, clock)?;
    wire::verify_checksum(&header, &payload)?;
    Ok(wire::Frame {
        command: header.command,
        payload,
    })
}

/// Write a full buffer within the deadline.
fn write_all(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
    phase: Phase,
    clock: &dyn Clock,
) -> Result<(), ProbeError> {
    stream
        .set_write_timeout(Some(remaining(deadline, phase, clock)?))
        .map_err(|source| ProbeError::Io { phase, source })?;
    stream
        .write_all(bytes)
        .map_err(|source| map_io(phase, source))
}

/// Read exactly `buf.len()` bytes within the deadline.
fn read_exact(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    phase: Phase,
    clock: &dyn Clock,
) -> Result<(), ProbeError> {
    stream
        .set_read_timeout(Some(remaining(deadline, phase, clock)?))
        .map_err(|source| ProbeError::Io { phase, source })?;
    stream
        .read_exact(buf)
        .map_err(|source| map_io(phase, source))
}

/// Time left before the probe deadline.
fn remaining(deadline: Instant, phase: Phase, clock: &dyn Clock) -> Result<Duration, ProbeError> {
    deadline
        .checked_duration_since(clock.monotonic_now())
        .ok_or(ProbeError::Timeout { phase })
}

/// Classify a socket error: timeout kinds are the probe's own deadline
/// expiring, EOF is a peer hangup, anything else is the OS I/O error it is.
/// The last arm absorbs the rest of std's open-ended, non-exhaustive
/// ErrorKind set (other OS-level failures) into `Io`.
fn map_io(phase: Phase, source: std::io::Error) -> ProbeError {
    match source.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => ProbeError::Timeout { phase },
        ErrorKind::UnexpectedEof => ProbeError::PeerClosed,
        _ => ProbeError::Io { phase, source },
    }
}
