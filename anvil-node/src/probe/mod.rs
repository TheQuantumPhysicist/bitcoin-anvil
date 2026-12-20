//! Public entry point: dial one node, run one handshake, report the facts.

use crate::clock::{Clock as _, RealClock};
use crate::error::{Phase, ProbeError, UnreachableCause};
use crate::handshake::{self, HandshakeParams};
use crate::report::{ProbeOutcome, ProbeReport};
use anvil_chain::ChainProfile;
use randomness::distributions::Distribution as _;
use randomness::distributions::StandardUniform;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Probe one node: resolve `host:port`, open one TCP connection, run the P2P
/// protocol v1 handshake, and report the facts.
///
/// - An unreachable node is a normal [`ProbeOutcome::Unreachable`] verdict,
///   not an error; a connected node that misbehaves is a [`ProbeError`].
/// - `timeout` is one shared budget: the connect attempt and every read and
///   write are bounded by a deadline counted from this call. Name resolution
///   happens first and is NOT bounded by it (std name resolution has no
///   timeout); pass an IP literal to keep the budget exact.
/// - The probe connects wherever the user points it; dialing is explicit
///   user action by contract.
pub fn probe(
    host: &str,
    port: u16,
    profile: ChainProfile,
    timeout: Duration,
) -> Result<ProbeReport, ProbeError> {
    let clock = RealClock;
    let magic = profile.params().network_magic.to_bytes();
    let deadline = clock
        .monotonic_now()
        .checked_add(timeout)
        .ok_or(ProbeError::Timeout {
            phase: Phase::Setup,
        })?;
    // OS-entropy nonce, exactly as the protocol demands (connection-collision
    // detection); the sanctioned RNG seam keeps entropy use auditable.
    let mut rng = randomness::make_true_rng();
    let nonce: u64 = StandardUniform.sample(&mut rng);
    let timestamp = clock
        .unix_seconds()
        .ok_or(ProbeError::SystemClockBeforeEpoch)?;

    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(resolved) => resolved.collect(),
        Err(_) => {
            return Ok(unreachable(
                host,
                port,
                magic,
                UnreachableCause::HostUnresolved,
            ));
        }
    };
    if addrs.is_empty() {
        return Ok(unreachable(
            host,
            port,
            magic,
            UnreachableCause::HostUnresolved,
        ));
    }
    let mut cause: Option<UnreachableCause> = None;
    for addr in addrs {
        match connect(&addr, deadline, &clock) {
            Ok((stream, connect_latency)) => {
                let mut stream = stream;
                let params = HandshakeParams {
                    clock: &clock,
                    magic,
                    deadline,
                    connect_latency,
                    timestamp,
                    nonce,
                };
                let outcome = handshake::run(&mut stream, addr, &params)?;
                return Ok(ProbeReport {
                    host: host.to_owned(),
                    port,
                    magic,
                    outcome: ProbeOutcome::Handshaked(outcome),
                });
            }
            Err(why) => cause = Some(why),
        }
    }
    Ok(unreachable(
        host,
        port,
        magic,
        cause.expect("at least one address was attempted, and each attempt sets the cause"),
    ))
}

/// The unreachable verdict report.
fn unreachable(host: &str, port: u16, magic: [u8; 4], cause: UnreachableCause) -> ProbeReport {
    ProbeReport {
        host: host.to_owned(),
        port,
        magic,
        outcome: ProbeOutcome::Unreachable(cause),
    }
}

/// One connect attempt within the deadline; latency is the monotonic
/// connect duration.
fn connect(
    addr: &SocketAddr,
    deadline: Instant,
    clock: &RealClock,
) -> Result<(TcpStream, Duration), UnreachableCause> {
    let remaining = deadline
        .checked_duration_since(clock.monotonic_now())
        .ok_or(UnreachableCause::TimedOut)?;
    let started = clock.monotonic_now();
    let stream =
        TcpStream::connect_timeout(addr, remaining).map_err(|error| match error.kind() {
            ErrorKind::TimedOut => UnreachableCause::TimedOut,
            // ErrorKind is open-ended; every other OS connect failure (refused,
            // network unreachable, ...) keeps its original error.
            _ => UnreachableCause::Io(error),
        })?;
    Ok((stream, clock.monotonic_now().duration_since(started)))
}

#[cfg(test)]
mod tests;
