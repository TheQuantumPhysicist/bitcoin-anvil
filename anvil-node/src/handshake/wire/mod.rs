//! P2P protocol v1 wire encoding for the handshake message subset.
//!
//! - Pure byte encode/decode; socket I/O and deadlines live in the parent
//!   handshake module.
//! - Parsing is strict and bounded: declared lengths are checked against the
//!   cap before any allocation, checksums are verified, compact sizes must
//!   be canonical, and every malformed shape is a typed error. Peer bytes
//!   are data only; nothing here evaluates or interprets beyond the field
//!   table.

use crate::report::PeerInfo;
use anvil_core::{Cursor, RawError, write_varint};
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::sha256d;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

/// Protocol version announced and required for the v1 handshake (70016, the
/// first version with `wtxidrelay`; Bitcoin Wiki protocol documentation).
const PROTOCOL_VERSION: i32 = 70016;

/// User agent announcing this tool, in Core's slash-delimited convention.
const USER_AGENT: &str = concat!("/anvil-node:", env!("CARGO_PKG_VERSION"), "/");

/// Services this tool announces: none; the probe serves and requests nothing.
const OUR_SERVICES: u64 = 0;

/// Start height we claim: zero; the probe reads, it never syncs.
const OUR_START_HEIGHT: i32 = 0;

/// Relay flag we send: false, so the peer never pushes transaction
/// announcements at us (BIP 37).
const OUR_RELAY: bool = false;

/// Maximum payload length accepted: Bitcoin Core's MAX_PROTOCOL_MESSAGE_LENGTH
/// (4 * 1000 * 1000). Checked before any allocation.
pub const MAX_PAYLOAD: u32 = 4_000_000;

/// Fixed header size: magic + command + length + checksum.
pub const HEADER_LEN: usize = 24;

const MAGIC_LEN: usize = 4;
const COMMAND_LEN: usize = 12;
const CHECKSUM_LEN: usize = 4;

/// Bitcoin Core's MAX_SUBVERSION_LENGTH cap on the user agent string.
const MAX_USER_AGENT: usize = 256;

/// The wire command names: the single home for the names, used by both the
/// decoder and the frame builders.
const CMD_VERSION: &str = "version";
const CMD_VERACK: &str = "verack";
const CMD_WTXIDRELAY: &str = "wtxidrelay";
const CMD_SENDADDRV2: &str = "sendaddrv2";
const CMD_PING: &str = "ping";
const CMD_PONG: &str = "pong";

/// A parsed command name from a message header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version,
    Verack,
    WtxidRelay,
    SendAddrV2,
    Ping,
    Pong,
    /// Absorbs any other NUL-padded graphic-ASCII name a peer may legally
    /// send: such frames are read (bounded) and skipped, and no handshake
    /// logic ever interprets their payloads.
    Unrecognized(String),
}

impl Command {
    /// Decode a header's 12-byte command field: graphic ASCII, NUL-padded.
    /// An empty name, bad padding, or any non-graphic byte is malformed.
    pub fn from_wire(bytes: &[u8; COMMAND_LEN]) -> Result<Self, Error> {
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(COMMAND_LEN);
        let (name, padding) = bytes.split_at(end);
        if name.is_empty()
            || !padding.iter().all(|byte| *byte == 0)
            || !name.iter().all(u8::is_ascii_graphic)
        {
            return Err(Error::BadCommandName { bytes: *bytes });
        }
        // Every byte in play is ASCII graphic, so UTF-8 decoding cannot fail.
        let name = std::str::from_utf8(name).expect("ASCII graphic bytes are always valid UTF-8");
        Ok(match name {
            CMD_VERSION => Self::Version,
            CMD_VERACK => Self::Verack,
            CMD_WTXIDRELAY => Self::WtxidRelay,
            CMD_SENDADDRV2 => Self::SendAddrV2,
            CMD_PING => Self::Ping,
            CMD_PONG => Self::Pong,
            other => Self::Unrecognized(other.to_owned()),
        })
    }
}

/// One parsed frame: the command and its full payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub command: Command,
    pub payload: Vec<u8>,
}

/// A parsed message header; the checksum is verified against the payload
/// separately by [`verify_checksum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub command: Command,
    pub payload_len: u32,
    pub checksum: [u8; CHECKSUM_LEN],
}

/// Wire parse failures, all typed. `Raw` wraps the shared raw-byte cursor
/// errors (too short, varint too large) from anvil-core.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// The header's magic did not match the requested chain profile.
    #[error("message magic mismatch: expected {expected:02x?}, got {found:02x?}")]
    MagicMismatch {
        /// Magic bytes of the requested profile.
        expected: [u8; MAGIC_LEN],
        /// Magic bytes the peer actually sent.
        found: [u8; MAGIC_LEN],
    },
    /// The command field was not a NUL-padded graphic-ASCII name.
    #[error("message command field is not a NUL-padded graphic-ASCII name: {bytes:02x?}")]
    BadCommandName {
        /// The rejected 12 command bytes.
        bytes: [u8; COMMAND_LEN],
    },
    /// The declared payload length exceeds the cap (checked before allocation).
    #[error("declared payload length {declared} exceeds the {cap} byte cap")]
    PayloadTooLong {
        /// The length the peer declared.
        declared: u32,
        /// The maximum accepted length.
        cap: u32,
    },
    /// The payload's double-SHA256 prefix did not match the header checksum.
    #[error("payload checksum mismatch: expected {expected:02x?}, got {found:02x?}")]
    ChecksumMismatch {
        /// Checksum the peer declared in the header.
        expected: [u8; CHECKSUM_LEN],
        /// Checksum the payload actually hashes to.
        found: [u8; CHECKSUM_LEN],
    },
    /// The payload ended early (or a varint value cannot fit `usize`).
    #[error("payload parse failed: {0}")]
    Raw(#[from] RawError),
    /// A compact size was encoded in a longer form than its value needs.
    #[error("noncanonical compact size encoding for value {value}")]
    NoncanonicalCompactSize {
        /// The value the noncanonical encoding carried.
        value: u64,
    },
    /// The user agent exceeded Core's subversion cap.
    #[error("user agent of {len} bytes exceeds the {cap} byte cap")]
    UserAgentTooLong {
        /// The declared user agent length.
        len: usize,
        /// The maximum accepted length.
        cap: usize,
    },
    /// The user agent was not valid UTF-8.
    #[error("user agent is not valid UTF-8")]
    UserAgentNotUtf8,
    /// The optional relay flag byte was neither 0 nor 1.
    #[error("relay flag byte is neither 0 nor 1: {0}")]
    InvalidRelayFlag(u8),
    /// The payload carried bytes beyond the last field of its message.
    #[error("payload carries {extra} trailing byte(s) after the last field")]
    PayloadTrailing {
        /// How many bytes follow the last field.
        extra: usize,
    },
}

/// Parse a 24-byte header against the expected profile magic.
pub fn parse_header(
    bytes: &[u8; HEADER_LEN],
    expected_magic: [u8; MAGIC_LEN],
) -> Result<Header, Error> {
    let mut cursor = Cursor::new(bytes);
    let found_magic = cursor.read_array::<MAGIC_LEN>()?;
    if found_magic != expected_magic {
        return Err(Error::MagicMismatch {
            expected: expected_magic,
            found: found_magic,
        });
    }
    let command_bytes = cursor.read_array::<COMMAND_LEN>()?;
    let command = Command::from_wire(&command_bytes)?;
    let payload_len = u32::from_le_bytes(cursor.read_array::<4>()?);
    if payload_len > MAX_PAYLOAD {
        return Err(Error::PayloadTooLong {
            declared: payload_len,
            cap: MAX_PAYLOAD,
        });
    }
    let checksum = cursor.read_array::<CHECKSUM_LEN>()?;
    Ok(Header {
        command,
        payload_len,
        checksum,
    })
}

/// First four bytes of the payload's double-SHA256 (the Bitcoin Wiki message
/// header spec); pinned against an independently computed vector in tests.
pub fn checksum(payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = sha256d::Hash::hash(payload).to_byte_array();
    // The digest is exactly 32 bytes, so the four-byte prefix always exists.
    <[u8; CHECKSUM_LEN]>::try_from(&digest[..CHECKSUM_LEN])
        .expect("sha256d digest is always 32 bytes")
}

/// Verify a header's checksum against the received payload.
pub fn verify_checksum(header: &Header, payload: &[u8]) -> Result<(), Error> {
    let found = checksum(payload);
    if found != header.checksum {
        return Err(Error::ChecksumMismatch {
            expected: header.checksum,
            found,
        });
    }
    Ok(())
}

/// A ping payload is exactly the 8-byte nonce to echo in `pong`.
pub fn ping_nonce(payload: &[u8]) -> Result<[u8; 8], Error> {
    let mut cursor = Cursor::new(payload);
    let nonce = cursor.read_array::<8>()?;
    let extra = cursor.remaining();
    if extra != 0 {
        return Err(Error::PayloadTrailing { extra });
    }
    Ok(nonce)
}

/// Parse the peer's `version` payload into the report-facing fields.
/// Fixed-width fields the probe does not report (timestamp, addresses,
/// nonce) are consumed but never interpreted.
pub fn parse_version(payload: &[u8]) -> Result<PeerInfo, Error> {
    let mut cursor = Cursor::new(payload);
    let protocol_version = i32::from_le_bytes(cursor.read_array::<4>()?);
    let services = u64::from_le_bytes(cursor.read_array::<8>()?);
    let _timestamp = cursor.read_array::<8>()?;
    let _addr_recv = cursor.read_array::<26>()?;
    let _addr_from = cursor.read_array::<26>()?;
    let _nonce = cursor.read_array::<8>()?;

    let compact = cursor.read_varint()?;
    if !compact.canonical {
        return Err(Error::NoncanonicalCompactSize {
            value: compact.value,
        });
    }
    let user_agent_len = usize::try_from(compact.value).map_err(|_| {
        Error::Raw(RawError::VarIntTooLarge {
            offset: compact.offset,
            value: compact.value,
        })
    })?;
    if user_agent_len > MAX_USER_AGENT {
        return Err(Error::UserAgentTooLong {
            len: user_agent_len,
            cap: MAX_USER_AGENT,
        });
    }
    let user_agent_bytes = cursor.take(user_agent_len)?;
    let user_agent =
        String::from_utf8(user_agent_bytes.to_vec()).map_err(|_| Error::UserAgentNotUtf8)?;
    let start_height = i32::from_le_bytes(cursor.read_array::<4>()?);
    // BIP 37: the relay field is optional (protocol versions below 70001
    // omit it); absence means relay = true.
    let relay = if cursor.remaining() == 0 {
        true
    } else {
        match cursor.read_u8()? {
            0 => false,
            1 => true,
            byte => return Err(Error::InvalidRelayFlag(byte)),
        }
    };
    let extra = cursor.remaining();
    if extra != 0 {
        return Err(Error::PayloadTrailing { extra });
    }
    Ok(PeerInfo {
        protocol_version,
        services,
        user_agent,
        start_height,
        relay,
    })
}

/// Serialize our `version` payload (Bitcoin Wiki "version" field table).
/// The timestamp travels as the protocol's int64: any real epoch second is
/// below 2^63, so the u64 little-endian bytes equal the int64 encoding.
pub fn version_payload(timestamp: u64, nonce: u64, peer: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&OUR_SERVICES.to_le_bytes());
    out.extend_from_slice(&timestamp.to_le_bytes());
    write_address(&mut out, peer);
    // addr_from: Core sends zeroes when its own address is unknown; the
    // probe announces no return address and does the same.
    write_address(&mut out, SocketAddr::from(([0u8, 0, 0, 0], 0)));
    out.extend_from_slice(&nonce.to_le_bytes());
    write_varint(
        &mut out,
        u64::try_from(USER_AGENT.len()).expect("the user agent length always fits u64"),
    );
    out.extend_from_slice(USER_AGENT.as_bytes());
    out.extend_from_slice(&OUR_START_HEIGHT.to_le_bytes());
    out.push(u8::from(OUR_RELAY));
    out
}

/// One 26-byte network address: services, IP (v4 rides as an IPv4-mapped
/// IPv6 address), port in network byte order.
fn write_address(out: &mut Vec<u8>, addr: SocketAddr) {
    out.extend_from_slice(&OUR_SERVICES.to_le_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// Full `version` frame: header plus payload, checksum computed here.
pub fn version_frame(
    magic: [u8; MAGIC_LEN],
    timestamp: u64,
    nonce: u64,
    peer: SocketAddr,
) -> Vec<u8> {
    let payload = version_payload(timestamp, nonce, peer);
    frame(magic, CMD_VERSION, &payload)
}

/// Full `verack` frame (empty payload).
pub fn verack_frame(magic: [u8; MAGIC_LEN]) -> Vec<u8> {
    frame(magic, CMD_VERACK, &[])
}

/// Full `pong` frame echoing a ping's nonce.
pub fn pong_frame(magic: [u8; MAGIC_LEN], ping_nonce: [u8; 8]) -> Vec<u8> {
    frame(magic, CMD_PONG, &ping_nonce)
}

/// One frame from its parts: the single frame constructor; the named
/// builders wrap it for the probe's own outbound messages.
pub fn frame(magic: [u8; MAGIC_LEN], command: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&magic);
    let mut name = [0u8; COMMAND_LEN];
    let name_bytes = command.as_bytes();
    // The builder call sites pass only the fixed handshake command names
    // ("sendaddrv2" is the longest, at 10 bytes), so the copy always fits.
    name[..name_bytes.len()].copy_from_slice(name_bytes);
    out.extend_from_slice(&name);
    let payload_len =
        u32::try_from(payload.len()).expect("handshake payloads never approach the u32 cap");
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&checksum(payload));
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests;
