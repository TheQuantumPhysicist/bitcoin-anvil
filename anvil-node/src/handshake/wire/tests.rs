//! Wire encode/decode tests: pinned byte vectors, strict-parse rejection
//! tables, and randomized round trips.
//!
//! Vector provenance:
//! - Magic bytes: Bitcoin Core `src/chainparams.cpp` (`pchMessageStart`).
//! - Field layout and checksum rule (first four bytes of the double-SHA256):
//!   Bitcoin Wiki protocol documentation ("Protocol documentation"), message
//!   header and version message sections. The checksum vector was
//!   cross-computed independently with `sha256sum`.
//! - The pinned version frame is a fixed-input serialization of that field
//!   table (version 70016, zero services, fixed timestamp/nonce, loopback
//!   peer address, this crate's user agent, height 0, relay false).

use super::{
    Command, Error, HEADER_LEN, MAX_PAYLOAD, MAX_USER_AGENT, checksum, parse_header, parse_version,
    ping_nonce, pong_frame, verack_frame, verify_checksum, version_frame, version_payload,
};
use crate::test_util::{
    random_ascii_string, random_below, random_len, random_scalar, random_seed, rng_from,
};
use anvil_chain::ChainProfile;
use anvil_core::{RawError, VarIntForm, write_varint, write_varint_form};
use randomness::Rng as _;
use rstest::rstest;
use std::net::SocketAddr;

const REGTEST_MAGIC: [u8; 4] = [0xFA, 0xBF, 0xB5, 0xDA];

/// The full version frame for: magic regtest, timestamp 1700000000, nonce
/// 0x1122334455667788, peer 127.0.0.1:18444. Pinned byte-for-byte.
const VERSION_FRAME_HEX: &str = "fabfb5da76657273696f6e00000000006800000049c00d1d\
80110100000000000000000000f1536500000000000000000000000000000000000000000000\
ffff7f000001480c000000000000000000000000000000000000ffff00000000000088776655\
44332211122f616e76696c2d6e6f64653a302e312e302f0000000000";

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Double-SHA256 of `b"hello"`, first four bytes. Independently computed:
/// sha256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e730433
/// 62938b9824; sha256(those digest bytes) begins 9595c9df.
#[test]
fn checksum_matches_the_independently_computed_vector() {
    assert_eq!(checksum(b"hello"), [0x95, 0x95, 0xc9, 0xdf]);
}

#[test]
fn version_frame_matches_the_pinned_vector() {
    let peer = SocketAddr::from(([127, 0, 0, 1], 18444));
    let frame = version_frame(REGTEST_MAGIC, 1_700_000_000, 0x1122_3344_5566_7788, peer);
    assert_eq!(frame, hex_to_bytes(VERSION_FRAME_HEX));
}

/// Live bitcoind capture: `docker.io/bitcoin/bitcoin:latest` (Bitcoin Core
/// v32.1.0) regtest P2P handshake, the peer's version payload captured
/// verbatim over the wire.
const BITCOIND_VERSION_PAYLOAD_HEX: &str = "81110100090c000000000000703c286b000000000000000000000000000000000000000000000000000000000000090c00000000000000000000000000000000000000000000000044ba9cba83d30b21102f5361746f7368693a33322e312e302f0000000001";

/// The live capture parses to exactly the facts bitcoind announced.
#[test]
fn live_bitcoind_version_payload_parses() {
    let peer_info = parse_version(&hex_to_bytes(BITCOIND_VERSION_PAYLOAD_HEX)).unwrap();
    assert_eq!(peer_info.protocol_version, 70017);
    assert_eq!(peer_info.services, 0xc09);
    assert_eq!(peer_info.user_agent, "/Satoshi:32.1.0/");
    assert_eq!(peer_info.start_height, 0);
    assert!(peer_info.relay);
    assert_eq!(
        peer_info.services_named(),
        "NETWORK|WITNESS|NETWORK_LIMITED|P2P_V2"
    );
}

/// Parsing the pinned payload back yields the exact fields we put in.
#[test]
fn version_payload_round_trips_through_the_parser() {
    let peer = SocketAddr::from(([127, 0, 0, 1], 18444));
    let payload = version_payload(1_700_000_000, 0x1122_3344_5566_7788, peer);
    let peer_info = parse_version(&payload).unwrap();
    assert_eq!(peer_info.protocol_version, 70016);
    assert_eq!(peer_info.services, 0);
    assert_eq!(peer_info.user_agent, "/anvil-node:0.1.0/");
    assert_eq!(peer_info.start_height, 0);
    assert!(!peer_info.relay);
}

/// Randomized round trip: random timestamp, nonce, and peer port through the
/// message builder, then a strict parse back.
#[rstest]
#[trace]
fn randomized_version_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let timestamp = random_scalar::<u64>(&mut rng);
        let nonce = random_scalar::<u64>(&mut rng);
        let port = u16::try_from(1024 + random_below(&mut rng, 64511)).unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], port));
        let payload = version_payload(timestamp, nonce, peer);
        let peer_info = parse_version(&payload).unwrap();
        assert_eq!(peer_info.protocol_version, 70016);
        assert_eq!(peer_info.services, 0);
        assert_eq!(peer_info.start_height, 0);
        assert!(!peer_info.relay);
        // The parsed payload carries our own builder's fingerprint.
        assert_eq!(peer_info.user_agent, "/anvil-node:0.1.0/");
    }
}

/// Truncating a valid version payload at every length is a typed error,
/// never a panic.
#[rstest]
#[trace]
fn truncated_version_payload_is_always_an_error(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let peer = SocketAddr::from(([127, 0, 0, 1], 1));
    // Base without the optional relay byte: the message itself parses (BIP
    // 37 optional field), and every strict prefix must fail.
    let full = version_payload(
        random_scalar::<u64>(&mut rng),
        random_scalar::<u64>(&mut rng),
        peer,
    );
    let base = &full[..full.len() - 1];
    assert!(parse_version(base).is_ok());
    for cut in 0..base.len() {
        assert!(
            parse_version(&base[..cut]).is_err(),
            "truncation at {cut} must be an error"
        );
    }
}

/// Random garbage into the header parser: any typed outcome is fine; the
/// assertion is panic-freedom plus the length cap on the parseable cases.
#[rstest]
#[trace]
fn random_garbage_headers_never_panic(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..256 {
        let mut bytes = [0u8; HEADER_LEN];
        rng.fill_bytes(&mut bytes);
        let parsed = parse_header(&bytes, REGTEST_MAGIC);
        if let Ok(header) = &parsed {
            assert!(header.payload_len <= MAX_PAYLOAD);
        }
    }
}

/// Random garbage into the version parser: any typed outcome is fine; the
/// assertion is panic-freedom.
#[rstest]
#[trace]
fn random_garbage_version_payloads_never_panic(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..256 {
        let len = random_len(&mut rng, 300);
        let bytes: Vec<u8> = (0..len).map(|_| random_scalar::<u8>(&mut rng)).collect();
        // Any Ok/Err outcome is fine; the panic-freedom is the assertion.
        let _ = parse_version(&bytes);
    }
}

/// One flipped byte in a valid version payload: either a legal parse or a
/// typed error, never a panic.
#[rstest]
#[trace]
fn single_bit_flips_never_panic(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let peer = SocketAddr::from(([127, 0, 0, 1], 1));
    let payload = version_payload(1_700_000_000, 42, peer);
    for _ in 0..64 {
        let mut tampered = payload.clone();
        let index = random_below(&mut rng, tampered.len());
        let flip = 1u8 << random_below(&mut rng, 8);
        tampered[index] ^= flip;
        // Any Ok/Err outcome is fine; the panic-freedom is the assertion.
        let _ = parse_version(&tampered);
    }
}

/// Magic bytes come from the chain profile: Bitcoin Core `src/chainparams.cpp`
/// `pchMessageStart`, all five chains.
#[test]
fn magic_comes_from_the_chain_profile() {
    assert_eq!(
        ChainProfile::Mainnet.params().network_magic.to_bytes(),
        [0xF9, 0xBE, 0xB4, 0xD9]
    );
    assert_eq!(
        ChainProfile::Testnet3.params().network_magic.to_bytes(),
        [0x0B, 0x11, 0x09, 0x07]
    );
    assert_eq!(
        ChainProfile::Testnet4.params().network_magic.to_bytes(),
        [0x1C, 0x16, 0x3F, 0x28]
    );
    assert_eq!(
        ChainProfile::Signet.params().network_magic.to_bytes(),
        [0x0A, 0x03, 0xCF, 0x40]
    );
    assert_eq!(
        ChainProfile::Regtest.params().network_magic.to_bytes(),
        [0xFA, 0xBF, 0xB5, 0xDA]
    );
}

#[test]
fn header_magic_mismatch_is_typed() {
    let frame = verack_frame(REGTEST_MAGIC);
    let header: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
    let wrong_magic = [0x01, 0x02, 0x03, 0x04];
    match parse_header(&header, wrong_magic) {
        Err(Error::MagicMismatch { expected, found }) => {
            assert_eq!(expected, wrong_magic);
            assert_eq!(found, REGTEST_MAGIC);
        }
        other => panic!("expected magic mismatch, got {other:?}"),
    }
}

#[test]
fn header_over_length_payload_is_typed() {
    let declared = MAX_PAYLOAD + 1;
    let mut bytes = [0u8; HEADER_LEN];
    bytes[..4].copy_from_slice(&REGTEST_MAGIC);
    bytes[4..16].copy_from_slice(b"version\0\0\0\0\0");
    bytes[16..20].copy_from_slice(&declared.to_le_bytes());
    match parse_header(&bytes, REGTEST_MAGIC) {
        Err(Error::PayloadTooLong { declared: got, cap }) => {
            assert_eq!(got, declared);
            assert_eq!(cap, MAX_PAYLOAD);
        }
        other => panic!("expected payload too long, got {other:?}"),
    }
}

#[test]
fn header_bad_command_names_are_typed() {
    for bad in [
        // Empty name.
        *b"\0\0\0\0\0\0\0\0\0\0\0\0",
        // Space is not a graphic character.
        *b"ver ack\0\0\0\0\0",
        // Non-zero padding after the first NUL.
        *b"ver\0ack\0\0\0\0\0",
        // Non-ASCII byte inside the name.
        *b"ver\xffk\0\0\0\0\0\0\0",
    ] {
        let mut bytes = [0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&REGTEST_MAGIC);
        bytes[4..16].copy_from_slice(&bad);
        match parse_header(&bytes, REGTEST_MAGIC) {
            Err(Error::BadCommandName { bytes: got }) => assert_eq!(got, bad),
            other => panic!("expected bad command name for {bad:?}, got {other:?}"),
        }
    }
}

#[test]
fn command_names_decode_exactly() {
    assert_eq!(
        Command::from_wire(b"version\0\0\0\0\0").unwrap(),
        Command::Version
    );
    assert_eq!(
        Command::from_wire(b"verack\0\0\0\0\0\0").unwrap(),
        Command::Verack
    );
    assert_eq!(
        Command::from_wire(b"wtxidrelay\0\0").unwrap(),
        Command::WtxidRelay
    );
    assert_eq!(
        Command::from_wire(b"sendaddrv2\0\0").unwrap(),
        Command::SendAddrV2
    );
    assert_eq!(
        Command::from_wire(b"ping\0\0\0\0\0\0\0\0").unwrap(),
        Command::Ping
    );
    assert_eq!(
        Command::from_wire(b"pong\0\0\0\0\0\0\0\0").unwrap(),
        Command::Pong
    );
    assert_eq!(
        Command::from_wire(b"sendcmpct\0\0\0").unwrap(),
        Command::Unrecognized("sendcmpct".to_owned())
    );
}

/// Every frame builder's output parses back to its command, length, and
/// verified checksum.
#[test]
fn frame_builders_round_trip_through_the_header_parser() {
    let frames = [
        version_frame(REGTEST_MAGIC, 0, 7, SocketAddr::from(([127, 0, 0, 1], 1))),
        verack_frame(REGTEST_MAGIC),
        pong_frame(REGTEST_MAGIC, [9; 8]),
    ];
    for frame in frames {
        let header_bytes: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        let header = parse_header(&header_bytes, REGTEST_MAGIC).unwrap();
        let payload = &frame[HEADER_LEN..];
        assert_eq!(header.payload_len, u32::try_from(payload.len()).unwrap());
        verify_checksum(&header, payload).unwrap();
    }
}

#[test]
fn ping_nonce_is_strict() {
    assert_eq!(
        ping_nonce(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    // Seven bytes: too short.
    match ping_nonce(&[1, 2, 3, 4, 5, 6, 7]) {
        Err(Error::Raw(RawError::TooShort {
            offset: _,
            needed: _,
        })) => {}
        other => panic!("expected too short, got {other:?}"),
    }
    // Nine bytes: trailing.
    match ping_nonce(&[1, 2, 3, 4, 5, 6, 7, 8, 9]) {
        Err(Error::PayloadTrailing { extra }) => assert_eq!(extra, 1),
        other => panic!("expected trailing bytes, got {other:?}"),
    }
}

/// A noncanonical compact size (two-byte form for a small value) is typed.
#[test]
fn noncanonical_compact_size_is_typed() {
    let user_agent = "/test-agent/";
    let payload = version_payload_with(user_agent.as_bytes(), VarIntForm::TwoByte);
    match parse_version(&payload) {
        Err(Error::NoncanonicalCompactSize { value }) => {
            assert_eq!(value, u64::try_from(user_agent.len()).unwrap());
        }
        other => panic!("expected noncanonical compact size, got {other:?}"),
    }
}

/// The canonical (minimal) form of the same payload parses cleanly.
#[test]
fn canonical_compact_size_parses() {
    let user_agent = "/test-agent/";
    let payload = version_payload_with(user_agent.as_bytes(), VarIntForm::SingleByte);
    let peer_info = parse_version(&payload).unwrap();
    assert_eq!(peer_info.user_agent, user_agent);
}

/// A user agent over Core's 256-byte subversion cap is typed.
#[test]
fn over_long_user_agent_is_typed() {
    let user_agent = random_ascii_string(&mut rng_from(7), MAX_USER_AGENT + 1);
    let payload = version_payload_with(
        user_agent.as_bytes(),
        VarIntForm::minimal(u64::try_from(user_agent.len()).unwrap()),
    );
    match parse_version(&payload) {
        Err(Error::UserAgentTooLong { len, cap }) => {
            assert_eq!(len, MAX_USER_AGENT + 1);
            assert_eq!(cap, MAX_USER_AGENT);
        }
        other => panic!("expected user agent too long, got {other:?}"),
    }
}

#[test]
fn non_utf8_user_agent_is_typed() {
    let payload = version_payload_with(&[0xFF, 0xFE, 0x00, 0x01], VarIntForm::SingleByte);
    match parse_version(&payload) {
        Err(Error::UserAgentNotUtf8) => {}
        other => panic!("expected user agent utf8 error, got {other:?}"),
    }
}

/// A declared user agent longer than the remaining payload is a typed
/// too-short error.
#[test]
fn user_agent_declared_over_the_payload_end_is_typed() {
    let payload = version_payload_with("/short/".as_bytes(), VarIntForm::TwoByte);
    // The two-byte form claims the same small length, but a declared length
    // beyond the payload end must still be a typed error, and 200 > 7 does
    // that without tripping the cap path.
    let varint_at = 80;
    let mut rewritten = payload[..varint_at].to_vec();
    write_varint(&mut rewritten, 200);
    rewritten.extend_from_slice(&payload[varint_at + 2..]);
    match parse_version(&rewritten) {
        Err(Error::Raw(RawError::TooShort {
            offset: _,
            needed: _,
        })) => {}
        other => panic!("expected too short, got {other:?}"),
    }
}

/// The optional relay flag (BIP 37): absent means true; other values are typed.
#[test]
fn relay_flag_discipline() {
    // Absent: everything before the relay byte parses with relay = true.
    let full = version_payload_with("/x/".as_bytes(), VarIntForm::SingleByte);
    let without_relay = &full[..full.len() - 1];
    let peer_info = parse_version(without_relay).unwrap();
    assert!(peer_info.relay);

    // Trailing junk after a complete message is typed.
    let mut trailing = full.clone();
    trailing.push(0);
    match parse_version(&trailing) {
        Err(Error::PayloadTrailing { extra }) => assert_eq!(extra, 1),
        other => panic!("expected trailing bytes, got {other:?}"),
    }

    // Relay byte 2 is neither 0 nor 1.
    let mut bad_relay = full;
    let last = bad_relay.len() - 1;
    bad_relay[last] = 2;
    match parse_version(&bad_relay) {
        Err(Error::InvalidRelayFlag(byte)) => assert_eq!(byte, 2),
        other => panic!("expected invalid relay flag, got {other:?}"),
    }
}

/// A version payload with a custom user agent and a chosen compact size
/// form, for the rejection tables. Fixed base fields: version 70016, zero
/// services, zero timestamp/addresses/nonce, height 0, relay true.
fn version_payload_with(user_agent: &[u8], form: VarIntForm) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&70016i32.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&[0u8; 8]); // timestamp
    payload.extend_from_slice(&[0u8; 26]); // addr_recv
    payload.extend_from_slice(&[0u8; 26]); // addr_from
    payload.extend_from_slice(&[0u8; 8]); // nonce
    write_varint_form(&mut payload, u64::try_from(user_agent.len()).unwrap(), form).unwrap();
    payload.extend_from_slice(user_agent);
    payload.extend_from_slice(&0i32.to_le_bytes());
    payload.push(1);
    payload
}
