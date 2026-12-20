//! Test-only helpers: fresh-entropy seed fixture, deterministic RNG, and the
//! scripted TCP peer shared by the handshake and probe tests.

use crate::handshake::wire;
use randomness::distributions::{Alphanumeric, Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;

/// Regtest magic, used by the scripted-peer tests that pass through the
/// public API (where the profile argument fixes the magic to regtest).
pub const MAGIC_FOR_TESTS: [u8; 4] = [0xFA, 0xBF, 0xB5, 0xDA];

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it prints
/// the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from the inclusive-exclusive range `0..bound`.
pub fn random_below(rng: &mut impl Rng, bound: usize) -> usize {
    use randomness::distributions::uniform::SampleRange;
    (0..bound).sample_single(rng).unwrap()
}

/// Random scalar through the re-exported StandardUniform distribution (the
/// randomness crate does not re-export rand's RngExt convenience methods).
pub fn random_scalar<T>(rng: &mut impl Rng) -> T
where
    StandardUniform: Distribution<T>,
{
    StandardUniform.sample(rng)
}

/// A random printable-ASCII string of `len` characters (user agent bodies).
pub fn random_ascii_string(rng: &mut impl Rng, len: usize) -> String {
    (0..len)
        .map(|_| char::from(Alphanumeric.sample(rng)))
        .collect()
}

/// A random length in `1..=max_len`.
pub fn random_len(rng: &mut impl Rng, max_len: usize) -> usize {
    1 + random_below(rng, max_len)
}

/// Spawn a scripted TCP peer on an OS-assigned port: one accept, then the
/// script owns the socket. Join the handle; a script that fails its own
/// reads panics and fails the test through `join`.
pub fn spawn_peer(
    script: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        script(&mut stream);
    });
    (addr, handle)
}

/// Read one full frame from the peer side (our outbound messages), as an
/// independent parse: header, bounded payload, checksum.
pub fn read_frame_from(stream: &mut TcpStream, magic: [u8; 4]) -> wire::Frame {
    let mut header_bytes = [0u8; wire::HEADER_LEN];
    stream.read_exact(&mut header_bytes).unwrap();
    let header = wire::parse_header(&header_bytes, magic).unwrap();
    let mut payload = vec![
        0u8;
        usize::try_from(header.payload_len)
            .expect("u32 always fits usize on supported platforms")
    ];
    stream.read_exact(&mut payload).unwrap();
    wire::verify_checksum(&header, &payload).unwrap();
    wire::Frame {
        command: header.command,
        payload,
    }
}

/// The scripted peer's side of the happy path: read our version, send the
/// peer version, read our verack, send verack + wtxidrelay + sendaddrv2 +
/// ping, read our pong, hang up. The hangup ends the probe's drain by EOF.
pub fn happy_peer_script(stream: &mut TcpStream) {
    let magic = MAGIC_FOR_TESTS;
    let our_version = read_frame_from(stream, magic);
    assert_eq!(our_version.command, wire::Command::Version);

    let peer_version = wire::version_frame(
        magic,
        1_700_000_000,
        0xdead_beef,
        stream.local_addr().unwrap(),
    );
    stream.write_all(&peer_version).unwrap();

    let our_verack = read_frame_from(stream, magic);
    assert_eq!(our_verack.command, wire::Command::Verack);

    stream.write_all(&wire::verack_frame(magic)).unwrap();
    stream
        .write_all(&wire::frame(magic, "wtxidrelay", &[]))
        .unwrap();
    stream
        .write_all(&wire::frame(magic, "sendaddrv2", &[]))
        .unwrap();
    stream
        .write_all(&wire::frame(magic, "ping", &[7; 8]))
        .unwrap();

    let our_pong = read_frame_from(stream, magic);
    assert_eq!(our_pong.command, wire::Command::Pong);
    assert_eq!(our_pong.payload, [7; 8]);
    // Stream drops here: the drain sees EOF and ends normally.
}
