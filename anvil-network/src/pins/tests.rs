//! Tests of the fingerprint type and the TOFU pin store.

use super::*;
use crate::test_util::{random_bytes32, random_seed, rng_from, temp_path};
use rstest::rstest;

/// A fingerprint's hex round-trips: fixed hash of a fixed byte string,
/// 64 lowercase hex digits, parsed back equal.
#[test]
fn fingerprint_round_trips_through_hex() {
    let fingerprint = Fingerprint::of(b"anvil fixed bytes for the round trip");
    let text = fingerprint.to_string();
    assert_eq!(text.len(), 64);
    assert_eq!(text, text.to_lowercase());
    assert_eq!(Fingerprint::from_hex(&text), Some(fingerprint));
    assert_eq!(
        Fingerprint::of(b"anvil fixed bytes for the round trip")
            .as_bytes()
            .len(),
        32
    );
}

/// Wrong-length hex (one digit short, doubled) parses to none.
#[test]
fn fingerprint_rejects_wrong_length_hex() {
    let fingerprint = Fingerprint::of(b"x");
    let text = fingerprint.to_string();
    assert_eq!(Fingerprint::from_hex(&text[..63]), None);
    assert_eq!(Fingerprint::from_hex(&text.repeat(2)), None);
}

/// A missing store file means "no pins yet", not an error.
#[test]
fn store_first_use_reads_no_pin() {
    let known = KnownHosts::at(temp_path("store-first-use-missing"));
    assert_eq!(known.pin_for("electrum.example.org:50002").unwrap(), None);
}

/// A recorded pin matches on the next read; the file ends in a newline.
#[test]
fn store_records_then_matches() {
    let path = temp_path("store-record");
    let known = KnownHosts::at(path.clone());
    let fingerprint = Fingerprint::of(b"anvil record-then-match");
    known
        .record("electrum.example.org:50002", &fingerprint)
        .unwrap();
    assert_eq!(
        known.pin_for("electrum.example.org:50002").unwrap(),
        Some(fingerprint)
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'));
    assert_eq!(text, format!("electrum.example.org:50002 {fingerprint}\n"));
}

/// Comment lines and blanks are skipped; the entry after them matches.
#[test]
fn store_ignores_comments_and_blank_lines() {
    let path = temp_path("store-comments");
    let known = KnownHosts::at(path.clone());
    let fingerprint = Fingerprint::of(b"anvil comments-and-blanks");
    std::fs::write(
        &path,
        format!(
            "# a comment\n\n  \nanother.example.org:50001 deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n# another\n{server} {fingerprint}\n",
            server = "electrum.example.org:50002",
        ),
    )
    .unwrap();
    assert_eq!(
        known.pin_for("electrum.example.org:50002").unwrap(),
        Some(fingerprint)
    );
}

/// One entry does not answer for another server, nor for the same host
/// on a different port.
#[test]
fn store_other_servers_do_not_interfere() {
    let path = temp_path("store-other-servers");
    let known = KnownHosts::at(path.clone());
    let fingerprint = Fingerprint::of(b"anvil other-servers");
    known.record("a.example.org:50002", &fingerprint).unwrap();
    assert_eq!(known.pin_for("b.example.org:50002").unwrap(), None);
    assert_eq!(
        known.pin_for("a.example.org:50001").unwrap(),
        None,
        "same host, different port: a different pin slot"
    );
}

/// A malformed line anywhere is a loud refusal with its line number.
#[rstest]
#[case::not_two_tokens("electrum.example.org:50002\n")]
#[case::bad_hex("electrum.example.org:50002 nothex\n")]
#[case::short_hex("electrum.example.org:50002 abcd\n")]
#[case::empty_fingerprint("electrum.example.org:50002 \n")]
fn store_malformed_line_refuses_loudly(#[case] line: &str) {
    let path = temp_path("store-malformed");
    let known = KnownHosts::at(path.clone());
    // A good entry BEFORE the bad one must not shield it.
    let good = Fingerprint::of(b"anvil malformed-line-guard");
    std::fs::write(
        &path,
        format!(
            "{server} {good}\n{line}",
            server = "electrum.example.org:50002"
        ),
    )
    .unwrap();
    match known.pin_for("electrum.example.org:50002") {
        Err(ElectrumError::PinStoreMalformed {
            path: got,
            line,
            reason: _,
        }) => {
            assert_eq!(got, path);
            assert_eq!(line, 2, "the bad line is the second one");
        }
        other => panic!("expected a malformed-line refusal, got {other:?}"),
    }
}

/// Two different fingerprints for one server refuse; two identical
/// duplicates are harmless.
#[test]
fn store_conflicting_fingerprints_refuse() {
    let path = temp_path("store-conflict");
    let known = KnownHosts::at(path.clone());
    let first = Fingerprint::of(b"anvil conflict-first");
    let second = Fingerprint::of(b"anvil conflict-second");
    std::fs::write(
        &path,
        format!(
            "{server} {first}\n{server} {first}\n{server} {second}\n",
            server = "electrum.example.org:50002"
        ),
    )
    .unwrap();
    match known.pin_for("electrum.example.org:50002") {
        Err(ElectrumError::PinStoreConflict {
            existing,
            conflicting,
            path: _,
            server: _,
        }) => {
            assert_eq!(existing, first);
            assert_eq!(conflicting, second);
        }
        other => panic!("expected a conflict refusal, got {other:?}"),
    }
}

/// The store key lowercases the host and brackets an IPv6 host, so the
/// port separator stays unambiguous.
#[rstest]
#[case::plain(("Electrum.Example.ORG", 50002, "electrum.example.org:50002"))]
#[case::ipv6(("::1", 50002, "[::1]:50002"))]
#[case::ipv6_mixed_case(("2001:DB8::1", 50001, "[2001:db8::1]:50001"))]
fn server_keys_are_normalized(#[case] spec: (&str, u16, &str)) {
    let (host, port, expected) = spec;
    assert_eq!(server_key(host, port), expected);
}

/// Randomized: fresh fingerprints record, match, and a second different
/// fingerprint conflicts; the store round-trips arbitrary material.
#[rstest]
fn store_round_trips_random_fingerprints(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for case in 0..4 {
        let path = temp_path(&format!("store-random-{case}"));
        let known = KnownHosts::at(path);
        let first = Fingerprint::of(&random_bytes32(&mut rng));
        let server = format!("host{case}.example.org:50002");
        known.record(&server, &first).unwrap();
        assert_eq!(known.pin_for(&server).unwrap(), Some(first));
        let second = Fingerprint::of(&random_bytes32(&mut rng));
        if second == first {
            // Identical duplicates are harmless.
            known.record(&server, &second).unwrap();
            assert_eq!(known.pin_for(&server).unwrap(), Some(first));
        } else {
            known.record(&server, &second).unwrap();
            match known.pin_for(&server) {
                Err(ElectrumError::PinStoreConflict {
                    path: _,
                    server: _,
                    existing: _,
                    conflicting: _,
                }) => {}
                other => panic!("expected a conflict refusal, got {other:?}"),
            }
        }
    }
}
