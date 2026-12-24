//! The bytewords-minimal and CRC-32 vectors: the `ur` crate 0.5.2's
//! documented examples plus the classic CRC-32 check value.

use super::SeedQrRefusal;
use super::bytewords_minimal_decode;
use super::crc32;

#[test]
fn crc32_known_values() {
    assert_eq!(crc32(b""), 0x0000_0000);
    assert_eq!(crc32(&[0x00]), 0xd202_ef8d);
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn minimal_single_zero_byte() {
    // The `ur` crate's documented example: encode(&[0], Minimal) is
    // "aetdaowslg" (one data byte plus its 4-byte CRC-32 checksum).
    let decoded = bytewords_minimal_decode("aetdaowslg").unwrap();
    assert_eq!(&*decoded, &[0x00]);
}

#[test]
fn odd_length_refused() {
    assert!(matches!(
        bytewords_minimal_decode("aetdaowsl"),
        Err(SeedQrRefusal::UrBody { .. })
    ));
}

#[test]
fn unknown_pair_refused() {
    // "zz" is not any byteword's first+last letter pair.
    assert!(matches!(
        bytewords_minimal_decode("zzzzzzzzzz"),
        Err(SeedQrRefusal::UrBody { .. })
    ));
}

#[test]
fn checksum_mismatch_refused() {
    // A valid pair string whose trailing four bytes are not the CRC
    // of the data before them: "aetdaowslg" with the checksum pairs
    // swapped ("aetdaolgws" keeps every pair valid, reorders the
    // checksum).
    assert!(matches!(
        bytewords_minimal_decode("aetdaolgws"),
        Err(SeedQrRefusal::UrBody { .. })
    ));
}

#[test]
fn too_short_refused() {
    assert!(matches!(
        bytewords_minimal_decode("aeaeae"),
        Err(SeedQrRefusal::UrBody { .. })
    ));
}
