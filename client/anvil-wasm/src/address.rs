//! Address tools over `anvil-keys::address` + `anvil-keys::pubkey`:
//! decode with an explicit chain profile, compare two addresses'
//! payloads, and derive the address forms of one public key. Decode
//! always takes the profile explicitly; an address string never
//! selects its own network.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use anvil_chain::ChainProfile;
use anvil_keys::address::{AddressKind, decode_address};
use anvil_keys::pubkey as pubkey_tools;
use bitcoin::hex::DisplayHex;
use serde::Serialize;

/// The kinds of two-address comparison, one variant per outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum AddressCompareVerdict {
    /// Both addresses pay the same hash or program.
    SameRecipient { kind: String, payload_hex: String },
    /// Same address kind, different payloads: never the same coins.
    SameKindDifferentPayload { kind: String },
    /// Different kinds entirely (base58 vs bech32 classes).
    DifferentKind { kind_a: String, kind_b: String },
}

/// The address forms of one public key (the "all forms" view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicKeyAddresses {
    pub profile: String,
    pub pubkey_hex: String,
    pub hash160_hex: String,
    pub p2pkh: String,
    pub p2wpkh: Option<String>,
    pub p2sh_p2wpkh: Option<String>,
    pub p2tr: Option<String>,
}

// --- typed doors -----------------------------------------------------------

/// Decodes an address with an explicit chain profile.
pub fn address_decode_typed(
    address: &str,
    profile: ChainProfile,
) -> Result<anvil_keys::DecodedAddress, WasmError> {
    decode_address(address, profile).map_err(WasmError::rejected)
}

/// Compares two addresses' payloads under one profile.
pub fn address_compare_typed(
    address_a: &str,
    address_b: &str,
    profile: ChainProfile,
) -> Result<AddressCompareVerdict, WasmError> {
    let a = decode_address(address_a, profile).map_err(WasmError::rejected)?;
    let b = decode_address(address_b, profile).map_err(WasmError::rejected)?;
    if a.payload == b.payload {
        Ok(AddressCompareVerdict::SameRecipient {
            kind: kind_name(&a.address_kind()),
            payload_hex: payload_hex(&a),
        })
    } else if a.address_kind() == b.address_kind() {
        Ok(AddressCompareVerdict::SameKindDifferentPayload {
            kind: kind_name(&a.address_kind()),
        })
    } else {
        Ok(AddressCompareVerdict::DifferentKind {
            kind_a: kind_name(&a.address_kind()),
            kind_b: kind_name(&b.address_kind()),
        })
    }
}

/// Derives the address forms of one public key. Segwit forms exist
/// only for compressed keys; the report says so by absence, never by
/// a fabricated string.
pub fn address_from_pubkey_typed(
    pubkey_hex: &str,
    profile: ChainProfile,
) -> Result<PublicKeyAddresses, WasmError> {
    let pk = pubkey_tools::from_hex(pubkey_hex).map_err(WasmError::rejected)?;
    let hash = pubkey_tools::hash160(&pk);
    let compressed = pk.to_bytes().len() == 33;
    Ok(PublicKeyAddresses {
        profile: profile.to_string(),
        pubkey_hex: pk.to_string(),
        hash160_hex: hash[..].as_hex().to_string(),
        p2pkh: pubkey_tools::p2pkh_address(&pk, profile).to_string(),
        p2wpkh: if compressed {
            Some(
                pubkey_tools::p2wpkh_address(&pk, profile)
                    .map_err(WasmError::rejected)?
                    .to_string(),
            )
        } else {
            None
        },
        p2sh_p2wpkh: if compressed {
            Some(
                pubkey_tools::p2sh_p2wpkh_address(&pk, profile)
                    .map_err(WasmError::rejected)?
                    .to_string(),
            )
        } else {
            None
        },
        p2tr: if compressed {
            Some(pubkey_tools::p2tr_address(&pk, profile).to_string())
        } else {
            None
        },
    })
}

fn kind_name(kind: &AddressKind) -> String {
    kind.to_string()
}

fn payload_hex(decoded: &anvil_keys::DecodedAddress) -> String {
    match &decoded.payload {
        anvil_keys::AddressPayload::PubkeyHash(hash) => hash[..].as_hex().to_string(),
        anvil_keys::AddressPayload::ScriptHash(hash) => hash[..].as_hex().to_string(),
        anvil_keys::AddressPayload::Witness {
            program,
            version: _,
        } => program.as_hex().to_string(),
    }
}

// --- report formation ------------------------------------------------------

/// The decode as an inspection report.
pub fn address_decode_report(decoded: &anvil_keys::DecodedAddress) -> InspectionReport {
    let (kind_rows, conclusion_kind) = payload_rows(decoded);
    InspectionReport {
        heading: "Address decode".into(),
        badge: Badge::new(BadgeKind::Decoded, "Decoded"),
        rows: vec![
            Row::text("Address", decoded.original.clone()),
            Row::text("Chain profile", decoded.profile.to_string()),
            Row::text("Address kind", kind_name(&decoded.address_kind())),
        ],
        evidence: vec![EvidenceGroup::new("Payload", kind_rows)],
        verdict: Verdict {
            conclusion: format!("{conclusion_kind} The address is well-formed for the selected chain."),
            reason: "The checksum or checksum family validated, and the payload decodes into a named kind.".into(),
            evidence: vec![format!("profile {}", decoded.profile)],
            next_action: "Compare it against another address, or verify a transaction paying it.".into(),
        },
    }
}

fn payload_rows(decoded: &anvil_keys::DecodedAddress) -> (Vec<Row>, String) {
    match &decoded.payload {
        anvil_keys::AddressPayload::PubkeyHash(hash) => (
            vec![Row::hex(
                "Hash160 (public key)",
                hash[..].as_hex().to_string(),
            )],
            "It pays a public key hash (legacy).".into(),
        ),
        anvil_keys::AddressPayload::ScriptHash(hash) => (
            vec![Row::hex("Hash160 (script)", hash[..].as_hex().to_string())],
            "It pays a script hash (legacy).".into(),
        ),
        anvil_keys::AddressPayload::Witness { version, program } => (
            vec![
                Row::number("Witness version", u64::from(*version)),
                Row::hex("Witness program", program.as_hex().to_string()),
            ],
            if *version == 0 {
                "It pays a witness program (SegWit v0).".into()
            } else {
                "It pays a witness program (SegWit v1+, taproot when 32 bytes).".into()
            },
        ),
    }
}

/// The comparison as an inspection report.
pub fn address_compare_report(verdict: &AddressCompareVerdict) -> InspectionReport {
    let (badge, conclusion, reason, rows, next_action) = match verdict {
        AddressCompareVerdict::SameRecipient { kind, payload_hex } => (
            Badge::new(BadgeKind::Verified, "Same recipient"),
            "Both addresses pay the same recipient.".into(),
            "Their decoded payloads are byte-identical, so coins sent to either address land in the same place.".into(),
            vec![Row::text("Address kind", kind.clone()), Row::hex("Payload", payload_hex.clone())],
            "Send to either address; both are the same destination.".into(),
        ),
        AddressCompareVerdict::SameKindDifferentPayload { kind } => (
            Badge::new(BadgeKind::Rejected, "Different recipients"),
            "The addresses share a format but pay DIFFERENT recipients.".into(),
            format!("Both are {kind} addresses, yet their payloads differ: coins sent to one are not claimable by the other."),
            vec![Row::text("Address kind", kind.clone())],
            "Check which address you meant before paying; this is the classic typo risk.".into(),
        ),
        AddressCompareVerdict::DifferentKind { kind_a, kind_b } => (
            Badge::new(BadgeKind::Rejected, "Different kinds"),
            "The addresses are of different kinds entirely.".into(),
            format!("{kind_a} and {kind_b} encode different script families; equal-looking text means nothing across kinds."),
            vec![Row::text("Kind A", kind_a.clone()), Row::text("Kind B", kind_b.clone())],
            "Compare their decoded payloads if you expected them to match.".into(),
        ),
    };
    let evidence = vec![format!("Decoded address comparison: {}.", badge.label)];
    InspectionReport {
        heading: "Address comparison".into(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence,
            next_action,
        },
    }
}

/// The pubkey address forms as an inspection report. Absent SegWit
/// forms are named by absence with the reason -- never fabricated.
pub fn address_from_pubkey_report(addresses: &PublicKeyAddresses) -> InspectionReport {
    let mut rows = vec![
        Row::hex("Public key", addresses.pubkey_hex.clone()),
        Row::hex("Hash160", addresses.hash160_hex.clone()),
        Row::address("P2PKH", addresses.p2pkh.clone()),
    ];
    if let Some(address) = &addresses.p2wpkh {
        rows.push(Row::address("P2WPKH", address.clone()));
    } else {
        rows.push(Row::text(
            "P2WPKH",
            "absent: SegWit derivation requires a compressed key",
        ));
    }
    if let Some(address) = &addresses.p2sh_p2wpkh {
        rows.push(Row::address("P2SH-P2WPKH", address.clone()));
    } else {
        rows.push(Row::text(
            "P2SH-P2WPKH",
            "absent: SegWit derivation requires a compressed key",
        ));
    }
    if let Some(address) = &addresses.p2tr {
        rows.push(Row::address("P2TR", address.clone()));
    } else {
        rows.push(Row::text(
            "P2TR",
            "absent: SegWit derivation requires a compressed key",
        ));
    }
    let all_forms =
        addresses.p2wpkh.is_some() && addresses.p2sh_p2wpkh.is_some() && addresses.p2tr.is_some();
    InspectionReport {
        heading: "Address forms of one public key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion: if all_forms {
                "All four address forms were derived from this key.".into()
            } else {
                "The legacy form was derived; the SegWit forms need a compressed key.".into()
            },
            reason: if all_forms {
                "Every form is a different encumbrance of the same key; funds arrive at whichever one the payer used.".into()
            } else {
                "SegWit address derivation requires the 33-byte compressed form; an uncompressed key has none.".into()
            },
            evidence: vec![format!(
                "Profile: {}. Public key encoding: {} bytes.",
                addresses.profile,
                addresses.pubkey_hex.len() / 2
            )],
            next_action: if all_forms {
                "Pick the form matching your wallet's type when receiving.".into()
            } else {
                "Supply the compressed 33-byte form to see the SegWit addresses.".into()
            },
        },
    }
}
