//! Human rendering: line-based, one fact per line, exact values.
//!
//! - Money renders only as integer satoshis with a unit label; no float BTC.
//! - Byte payloads render as hex with a byte-count prefix.
//! - Everything shown mirrors a field of the corresponding report struct; the
//!   JSON output of the same command remains the machine-readable form.

use anvil_chain::ChainProfile;
use anvil_core::{
    DecodeReport, SignatureEvidence, SignatureStatus, SignatureUnknownReason, StructureReport,
    TransactionDiff, ValidityReport, VarInt,
};
use bitcoin::hex::DisplayHex;

use crate::reports::{
    AddressEncoded, AssembleReport, DisassembleReport, FeeReport, KeyInspectReport,
    ScriptInspectReport,
};

/// Renders a decode report; the profile is context labeling (decode is
/// profile-independent), the structure view is appended when present, and the
/// fee view when prevout values were supplied.
pub fn decode(
    report: &DecodeReport,
    profile: Option<ChainProfile>,
    structure: Option<&StructureReport>,
    fee: Option<&FeeReport>,
) -> String {
    let mut out = String::new();
    if let Some(profile) = profile {
        out.push_str(&format!("profile: {profile}\n"));
    }
    out.push_str(&format!("txid: {}\n", report.txid));
    out.push_str(&format!("wtxid: {}\n", report.wtxid));
    out.push_str(&format!("version: {}\n", report.version.0));
    out.push_str(&format!(
        "locktime: {}\n",
        report.locktime.to_consensus_u32()
    ));
    out.push_str(&format!(
        "size: total {} bytes, stripped {} bytes, vsize {} bytes, weight {} units\n",
        report.total_size, report.stripped_size, report.vsize, report.weight
    ));
    out.push_str(&format!("inputs: {}\n", report.inputs.len()));
    for (index, input) in report.inputs.iter().enumerate() {
        out.push_str(&format!(
            "input {index}: previous {}:{} sequence {} rbf {}\n",
            input.previous_txid,
            input.previous_vout,
            input.sequence,
            if input.rbf { "yes" } else { "no" }
        ));
        out.push_str(&format!(
            "  scriptSig ({} bytes): {}\n",
            input.script_sig_hex.len() / 2,
            hex_field(&input.script_sig_hex)
        ));
        if !input.script_sig_asm.is_empty() {
            out.push_str(&format!("  asm: {}\n", input.script_sig_asm));
        }
        if !input.witness_items.is_empty() {
            out.push_str(&format!("  witness items: {}\n", input.witness_items.len()));
            for (item_index, item) in input.witness_items.iter().enumerate() {
                out.push_str(&format!(
                    "    item {item_index} ({} bytes): {item}\n",
                    item.len() / 2
                ));
            }
        }
    }
    out.push_str(&format!("outputs: {}\n", report.outputs.len()));
    for (index, output) in report.outputs.iter().enumerate() {
        out.push_str(&format!(
            "output {index}: value {} sat\n",
            output.value.to_sat()
        ));
        out.push_str(&format!(
            "  scriptPubKey ({} bytes): {}\n",
            output.script_pubkey_hex.len() / 2,
            output.script_pubkey_hex
        ));
        out.push_str(&format!("  asm: {}\n", output.script_pubkey_asm));
        out.push_str(&format!("  type: {}\n", output.script_class));
    }
    if let Some(fee) = fee {
        out.push_str(&fee_line(fee));
    }
    if let Some(structure) = structure {
        out.push('\n');
        out.push_str(&structure_view(structure));
    }
    out
}

/// Renders the byte-level structure view: offset and length per field.
pub fn structure_view(s: &StructureReport) -> String {
    let mut out = String::from("structure:\n");
    out.push_str(&format!(
        "  version: offset {} len {}\n",
        s.version.offset, s.version.byte_len
    ));
    match s.marker_flag {
        Some(marker) => out.push_str(&format!(
            "  segwit marker/flag: marker offset {}, flag offset {}\n",
            marker.marker_offset, marker.flag_offset
        )),
        None => out.push_str("  segwit marker/flag: none (legacy serialization)\n"),
    }
    out.push_str(&varint_line("  input count", &s.input_count));
    for (index, input) in s.inputs.iter().enumerate() {
        out.push_str(&format!(
            "  input {index}: prevout txid offset {} len {}, prevout vout offset {} len {}, sequence offset {} len {}\n",
            input.previous_txid.offset,
            input.previous_txid.byte_len,
            input.previous_vout.offset,
            input.previous_vout.byte_len,
            input.sequence.offset,
            input.sequence.byte_len
        ));
        out.push_str(&varint_line("    scriptSig len", &input.script_sig_len));
        out.push_str(&format!(
            "    scriptSig: offset {} len {} (boundary)\n",
            input.script_sig.offset, input.script_sig.byte_len
        ));
    }
    out.push_str(&varint_line("  output count", &s.output_count));
    for (index, output) in s.outputs.iter().enumerate() {
        out.push_str(&format!(
            "  output {index}: value offset {} len {}\n",
            output.value.offset, output.value.byte_len
        ));
        out.push_str(&varint_line(
            "    scriptPubKey len",
            &output.script_pubkey_len,
        ));
        out.push_str(&format!(
            "    scriptPubKey: offset {} len {} (boundary)\n",
            output.script_pubkey.offset, output.script_pubkey.byte_len
        ));
    }
    for (index, stack) in s.witnesses.iter().enumerate() {
        out.push_str(&varint_line(
            &format!("  input {index} witness item count"),
            &stack.item_count,
        ));
        for (item_index, item) in stack.items.iter().enumerate() {
            out.push_str(&varint_line(
                &format!("    item {item_index} len"),
                &item.len,
            ));
            out.push_str(&format!(
                "    item {item_index} data: offset {} len {}\n",
                item.data.offset, item.data.byte_len
            ));
        }
    }
    out.push_str(&format!(
        "  locktime: offset {} len {}\n",
        s.lock_time.offset, s.lock_time.byte_len
    ));
    out.push_str(&format!("  total: {} bytes\n", s.total_len));
    out
}

/// One fee fact line: exact fee with its floor rate, or the explicit unknown
/// with the missing count -- never a fabricated number (spec section 8).
pub fn fee_line(fee: &FeeReport) -> String {
    match fee {
        FeeReport::Exact {
            fee_sats,
            sat_per_vbyte_floor,
        } => format!("fee: {fee_sats} sat ({sat_per_vbyte_floor} sat/vbyte floor)\n"),
        FeeReport::Unknown { missing_count } => format!("fee: unknown ({missing_count} missing)\n"),
    }
}

/// One varint fact line: offset, value, encoded length, canonicality.
fn varint_line(label: &str, varint: &VarInt) -> String {
    format!(
        "{label}: offset {} value {} encoded {} byte(s) canonical {}\n",
        varint.offset, varint.value, varint.byte_len, varint.canonical
    )
}

/// Renders a layered validity report; the profile is context labeling and the
/// fee view is appended when prevout values were supplied.
pub fn validity(
    report: &ValidityReport,
    profile: Option<ChainProfile>,
    fee: Option<&FeeReport>,
) -> String {
    let mut out = String::new();
    if let Some(profile) = profile {
        out.push_str(&format!("profile: {profile}\n"));
    }
    match &report.parse {
        anvil_core::ParseStatus::Ok => out.push_str("parse: ok\n"),
        // The class type is not nameable at the crate root, so its Debug
        // spelling (Hex, Truncated, NonMinimalVarInt, ...) labels the failure.
        anvil_core::ParseStatus::Error(class) => {
            out.push_str(&format!("parse: error ({class:?})\n"));
        }
    }
    match &report.structure {
        anvil_core::StructuralStatus::Ok => out.push_str("structure: ok\n"),
        anvil_core::StructuralStatus::Error { reason } => {
            out.push_str(&format!("structure: error ({reason})\n"));
        }
        anvil_core::StructuralStatus::NotReached => out.push_str("structure: not reached\n"),
    }
    match &report.signatures {
        anvil_core::SignatureLayer::PerInput(statuses) => {
            out.push_str("signatures:\n");
            for (index, status) in statuses.iter().enumerate() {
                out.push_str(&format!("  input {index}: {}\n", signature_status(status)));
            }
        }
        anvil_core::SignatureLayer::NotReached => out.push_str("signatures: not reached\n"),
    }
    if let Some(fee) = fee {
        out.push_str(&fee_line(fee));
    }
    out
}

/// One-line description of per-input signature-material status.
fn signature_status(status: &SignatureStatus) -> String {
    match status {
        SignatureStatus::Signed { evidence } => format!("signed ({})", evidence_name(*evidence)),
        SignatureStatus::Unsigned => String::from("unsigned"),
        SignatureStatus::Unknown { reason } => format!("unknown ({})", unknown_reason(*reason)),
    }
}

/// Where signature material was found (exhaustive over the library enum).
fn evidence_name(evidence: SignatureEvidence) -> &'static str {
    match evidence {
        SignatureEvidence::ScriptSig => "scriptSig",
        SignatureEvidence::Witness => "witness",
        SignatureEvidence::ScriptSigAndWitness => "scriptSig+witness",
    }
}

/// Why signature material could not be interpreted (exhaustive).
fn unknown_reason(reason: SignatureUnknownReason) -> &'static str {
    match reason {
        SignatureUnknownReason::ScriptSigNotPushOnly => "scriptSig is not push-only",
    }
}

/// Renders a transaction diff; unchanged fields are absent by construction.
pub fn diff(d: &TransactionDiff) -> String {
    let mut out = String::new();
    if let Some(version) = d.version {
        out.push_str(&format!("version changed: new value {}\n", version.0));
    }
    if let Some(lock_time) = d.lock_time {
        out.push_str(&format!(
            "locktime changed: new value {}\n",
            lock_time.to_consensus_u32()
        ));
    }
    let mut any = d.version.is_some() || d.lock_time.is_some();
    out.push_str(&format!(
        "inputs: {} added, {} removed, {} changed\n",
        d.inputs.added.len(),
        d.inputs.removed.len(),
        d.inputs.changed.len()
    ));
    any |=
        !d.inputs.added.is_empty() || !d.inputs.removed.is_empty() || !d.inputs.changed.is_empty();
    for index in &d.inputs.added {
        out.push_str(&format!("  input {index}: added\n"));
    }
    for index in &d.inputs.removed {
        out.push_str(&format!("  input {index}: removed\n"));
    }
    for changed in &d.inputs.changed {
        let mut facts: Vec<String> = Vec::new();
        if let Some(previous_output) = &changed.previous_output {
            facts.push(format!("previous_output -> {previous_output}"));
        }
        if let Some(script_sig) = &changed.script_sig {
            facts.push(format!("scriptSig -> {script_sig}"));
        }
        if let Some(sequence) = changed.sequence {
            facts.push(format!("sequence -> {}", sequence.to_consensus_u32()));
        }
        if let Some(witness) = &changed.witness {
            facts.push(format!("witness -> {} item(s)", witness.len()));
        }
        out.push_str(&format!(
            "  input {}: {}\n",
            changed.index,
            facts.join("; ")
        ));
    }
    out.push_str(&format!(
        "outputs: {} added, {} removed, {} changed\n",
        d.outputs.added.len(),
        d.outputs.removed.len(),
        d.outputs.changed.len()
    ));
    any |= !d.outputs.added.is_empty()
        || !d.outputs.removed.is_empty()
        || !d.outputs.changed.is_empty();
    for index in &d.outputs.added {
        out.push_str(&format!("  output {index}: added\n"));
    }
    for index in &d.outputs.removed {
        out.push_str(&format!("  output {index}: removed\n"));
    }
    for changed in &d.outputs.changed {
        let mut facts: Vec<String> = Vec::new();
        if let Some(value) = changed.value {
            facts.push(format!("value -> {} sat", value.to_sat()));
        }
        if let Some(script_pubkey) = &changed.script_pubkey {
            facts.push(format!("scriptPubKey -> {script_pubkey}"));
        }
        out.push_str(&format!(
            "  output {}: {}\n",
            changed.index,
            facts.join("; ")
        ));
    }
    if !any {
        out.push_str("no differences\n");
    }
    out
}

/// Renders an assembled script.
pub fn script_assemble(report: &AssembleReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("hex: {}\n", report.hex));
    out.push_str(&format!("asm: {}\n", report.asm));
    out.push_str(&format!("size: {} bytes\n", report.size));
    out
}

/// Renders a disassembled script.
pub fn script_disassemble(report: &DisassembleReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("asm: {}\n", report.asm));
    out.push_str(&format!("size: {} bytes\n", report.size));
    out
}

/// Renders a script inspection: one line per parsed instruction.
pub fn script_inspect(report: &ScriptInspectReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "script ({} bytes): {}\n",
        report.size, report.script_hex
    ));
    for (index, item) in report.items.iter().enumerate() {
        out.push_str(&format!(
            "item {index}: offset {} opcode {}{}\n",
            item.offset,
            item.opcode,
            item_detail(item)
        ));
    }
    out
}

/// Detail suffix of one inspected instruction: name, pushed data, minimal
/// flag, or truncation.
fn item_detail(item: &crate::reports::ScriptItemReport) -> String {
    let mut detail = String::new();
    if let Some(name) = &item.name {
        detail.push_str(&format!(" {name}"));
    }
    if let Some(data_hex) = &item.data_hex {
        detail.push_str(&format!(
            " push {} bytes: {data_hex} minimal {}",
            data_hex.len() / 2,
            match item.minimal {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        ));
    }
    if item.truncated {
        detail.push_str(" TRUNCATED (data runs past the end of the script)");
    }
    detail
}

/// Renders a decoded address.
pub fn address_decode(decoded: &anvil_keys::DecodedAddress) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", decoded.profile));
    out.push_str(&format!("original: {}\n", decoded.original));
    out.push_str(&format!("type: {}\n", decoded.address_kind()));
    match &decoded.payload {
        anvil_keys::AddressPayload::PubkeyHash(hash) => {
            out.push_str(&format!("pubkey hash: {}\n", hash.as_slice().as_hex()))
        }
        anvil_keys::AddressPayload::ScriptHash(hash) => {
            out.push_str(&format!("script hash: {}\n", hash.as_slice().as_hex()))
        }
        anvil_keys::AddressPayload::Witness { version, program } => {
            out.push_str(&format!("witness version: {version}\n"));
            out.push_str(&format!(
                "witness program ({} bytes): {}\n",
                program.len(),
                program.as_slice().as_hex()
            ));
        }
    }
    out
}

/// Renders an encoded address.
pub fn address_encode(report: &AddressEncoded) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!("address: {}\n", report.address));
    out
}

/// Renders a key inspection; secret bytes never appear.
pub fn key(report: &KeyInspectReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("input kind: {}\n", report.input_kind));
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!(
        "compressed: {}\n",
        match report.compressed {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not carried by this encoding",
        }
    ));
    out.push_str(&format!(
        "pubkey (compressed): {}\n",
        report.pubkey_compressed
    ));
    out.push_str(&format!(
        "pubkey (uncompressed): {}\n",
        report.pubkey_uncompressed
    ));
    out.push_str(&format!(
        "hash160 (compressed): {}\n",
        report.hash160_compressed
    ));
    out.push_str(&format!(
        "hash160 (uncompressed): {}\n",
        report.hash160_uncompressed
    ));
    out.push_str(&format!(
        "addresses:\n  p2pkh (compressed key): {}\n  p2pkh (uncompressed key): {}\n  p2wpkh: {}\n  p2sh-p2wpkh: {}\n  p2tr (untweaked internal key): {}\n",
        report.addresses.p2pkh_compressed_key,
        report.addresses.p2pkh_uncompressed_key,
        report.addresses.p2wpkh,
        report.addresses.p2sh_p2wpkh,
        report.addresses.p2tr
    ));
    if let Some(extended) = &report.extended {
        out.push_str(&format!(
            "bip32:\n  depth: {}\n  parent fingerprint: {}\n  child number: {} (raw {}, hardened {})\n  chain code: {}\n  pubkey: {}\n",
            extended.depth,
            extended.parent_fingerprint,
            extended.child_number,
            extended.child_number_raw,
            if extended.hardened { "yes" } else { "no" },
            extended.chain_code,
            extended.pubkey
        ));
    }
    out.push_str(&secret_note(report.has_secret_material));
    out
}

/// The secret-presence note: a flag, never the bytes.
fn secret_note(has_secret_material: bool) -> String {
    if has_secret_material {
        String::from("secret material: present, never printed\n")
    } else {
        String::from("secret material: none\n")
    }
}

/// Renders a hex payload field; the empty payload gets a named placeholder
/// instead of an empty column.
fn hex_field(hex: &str) -> &str {
    if hex.is_empty() { "(empty)" } else { hex }
}
