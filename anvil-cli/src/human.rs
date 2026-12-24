//! Human rendering: line-based, one fact per line, exact values.
//!
//! - Money renders only as integer satoshis with a unit label; no float BTC.
//! - Byte payloads render as hex with a byte-count prefix.
//! - Everything shown mirrors a field of the corresponding report struct; the
//!   JSON output of the same command remains the machine-readable form.

use crate::reports::{
    AddressCompareReport, AddressEncoded, AddressVerdictReport, AssembleReport, DisassembleReport,
    DustReport, DustVerdictReport, FeeReport, KeyDecompressReport, KeyDeriveReport,
    KeyInspectReport, MessageSignReport, ScriptInspectReport, SighashExplainReport,
};
use anvil_chain::ChainProfile;
use anvil_core::{
    DecodeReport, SignatureEvidence, SignatureStatus, SignatureUnknownReason, StructureReport,
    TransactionDiff, ValidityReport, VarInt,
};
use bitcoin::hex::DisplayHex;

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

/// Renders the dust report: one verdict line per output, exact satoshis.
pub fn dust(report: &DustReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    for row in &report.outputs {
        match &row.verdict {
            DustVerdictReport::NotDust => out.push_str(&format!(
                "output {}: value {} sat, not dust\n",
                row.index, row.value_sat
            )),
            DustVerdictReport::Dust {
                minimal_non_dust_sat,
            } => out.push_str(&format!(
                "output {}: value {} sat, dust (minimum non-dust value: {} sat)\n",
                row.index, row.value_sat, minimal_non_dust_sat
            )),
        }
    }
    out
}

/// Renders the address comparison: each side's facts, then the verdict.
pub fn address_compare(report: &AddressCompareReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!(
        "address a: {} ({})\n",
        report.address_a.original, report.address_a.kind
    ));
    out.push_str(&format!(
        "address b: {} ({})\n",
        report.address_b.original, report.address_b.kind
    ));
    match &report.verdict {
        AddressVerdictReport::SameRecipient { kind, payload_hex } => out.push_str(&format!(
            "verdict: same recipient ({kind}, payload {payload_hex})\n"
        )),
        AddressVerdictReport::SameKindDifferentPayload { kind } => {
            out.push_str(&format!("verdict: same kind, different payload ({kind})\n"))
        }
        AddressVerdictReport::DifferentKind { kind_a, kind_b } => out.push_str(&format!(
            "verdict: different kinds ({kind_a} vs {kind_b})\n"
        )),
    }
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

/// Renders an `anvil sign message` report: the Core-format base64 signature
/// and the signing address, one fact per line.
pub fn message_sign(report: &MessageSignReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("signature: {}\n", report.signature));
    out.push_str(&format!("address: {}\n", report.address));
    out.push_str(&format!("profile: {}\n", report.profile));
    out
}

/// Renders an `anvil key decompress` report.
pub fn key_decompress(report: &KeyDecompressReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "pubkey (uncompressed): {}\n",
        report.pubkey_uncompressed
    ));
    out
}

/// Renders an `anvil key derive` report. The xprv line is secret key
/// material by design (the command derives keys for CLI composition); the
/// output is local-only, never for logs or telemetry.
pub fn key_derive(report: &KeyDeriveReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("xprv: {}\n", report.xprv));
    out.push_str(&format!("fingerprint: {}\n", report.fingerprint));
    out.push_str(&format!(
        "parent fingerprint: {}\n",
        report.parent_fingerprint
    ));
    out
}

/// Renders a hex payload field; the empty payload gets a named placeholder
/// instead of an empty column.
fn hex_field(hex: &str) -> &str {
    if hex.is_empty() { "(empty)" } else { hex }
}

/// Renders the node probe report: one fact per line. The full report also
/// goes to stderr as JSON (the same channel split `psbt sign` uses), so
/// every rendered fact mirrors a DTO field.
pub fn probe(report: &crate::reports::NodeProbeReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!(
        "target: {}:{} (magic {})\n",
        report.host, report.port, report.magic
    ));
    match &report.outcome {
        crate::reports::NodeProbeOutcome::Unreachable { cause } => {
            out.push_str("verdict: unreachable\n");
            out.push_str(&format!("cause: {}\n", cause.cause_text()));
        }
        crate::reports::NodeProbeOutcome::Handshaked {
            connect_latency_us,
            peer,
            wtxidrelay,
            sendaddrv2,
            ping_received,
        } => {
            out.push_str("verdict: reachable\n");
            out.push_str(&format!("protocol version: {}\n", peer.protocol_version));
            out.push_str(&format!("user agent: {}\n", peer.user_agent));
            out.push_str(&format!("services: {}\n", peer.services_named));
            out.push_str(&format!("start height: {}\n", peer.start_height));
            out.push_str(&format!("relay: {}\n", yes_no(peer.relay)));
            out.push_str(&format!("wtxidrelay: {}\n", yes_no(*wtxidrelay)));
            out.push_str(&format!("sendaddrv2: {}\n", yes_no(*sendaddrv2)));
            out.push_str(&format!("ping answered: {}\n", yes_no(*ping_received)));
            out.push_str(&format!("connect latency: {connect_latency_us} us\n"));
        }
    }
    out
}

/// The yes/no rendering every boolean fact line uses.
fn yes_no(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

/// Renders a full-field PSBT inspection: global map, every input and output
/// field, the per-input missing-for-signing/finalization report, and the fee
/// view over the PSBT's own UTXO values. One fact per line; money only as
/// integer satoshis.
pub fn psbt_inspect(report: &anvil_psbt::InspectReport, fee: &FeeReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "psbt: txid {} version {} locktime {} psbt-version {}\n",
        report.global.txid,
        report.global.version,
        report.global.locktime,
        report.global.psbt_version
    ));
    if !report.global.xpubs.is_empty() {
        out.push_str(&format!("xpubs: {}\n", report.global.xpubs.len()));
        for xpub in &report.global.xpubs {
            out.push_str(&format!(
                "  xpub: {} fingerprint {} path {}\n",
                xpub.xpub, xpub.fingerprint, xpub.derivation_path
            ));
        }
    }
    raw_fields_section(&mut out, "unknown", &report.global.unknown);
    raw_fields_section(&mut out, "proprietary", &report.global.proprietary);
    out.push_str(&format!(
        "unsigned tx: {}\n",
        hex_field(&report.global.unsigned_tx_hex)
    ));
    out.push_str(&format!("inputs: {}\n", report.inputs.len()));
    for (index, input) in report.inputs.iter().enumerate() {
        out.push_str(&format!(
            "input {index}: type {}\n",
            report.missing.inputs[index].input_type
        ));
        out.push_str(&format!(
            "  outpoint: {}:{} sequence {}\n",
            input.outpoint.txid, input.outpoint.vout, input.sequence
        ));
        for warning in &input.warnings {
            match warning {
                // - Unreachable through this CLI today: the psbt inspect
                //   fee seam refuses the substituted non-witness UTXO
                //   (exit 3) before any rendering.
                // - The arm stays exhaustive over the report type, so a
                //   future renderer caller stays covered.
                anvil_psbt::InputWarning::NonWitnessUtxoTxidMismatch {
                    outpoint_txid,
                    utxo_txid,
                } => out.push_str(&format!(
                    "  warning: embedded non-witness utxo is not the outpoint's transaction (outpoint {outpoint_txid}, utxo {utxo_txid})\n"
                )),
            }
        }
        utxo_line(&mut out, "witness utxo", input.witness_utxo.as_ref());
        if let Some(non_witness) = &input.non_witness_utxo {
            out.push_str(&format!(
                "  non-witness utxo: {}:{} value {} sat\n",
                non_witness.txid, non_witness.vout, non_witness.spent_output.value_sat
            ));
            script_lines(
                &mut out,
                "    spent scriptPubKey",
                &non_witness.spent_output.script,
            );
        }
        script_line(&mut out, "  redeem script", input.redeem_script.as_ref());
        script_line(&mut out, "  witness script", input.witness_script.as_ref());
        if !input.bip32_derivation.is_empty() {
            out.push_str(&format!(
                "  bip32 derivations: {}\n",
                input.bip32_derivation.len()
            ));
            for origin in &input.bip32_derivation {
                out.push_str(&format!(
                    "    pubkey {} fingerprint {} path {} p2pkh {}\n",
                    origin.pubkey, origin.fingerprint, origin.derivation_path, origin.p2pkh_address
                ));
            }
        }
        out.push_str(&format!("  partial sigs: {}\n", input.partial_sigs.count));
        for entry in &input.partial_sigs.entries {
            out.push_str(&format!(
                "    pubkey {} signature {}\n",
                entry.pubkey, entry.signature_hex
            ));
        }
        if let Some(sighash) = &input.sighash_type {
            out.push_str(&format!(
                "  sighash type: {} ({})\n",
                sighash.standard_name.as_deref().unwrap_or("non-standard"),
                sighash.raw
            ));
        }
        if let Some(taproot) = &input.taproot {
            taproot_input_lines(&mut out, "  ", taproot);
        }
        script_line(
            &mut out,
            "  final scriptSig",
            input.final_script_sig.as_ref(),
        );
        if let Some(witness) = &input.final_script_witness {
            out.push_str(&format!(
                "  final scriptWitness: {} item(s)\n",
                witness.items.len()
            ));
            for (item_index, item) in witness.items.iter().enumerate() {
                out.push_str(&format!("    item {item_index}: {item}\n"));
            }
        }
        raw_fields_section(&mut out, "  unknown", &input.unknown);
        raw_fields_section(&mut out, "  proprietary", &input.proprietary);
        let missing = &report.missing.inputs[index];
        out.push_str(&format!(
            "  missing for signing: {}\n",
            missing_fields_label(&missing.missing_for_signing)
        ));
        out.push_str(&format!(
            "  missing for finalization: {}\n",
            missing_fields_label(&missing.missing_for_finalization)
        ));
    }
    out.push_str(&format!("outputs: {}\n", report.outputs.len()));
    for (index, output) in report.outputs.iter().enumerate() {
        out.push_str(&format!("output {index}: value {} sat\n", output.value_sat));
        script_lines(&mut out, "  scriptPubKey", &output.script_pubkey);
        if let Some(address) = &output.address {
            out.push_str(&format!("  address: {address}\n"));
        }
        script_line(&mut out, "  redeem script", output.redeem_script.as_ref());
        script_line(&mut out, "  witness script", output.witness_script.as_ref());
        if !output.bip32_derivation.is_empty() {
            out.push_str(&format!(
                "  bip32 derivations: {}\n",
                output.bip32_derivation.len()
            ));
        }
        if let Some(taproot) = &output.taproot {
            taproot_output_lines(&mut out, "  ", taproot);
        }
        raw_fields_section(&mut out, "  unknown", &output.unknown);
        raw_fields_section(&mut out, "  proprietary", &output.proprietary);
    }
    out.push_str(&fee_line(fee));
    out
}

/// One UTXO line with its script detail below it.
fn utxo_line(out: &mut String, label: &str, utxo: Option<&anvil_psbt::UtxoReport>) {
    let Some(utxo) = utxo else { return };
    out.push_str(&format!("  {label}: value {} sat\n", utxo.value_sat));
    script_lines(out, "    script", &utxo.script);
    if let Some(address) = &utxo.address {
        out.push_str(&format!("    address: {address}\n"));
    }
}

/// Script hex plus asm, indented under `label`.
fn script_lines(out: &mut String, label: &str, script: &anvil_psbt::ScriptReport) {
    out.push_str(&format!(
        "{label} ({} bytes): {}\n",
        script.hex.len() / 2,
        script.hex
    ));
    out.push_str(&format!("{label} asm: {}\n", script.asm));
}

/// One script line, or nothing when the field is absent.
fn script_line(out: &mut String, label: &str, script: Option<&anvil_psbt::ScriptReport>) {
    let Some(script) = script else { return };
    out.push_str(&format!(
        "{label} ({} bytes): {}\n",
        script.hex.len() / 2,
        script.hex
    ));
    if !script.asm.is_empty() {
        out.push_str(&format!("{label} asm: {}\n", script.asm));
    }
}

/// One raw key/value field block (unknown or proprietary fields), or nothing
/// when the list is empty.
fn raw_fields_section(out: &mut String, label: &str, fields: &[anvil_psbt::RawField]) {
    if fields.is_empty() {
        return;
    }
    out.push_str(&format!("{label} fields: {}\n", fields.len()));
    for field in fields {
        out.push_str(&format!(
            "  key type {} key {} value {}\n",
            field.key_type, field.key_hex, field.value_hex
        ));
    }
}

/// Taproot input field lines; only meaningful fields are rendered.
fn taproot_input_lines(out: &mut String, indent: &str, taproot: &anvil_psbt::TaprootInputReport) {
    out.push_str(&format!(
        "{indent}taproot: script sigs {} scripts {} key origins {}\n",
        taproot.script_sig_count, taproot.script_count, taproot.key_origin_count
    ));
    if let Some(internal_key) = &taproot.internal_key {
        out.push_str(&format!("{indent}  internal key: {internal_key}\n"));
    }
    if let Some(key_sig) = &taproot.key_sig {
        out.push_str(&format!("{indent}  key sig: {key_sig}\n"));
    }
    if let Some(merkle_root) = &taproot.merkle_root {
        out.push_str(&format!("{indent}  merkle root: {merkle_root}\n"));
    }
}

/// Taproot output field lines.
fn taproot_output_lines(out: &mut String, indent: &str, taproot: &anvil_psbt::TaprootOutputReport) {
    out.push_str(&format!(
        "{indent}taproot: tree {} key origins {}\n",
        if taproot.has_tap_tree {
            "present"
        } else {
            "none"
        },
        taproot.key_origin_count
    ));
    if let Some(internal_key) = &taproot.internal_key {
        out.push_str(&format!("{indent}  internal key: {internal_key}\n"));
    }
}

/// The missing-field list, or the named "none" so an empty requirement set
/// is explicit rather than an empty column.
fn missing_fields_label(fields: &[anvil_psbt::MissingField]) -> String {
    if fields.is_empty() {
        return String::from("none");
    }
    fields
        .iter()
        .map(|field| field.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders a sighash explanation: the digest, its algorithm and decomposed
/// type, the per-field commitment coverage, and the verification verdict when
/// one was requested. Not-computed and not-verifiable render as explicit
/// states; nothing is claimed that was not checked (spec sections 7 and 12).
pub fn sighash_explain(report: &SighashExplainReport) -> String {
    match report {
        SighashExplainReport::Explained {
            explanation,
            verdict,
        } => {
            let mut out = String::new();
            out.push_str(&format!("digest: {}\n", explanation.digest_hex));
            out.push_str(&format!(
                "algorithm: {}\n",
                algorithm_label(explanation.algorithm)
            ));
            out.push_str(&format!(
                "sighash type: {} (0x{:02x})\n",
                explanation.sighash_type,
                explanation.sighash_type.to_consensus_u32()
            ));
            out.push_str(&format!(
                "commits to inputs: {}\n",
                coverage_label(&explanation.coverage.inputs)
            ));
            out.push_str(&format!(
                "commits to outputs: {}\n",
                coverage_label(&explanation.coverage.outputs)
            ));
            out.push_str(&format!(
                "commits to sequences: {}\n",
                coverage_label(&explanation.coverage.sequences)
            ));
            out.push_str(&format!(
                "commits to version: {}\n",
                coverage_label(&explanation.coverage.version)
            ));
            out.push_str(&format!(
                "commits to locktime: {}\n",
                coverage_label(&explanation.coverage.locktime)
            ));
            if let Some(script_code) = &explanation.script_code_hex {
                out.push_str(&format!(
                    "script code ({} bytes): {script_code}\n",
                    script_code.len() / 2
                ));
            }
            if let Some(amount) = explanation.prevout_amount {
                out.push_str(&format!("prevout amount: {} sat\n", amount.to_sat()));
            }
            if let Some(script) = &explanation.prevout_script_hex {
                out.push_str(&format!(
                    "prevout script ({} bytes): {script}\n",
                    script.len() / 2
                ));
            }
            if let Some(verdict) = verdict {
                out.push_str(&format!("verdict: {}\n", verdict_label(*verdict)));
            }
            out
        }
        SighashExplainReport::TaprootNeedsPrevouts { input, missing } => {
            let mut out = String::new();
            out.push_str("digest: not computed\n");
            out.push_str(&format!(
                "reason: taproot input {input} commits to every prevout's amount and scriptPubKey; {missing} needed prevout(s) were not supplied\n"
            ));
            out.push_str(
                "supply --prevout TXID:VOUT:SATS:SCRIPT for every input to compute the digest\n",
            );
            out
        }
    }
}

/// The algorithm as a lowercase label.
fn algorithm_label(algorithm: anvil_core::SighashAlgorithm) -> String {
    match algorithm {
        anvil_core::SighashAlgorithm::Legacy => String::from("legacy"),
        anvil_core::SighashAlgorithm::SegwitV0 => String::from("segwit v0"),
        anvil_core::SighashAlgorithm::Taproot => String::from("taproot"),
    }
}

/// One coverage fact: all positions, a half-open range, or none.
fn coverage_label(coverage: &anvil_core::FieldCoverage) -> String {
    match coverage {
        anvil_core::FieldCoverage::All => String::from("all"),
        anvil_core::FieldCoverage::Range { start, end } => format!("positions {start}..{end}"),
        anvil_core::FieldCoverage::None => String::from("none"),
    }
}

/// One verification verdict line. `Invalid` names the reason; `NotVerifiable`
/// is an explicit not-checked state, never a failure claim.
fn verdict_label(verdict: anvil_core::SignatureValidity) -> String {
    match verdict {
        anvil_core::SignatureValidity::Valid => String::from("valid"),
        anvil_core::SignatureValidity::Invalid { reason } => match reason {
            anvil_core::InvalidReason::EcdsaMismatch => {
                String::from("invalid (ECDSA signature does not verify)")
            }
            anvil_core::InvalidReason::SchnorrMismatch => {
                String::from("invalid (Schnorr signature does not verify)")
            }
            anvil_core::InvalidReason::SighashTypeMismatch {
                signature_type,
                requested,
            } => format!(
                "invalid (signature carries sighash type 0x{signature_type:x}, requested 0x{requested:x})"
            ),
        },
        anvil_core::SignatureValidity::NotVerifiable { why } => match why {
            anvil_core::NotVerifiableReason::SignatureEncoding => {
                String::from("not verifiable (signature material is unparsable)")
            }
            anvil_core::NotVerifiableReason::PubkeyEncoding => {
                String::from("not verifiable (public key is unparsable)")
            }
        },
    }
}

/// Renders the `anvil rpc check` report: one fact per line, the chain
/// match as its own verdict line.
pub fn rpc_check(report: &crate::reports::RpcCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!("node: {}:{}\n", report.host, report.port));
    out.push_str(&format!("chain expected: {}\n", report.chain_expected));
    out.push_str(&format!("chain reported: {}\n", report.chain_reported));
    out.push_str(&format!("chains match: {}\n", yes_no(report.chains_match)));
    out.push_str(&format!("blocks: {}\n", report.blocks));
    out.push_str(&format!("headers: {}\n", report.headers));
    out.push_str(&format!("best block: {}\n", report.best_block_hash));
    out.push_str(&format!(
        "initial block download: {}\n",
        yes_no(report.initial_block_download)
    ));
    out
}

/// Renders the `anvil rpc utxos` report: one block per outpoint.
pub fn rpc_utxos(report: &crate::reports::RpcUtxosReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!("node: {}:{}\n", report.host, report.port));
    out.push_str(&format!("outpoints: {}\n", report.utxos.len()));
    for utxo in &report.utxos {
        out.push_str(&format!("outpoint: {}\n", utxo.outpoint));
        match &utxo.state {
            crate::reports::RpcUtxoState::Unspent {
                amount_sats,
                script_type,
                script_pubkey_hex,
                confirmations,
            } => {
                out.push_str("  status: unspent\n");
                out.push_str(&format!("  amount: {amount_sats} sat\n"));
                out.push_str(&format!("  script type: {script_type}\n"));
                out.push_str(&format!(
                    "  scriptPubKey ({} bytes): {}\n",
                    script_pubkey_hex.len() / 2,
                    hex_field(script_pubkey_hex)
                ));
                out.push_str(&format!("  confirmations: {confirmations}\n"));
            }
            crate::reports::RpcUtxoState::Absent => {
                out.push_str("  status: absent (spent, or unknown to the node)\n");
            }
        }
    }
    out
}

/// Renders the `anvil rpc fee` report.
pub fn rpc_fee(report: &crate::reports::RpcFeeReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!("target: {} blocks\n", report.target_blocks));
    out.push_str(&format!("feerate: {} sat/kvB\n", report.sat_per_kvbyte));
    out.push_str(&format!(
        "feerate floor: {} sat/vB\n",
        report.sat_per_vbyte_floor
    ));
    out.push_str(&format!("horizon: {} blocks\n", report.blocks));
    out
}

/// Renders the `anvil rpc broadcast` report: the full pre-broadcast
/// display of spec section 16, plus the outcome line.
pub fn rpc_broadcast(report: &crate::reports::RpcBroadcastReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("network: {}\n", report.profile));
    out.push_str(&format!("txid: {}\n", report.txid));
    out.push_str(&format!(
        "raw transaction ({} bytes): {}\n",
        report.raw_tx_hex.len() / 2,
        hex_field(&report.raw_tx_hex)
    ));
    out.push_str(&format!("inputs: {}\n", report.inputs.len()));
    for input in &report.inputs {
        out.push_str(&format!(
            "input {}: previous {}:{} sequence {} rbf {}\n",
            input.index,
            input.previous_txid,
            input.previous_vout,
            input.sequence,
            yes_no(input.rbf)
        ));
    }
    out.push_str(&format!("outputs: {}\n", report.outputs.len()));
    for output in &report.outputs {
        out.push_str(&format!(
            "output {}: {} sat type {}",
            output.index, output.value_sats, output.script_type
        ));
        match &output.address {
            Some(address) => out.push_str(&format!(" address {address}\n")),
            None => out.push_str(" address none (script has no address form)\n"),
        }
        out.push_str(&format!(
            "  scriptPubKey ({} bytes): {}\n",
            output.script_pubkey_hex.len() / 2,
            hex_field(&output.script_pubkey_hex)
        ));
    }
    match report.total_in_sats {
        Some(total_in) => out.push_str(&format!("total in: {total_in} sat\n")),
        None => out.push_str("total in: unknown (missing prevout values)\n"),
    }
    out.push_str(&format!("total out: {} sat\n", report.total_out_sats));
    out.push_str(&format!("fee: {}\n", fee_line(&report.fee)));
    out.push_str(&format!(
        "signatures: {}\n",
        signature_layer_line(&report.signatures)
    ));
    if report.warnings.is_empty() {
        out.push_str("warnings: none\n");
    } else {
        out.push_str(&format!("warnings: {}\n", report.warnings.len()));
        for warning in &report.warnings {
            match warning {
                crate::reports::RpcBroadcastWarning::DustOutput {
                    index,
                    minimal_non_dust_sats,
                } => out.push_str(&format!(
                    "  output {index}: dust (below the {minimal_non_dust_sats}-sat standard bound)\n"
                )),
            }
        }
    }
    match &report.outcome {
        crate::reports::RpcBroadcastOutcome::DryRun => {
            out.push_str("outcome: dry run (nothing sent; repeat with --yes to send)\n");
        }
        crate::reports::RpcBroadcastOutcome::Sent { txid, preflight } => {
            out.push_str("connection check: passed\n");
            out.push_str(&check_fact_lines(preflight));
            out.push_str("outcome: sent\n");
            out.push_str(&format!("sent txid: {txid}\n"));
        }
        crate::reports::RpcBroadcastOutcome::Refused { refusal } => {
            out.push_str("outcome: refused (nothing sent)\n");
            match refusal {
                crate::reports::RpcBroadcastRefusal::ChainMismatch { preflight } => {
                    out.push_str(&format!(
                        "refusal: chain mismatch (the node runs {}, the profile requires {})\n",
                        preflight.chain_reported, preflight.chain_expected
                    ));
                    out.push_str(&check_fact_lines(preflight));
                }
                crate::reports::RpcBroadcastRefusal::Unreachable { detail } => {
                    out.push_str("refusal: the node could not be reached or verified\n");
                    out.push_str(&format!("detail: {detail}\n"));
                }
            }
            out.push_str(&format!(
                "next action: run anvil rpc check --profile {} for the full probe\n",
                report.profile
            ));
        }
    }
    out
}

/// The pre-flight's fact lines, shared by the sent and refused
/// outcomes: the destination node as dialed, both chain names, and the
/// tip facts the check gathered. One fact per line, the check render's
/// vocabulary.
fn check_fact_lines(report: &crate::reports::RpcCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("node: {}:{}\n", report.host, report.port));
    out.push_str(&format!("chain expected: {}\n", report.chain_expected));
    out.push_str(&format!("chain reported: {}\n", report.chain_reported));
    out.push_str(&format!("blocks: {}\n", report.blocks));
    out.push_str(&format!("headers: {}\n", report.headers));
    out.push_str(&format!(
        "initial block download: {}\n",
        yes_no(report.initial_block_download)
    ));
    out
}

/// The signature-layer summary line: per-input statuses, compact.
fn signature_layer_line(layer: &anvil_core::SignatureLayer) -> String {
    match layer {
        anvil_core::SignatureLayer::NotReached => {
            String::from("not reached (earlier validity layer failed)")
        }
        anvil_core::SignatureLayer::PerInput(statuses) => {
            let mut parts: Vec<String> = Vec::new();
            for (index, status) in statuses.iter().enumerate() {
                parts.push(match status {
                    anvil_core::SignatureStatus::Signed { evidence: _ } => {
                        format!("{index}: signed material present (unverified)")
                    }
                    anvil_core::SignatureStatus::Unsigned => format!("{index}: unsigned"),
                    anvil_core::SignatureStatus::Unknown { reason: _ } => {
                        format!("{index}: unknown material")
                    }
                });
            }
            parts.join(", ")
        }
    }
}

/// Renders the BIP 125 replacement check: the event (candidate, replaced
/// set, relay parameter) and the verdict with every failure's evidence.
/// Both allowed and rejected are analysis results; the undecidable state
/// names the missing prevout outpoints.
pub fn rbf_check(report: &crate::reports::RbfCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!(
        "incremental relay: {} sat/vbyte\n",
        report.incremental_relay_sat_per_vbyte
    ));
    out.push_str(&format!(
        "candidate: {} vsize {} vbytes fee {}\n",
        report.candidate.txid,
        report.candidate.vsize,
        fee_line(&report.candidate.fee).trim_end()
    ));
    for (index, row) in report.replaced.iter().enumerate() {
        out.push_str(&format!(
            "replaced {index}: {} vsize {} vbytes, {}",
            row.txid,
            row.vsize,
            fee_line(&row.fee)
        ));
    }
    match &report.verdict {
        crate::reports::RbfVerdictReport::Allowed => out.push_str("verdict: allowed\n"),
        crate::reports::RbfVerdictReport::Rejected { failures } => {
            out.push_str("verdict: rejected\n");
            for failure in failures {
                out.push_str(&failure_line(failure));
            }
        }
        crate::reports::RbfVerdictReport::FeeUndecidable { missing_prevouts } => {
            out.push_str(&format!(
                "verdict: fee undecidable (fee rules undecided; {} prevout value(s) missing)\n",
                missing_prevouts.len()
            ));
            for outpoint in missing_prevouts {
                out.push_str(&format!("missing prevout: {outpoint}\n"));
            }
        }
    }
    out
}

/// One failed BIP 125 rule with its evidence, same facts as the JSON.
fn failure_line(failure: &crate::reports::RbfFailureReport) -> String {
    match failure {
        crate::reports::RbfFailureReport::ReplacedTxNotSignaled { txids } => {
            format!(
                "failure: replaced_tx_not_signaled (txids: {})\n",
                txids.join(", ")
            )
        }
        crate::reports::RbfFailureReport::NoConflicts => {
            String::from("failure: no_conflicts (the candidate replaces nothing)\n")
        }
        crate::reports::RbfFailureReport::AbsoluteFee {
            candidate_fee_sat,
            minimum_fee_sat,
        } => format!(
            "failure: absolute_fee (candidate {candidate_fee_sat} sat, minimum {minimum_fee_sat} sat)\n"
        ),
        crate::reports::RbfFailureReport::FeeRate {
            candidate_fee_sat,
            minimum_fee_sat,
        } => format!(
            "failure: fee_rate (candidate {candidate_fee_sat} sat, minimum {minimum_fee_sat} sat)\n"
        ),
        crate::reports::RbfFailureReport::ConflictCount { count, max } => {
            format!("failure: conflict_count (count {count}, max {max})\n")
        }
        crate::reports::RbfFailureReport::NewUnconfirmedInputs { outpoints } => format!(
            "failure: new_unconfirmed_inputs (outpoints: {})\n",
            outpoints.join(", ")
        ),
    }
}

/// Renders the CPFP package analysis: members, target, effective rate,
/// and the exact lift requirement.
pub fn cpfp(report: &crate::reports::CpfpCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("profile: {}\n", report.profile));
    out.push_str(&format!(
        "target: {} sat/vbyte\n",
        report.target_sat_per_vbyte
    ));
    out.push_str(&format!(
        "child: {} vsize {} vbytes, {}",
        report.child.txid,
        report.child.vsize,
        fee_line(&report.child.fee)
    ));
    for (index, row) in report.parents.iter().enumerate() {
        out.push_str(&format!(
            "parent {index}: {} vsize {} vbytes, {}",
            row.txid,
            row.vsize,
            fee_line(&row.fee)
        ));
    }
    match &report.verdict {
        crate::reports::CpfpVerdictReport::Analyzed {
            effective_fee_rate,
            lift,
        } => {
            out.push_str("verdict: analyzed\n");
            out.push_str(&format!(
                "effective fee rate: {} sat over {} vbytes ({} sat/vbyte floor)\n",
                effective_fee_rate.fee_sats,
                effective_fee_rate.vsize,
                effective_fee_rate.sat_per_vbyte_floor
            ));
            match lift {
                crate::reports::LiftReport::AlreadyAtTarget => {
                    out.push_str("lift: already at target\n");
                }
                crate::reports::LiftReport::Requires { additional_fee_sat } => {
                    out.push_str(&format!("lift: requires {additional_fee_sat} more sat\n"))
                }
            }
        }
        crate::reports::CpfpVerdictReport::FeeUnknown { missing_prevouts } => {
            out.push_str(&format!(
                "verdict: fee unknown (package rate and lift undecided; {} prevout value(s) missing)\n",
                missing_prevouts.len()
            ));
            for outpoint in missing_prevouts {
                out.push_str(&format!("missing prevout: {outpoint}\n"));
            }
        }
    }
    out
}

/// Renders the replay exposure: the profile pair, what the transactions
/// share, how their outputs relate, and the structural verdict.
pub fn replay_check(report: &crate::reports::ReplayCheckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "profiles: {} vs {}\n",
        report.first_profile, report.second_profile
    ));
    out.push_str(&format!(
        "shared outpoints: {}\n",
        report.shared_outpoints.len()
    ));
    for (index, outpoint) in report.shared_outpoints.iter().enumerate() {
        out.push_str(&format!("outpoint {index}: {outpoint}\n"));
    }
    match &report.outputs_relation {
        crate::reports::OutputsRelationReport::Identical => out.push_str("outputs: identical\n"),
        crate::reports::OutputsRelationReport::Changed => out.push_str("outputs: changed\n"),
        crate::reports::OutputsRelationReport::Appended { appended } => {
            out.push_str("outputs: appended\n");
            for (index, output) in appended.iter().enumerate() {
                let shape = match output {
                    crate::reports::AppendedOutputReport::CanonicalMark => "canonical-mark",
                    crate::reports::AppendedOutputReport::OtherOpReturn => "other-op-return",
                    crate::reports::AppendedOutputReport::Other => "other",
                };
                out.push_str(&format!("appended {index}: {shape}\n"));
            }
        }
    }
    match &report.verdict {
        crate::reports::ReplayVerdictReport::Distinct => {
            out.push_str("verdict: distinct (no shared outpoint)\n");
        }
        crate::reports::ReplayVerdictReport::SameTx => {
            out.push_str("verdict: same-tx (one transaction, rebroadcast is a no-op)\n");
        }
        crate::reports::ReplayVerdictReport::ReplayablePair => {
            out.push_str("verdict: replayable-pair (shared outpoints, no mark)\n");
        }
        crate::reports::ReplayVerdictReport::Marked { coverage } => {
            out.push_str(&format!(
                "verdict: marked (canonical marks {}, other marks {})\n",
                coverage.canonical_marks, coverage.other_marks
            ));
            out.push_str(
                "note: structural fact only; the chain-restriction effect is unverified (DESIGN.md chain profiles)\n",
            );
        }
    }
    out
}

/// Renders the Electrum fetch: the server and mode, the first-use pin
/// announcement, one fact block per transaction, and the paste-ready
/// block for the web page's Paste-offline method (the CLI did the
/// network leg; the page computes offline).
pub fn electrum_fetch(report: &crate::reports::ElectrumFetchReport) -> String {
    let mut out = String::new();
    let mode_line = match &report.transport {
        crate::reports::ElectrumTransportMode::Tls { verification } => match verification {
            crate::reports::ElectrumVerificationReport::Tofu => {
                "TLS, TOFU certificate pinning".to_owned()
            }
            crate::reports::ElectrumVerificationReport::PinnedCert => {
                "TLS, certificate pinned by --cert".to_owned()
            }
            crate::reports::ElectrumVerificationReport::Unverified => {
                "TLS, server certificate NOT verified (--no-verify)".to_owned()
            }
        },
        crate::reports::ElectrumTransportMode::Plain => "plaintext TCP, unencrypted".to_owned(),
    };
    out.push_str(&format!("server: {} ({mode_line})\n", report.server));
    if let Some(pin) = &report.new_pin {
        out.push_str(&format!(
            "new server pin recorded on first use: {}{}\n",
            pin.fingerprint,
            if pin.publicly_verified {
                " (chains to a public certificate authority)"
            } else {
                " (self-signed or private authority: verify it with the server operator; a later mismatch refuses)"
            }
        ));
    }
    for row in &report.rows {
        match &row.state {
            crate::reports::ElectrumFetchState::Fetched { raw_hex } => {
                out.push_str(&format!("transaction {}:\n", row.txid));
                out.push_str(&format!("{raw_hex}\n"));
            }
            crate::reports::ElectrumFetchState::Failed { cause } => {
                let line = match cause {
                    crate::reports::ElectrumFetchCauseRow::Rpc { code, message } => {
                        format!("server refused it (error {code}): {message}")
                    }
                    crate::reports::ElectrumFetchCauseRow::NotTransactionHex => {
                        "the reply was not transaction hex".to_owned()
                    }
                    crate::reports::ElectrumFetchCauseRow::WrongTransaction { actual_txid } => {
                        format!("the server sent a different transaction ({actual_txid})")
                    }
                };
                out.push_str(&format!("transaction {}: refused: {line}\n", row.txid));
            }
        }
    }
    let fetched: Vec<&str> = report
        .rows
        .iter()
        .filter_map(|row| match &row.state {
            crate::reports::ElectrumFetchState::Fetched { raw_hex } => Some(raw_hex.as_str()),
            crate::reports::ElectrumFetchState::Failed { cause: _ } => None,
        })
        .collect();
    if !fetched.is_empty() {
        out.push_str(
            "paste-ready block for the web page (Paste-offline method, one transaction per line):\n",
        );
        for hex in fetched {
            out.push_str(&format!("{hex}\n"));
        }
    }
    out
}
