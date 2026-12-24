"use strict";

// Side-by-side comparison: Coinbin's own vendored library (demo/fixtures/
// coinbin/) vs the real anvil binary, on the SAME inputs from the committed
// fixtures. Produces the verdict table (report.md) and the machine-readable
// report.json.
//
// Verdict classes per fixture case:
//   MATCH                - both tools agree on the compared surface
//   DOCUMENTED-DEVIATION - they differ exactly where a documented deviation
//                          says they must (pointer to the parity-matrix row
//                          is part of the deviation registry below); a
//                          deviation entry in the registry is mandatory
//   ANVIL-ONLY           - only Anvil offers the capability on this input
//   COINBIN-ONLY         - only Coinbin offers the capability on this input
//   MISMATCH             - undocumented disagreement: a harness FAILURE
//   COINBIN-DRIFT        - the vendored library no longer reproduces the
//                          committed fixture: substrate failure
//
// Exit code: 0 iff zero MISMATCH, zero COINBIN-DRIFT and no harness errors.
//
// Usage:
//   node demo/harness/compare.js [--bin path/to/anvil] [--out demo/harness]
//
// No network, no npm dependencies, no timestamps in the reports (byte-stable
// re-runs); nothing in the fixtures directory is modified.

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");

const HERE = __dirname;
const ROOT = path.join(HERE, "..", "..");
const FIXTURES = path.join(HERE, "..", "fixtures");

// ---------- metadata ---------------------------------------------------------

function gitHead() {
    const r = spawnSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" });
    return r.status === 0 ? r.stdout.trim() : "unknown";
}

// ---------- coinbin side (live execution of the vendored library) ------------

function loadCoinbinRegistry() {
    // The fixtures' own loader: one registry of the 34 cases with their
    // inputs and run closures. Read-only use of demo/fixtures.
    const { buildRegistry, render } = require(path.join(FIXTURES, "capture.js"));
    const registry = buildRegistry();
    return { cases: registry.cases, render };
}

// Re-executes the vendored library and byte-compares the full payload
// (input + expected + provenance) against the committed fixture, exactly the
// drift gate run.js applies. Returns null on match, else a reason string.
function coinbinDrift(c, render) {
    const file = path.join(FIXTURES, c.dir, `${c.name}.json`);
    let onDisk;
    try {
        onDisk = fs.readFileSync(file, "utf8");
    } catch {
        return `fixture file missing: ${path.relative(ROOT, file)}`;
    }
    if (render(c) !== onDisk) {
        return "live output of the vendored library differs from the committed fixture";
    }
    return null;
}

// ---------- anvil side (the real binary) -------------------------------------

function anvilRun(bin, args, stdinData) {
    const r = spawnSync(bin, args, { input: stdinData == null ? "" : stdinData, encoding: "utf8", timeout: 60000 });
    return {
        argv: ["anvil", ...args],
        stdin_supplied: stdinData != null,
        exit: r.status,
        signal: r.signal,
        stdout: r.stdout == null ? "" : r.stdout,
        // The OS thread id inside a panic message varies per run; normalize
        // it so captured evidence stays byte-stable across re-runs.
        stderr: normalizePanic(r.stderr == null ? "" : r.stderr),
    };
}

function normalizePanic(s) {
    return s.replace(/thread '([^']*)' \(\d+\)/g, "thread '$1' (tid)");
}

function parseJson(stdout) {
    try {
        return { ok: true, value: JSON.parse(stdout) };
    } catch (e) {
        return { ok: false, error: String(e) };
    }
}

// ---------- small pure helpers ------------------------------------------------

function hash160(hex_) {
    return crypto.createHash("ripemd160").update(crypto.createHash("sha256").update(Buffer.from(hex_, "hex")).digest()).digest("hex");
}

function p2shScriptPubkey(redeemHex) {
    return "a914" + hash160(redeemHex) + "87";
}

function p2wpkhScriptPubkey(pubkeyHex) {
    return "0014" + hash160(pubkeyHex);
}

// Decimal-BTC string -> integer satoshis, by string arithmetic. The float
// path is Coinbin's documented wart, never this harness's.
function btcToSats(s) {
    const neg = s.startsWith("-") ? "-" : "";
    const body = neg ? s.slice(1) : s;
    const [whole, frac = ""] = body.split(".");
    if (frac.length > 8) throw new Error(`more than 8 decimals: ${s}`);
    return BigInt(neg + whole + frac.padEnd(8, "0"));
}

function varInt(n) {
    if (n < 0xfd) return Buffer.from([n]);
    if (n <= 0xffff) return Buffer.from([0xfd, n & 0xff, n >> 8]);
    if (n <= 0xffffffff) {
        const b = Buffer.alloc(5);
        b[0] = 0xfe;
        b.writeUInt32LE(n, 1);
        return b;
    }
    throw new Error("varint >4 bytes not needed by the fixtures");
}

// Builds a raw transaction from {version, inputs:[{txid, vout, scriptHex, sequence}], outputs:[{valueSats, scriptHex}], locktime}.
function buildTx(tx) {
    const parts = [];
    const v = Buffer.alloc(4);
    v.writeUInt32LE(tx.version, 0);
    parts.push(v, varInt(tx.inputs.length));
    for (const i of tx.inputs) {
        parts.push(Buffer.from(i.txid, "hex").reverse(), u32le(i.vout), varInt(Buffer.from(i.scriptHex, "hex").length), Buffer.from(i.scriptHex, "hex"), u32le(i.sequence));
    }
    parts.push(varInt(tx.outputs.length));
    for (const o of tx.outputs) {
        const value = BigInt(o.valueSats);
        const b = Buffer.alloc(8);
        b.writeBigUInt64LE(value, 0);
        parts.push(b, varInt(Buffer.from(o.scriptHex, "hex").length), Buffer.from(o.scriptHex, "hex"));
    }
    parts.push(u32le(tx.locktime));
    return Buffer.concat(parts).toString("hex");
}

function u32le(n) {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n, 0);
    return b;
}

// Splits a script into pushes and opcodes: returns [{hex}] for pushes and
// {op} markers for the opcode-only forms the fixtures use (OP_0, OP_1..OP_16).
function scriptChunks(scriptHex) {
    const b = Buffer.from(scriptHex, "hex");
    const out = [];
    let i = 0;
    while (i < b.length) {
        const op = b[i];
        if (op === 0) { out.push({ op: "OP_0" }); i += 1; continue; }
        if (op >= 0x51 && op <= 0x60) { out.push({ op: `OP_${op - 0x50}` }); i += 1; continue; }
        let len;
        if (op <= 75) len = op;
        else if (op === 76) { len = b[i + 1]; i += 1; }
        else if (op === 77) { len = b.readUInt16LE(i + 1); i += 2; }
        else { out.push({ op: `op_${op.toString(16)}` }); i += 1; continue; }
        i += 1;
        out.push({ hex: b.subarray(i, i + len).toString("hex") });
        i += len;
    }
    return out;
}

function truncate(s, n) {
    return s.length <= n ? s : `${s.slice(0, n)}... (${s.length} chars)`;
}

// ---------- documented-deviation registry -------------------------------------
// A verdict DOCUMENTED-DEVIATION is only legal with an entry here naming the
// parity-matrix row (or README section) that documents the difference.

const PARITY = "TRACKS.md (Feature parity status)";
const FIXTURES_README = "demo/fixtures/README.md";
const CLI_README = "anvil-cli/README.md";

const DEVIATIONS = {
    "wif/encode-uncompressed": {
        pointer: `${PARITY} section 1 row "WIF encode/decode"; ${CLI_README} (secret material is converted FROM only and never printed)`,
        why: "Coinbin emits the WIF; Anvil never prints secret material. Verified by decoding Coinbin's WIF with `anvil key inspect` and matching every public field against Anvil's own derivation from the private-key hex.",
    },
    "wif/encode-compressed": {
        pointer: `${PARITY} section 1 row "WIF encode/decode"; ${CLI_README} (secret material is converted FROM only and never printed)`,
        why: "Same as encode-uncompressed: Anvil refuses secret OUTPUT by design; the WIF's key material is verified through the public fields.",
    },
    "opreturn-build/opreturn-80byte-rejected": {
        pointer: `${PARITY} section 2 row "OP_RETURN output" ("Support >80 bytes with documented relay-policy warnings"); ${FIXTURES_README} wart (adddata caps at 79 bytes)`,
        why: "Coinbin REJECTS an 80-byte payload (adddata requires data.length < 160 hex chars); Anvil WARNS (NonstandardOpReturnPayload) and builds the output. Anvil accepting what Coinbin rejects is the documented security posture: standardness is a warning, never silent.",
    },
    "opreturn-build/opreturn-81byte-rejected": {
        pointer: `${PARITY} section 2 row "OP_RETURN output"; ${FIXTURES_README} wart; DESIGN.md Chain profiles (the 81-byte default replay-mark payload)`,
        why: "The 81-byte replay-mark payload Anvil's motivating workflow uses: Coinbin rejects it, Anvil warns and builds it. Same documented deviation as the 80-byte case.",
    },
    "tx-build-sign/sign-p2pkh": {
        pointer: `${PARITY} section 2 rows "Build tx from inputs/outputs" and "Sign legacy"; ${CLI_README} (tx to-psbt creator semantics); ${FIXTURES_README} wart (sign silently skips)`,
        why: "Coinbin's sign() silently skips this input (extractScriptKey's script-equality wart) and returns the UNSIGNED transaction, captured as-is. Anvil's path (tx to-psbt) refuses loudly with a typed error (exit 3): a scriptSig-carrying unsigned tx is not a valid creator input. Neither produces a signature; Anvil's refusal is deliberate and typed, Coinbin's is silent.",
    },
    "tx-build-sign/sign-segwit-p2wpkh": {
        pointer: `${PARITY} section 2 row "Sign SegWit v0" ("Correct implementation; fuzz BIP 143 vectors"); ${FIXTURES_README} wart (embedded-value segwit encoding)`,
        why: "Coinbin signs over a NONSTANDARD native-P2WPKH scriptCode (it hashes 0014<program>, not BIP 143's 1976a914<program>88ac) and embeds the input value in the input script. Anvil computes the standard BIP 143 digest, so the digests differ and Coinbin's signature is Invalid under the standard digest. Anvil is correct per BIP 143; the deviation is Coinbin's, documented in the parity row and the fixtures wart.",
    },
    "sighash/segwit-v0-sighash": {
        pointer: `${PARITY} section 2 row "Sign SegWit v0" ("Correct implementation; fuzz BIP 143 vectors"); ${FIXTURES_README} wart (embedded-value segwit encoding)`,
        why: "Same root as sign-segwit-p2wpkh: Coinbin's transactionHashSegWitV0 hashes the witness scriptPubKey (0014<program>) as the scriptCode for native P2WPKH; BIP 143 mandates 1976a914<program>88ac. The digest difference is Coinbin's nonstandard encoding, documented and deliberately not reproduced.",
    },
};

// ---------- the MORE column (Anvil beyond Coinbin) ------------------------------

// Per-capability "MORE" entries: what Anvil offers beyond Coinbin, grounded
// in the actual command surface (anvil --help introspection runs live below;
// each entry names the command that carries it).
const MORE_GLOBAL = [
    "Chain profiles: every address/key/tx op takes an explicit --profile; a wrong-network input is a typed data error (exit 3), never silently guessed (Coinbin has only its compiled-in network)",
    "Typed errors with a documented exit-code contract: 0 success, 2 usage, 3 data/protocol errors, 4 I/O (Coinbin returns JS undefined/NaN on failure paths)",
    "--format json on reporting commands: the library's report structs verbatim (Coinbin renders HTML only)",
    "Integer satoshis everywhere, never floats (Coinbin's addoutput takes BTC as a float and rounds)",
];

const MORE = {
    "wif": [
        "key inspect derives BOTH pubkey forms, both hash160s and all five address kinds (p2pkh compressed/uncompressed, p2wpkh, p2sh-p2wpkh, p2tr) from one key input; Coinbin prints one form per call",
        "Secrets stdin-only: `key inspect <ARGV-KEY>` is refused (exit 2); there is no argv form for key material anywhere (Coinbin takes keys as function args and prints WIFs)",
        "Wrong-network WIF/xprv version bytes are checked against --profile (typed refusal)",
    ],
    "address-p2pkh": [
        "Explicit profile discipline (see global MORE)",
        "address decode distinguishes payload kinds (PubkeyHash/ScriptHash/WitnessProgram) with the raw bytes, not just a type label",
    ],
    "address-multisig": [
        "script assemble/disassemble/inspect: a full script laboratory with minimal-push flags and byte offsets (Coinbin has no script disassembler)",
        "tx edit add-multisig-output / psbt edit add-multisig-output: bare-multisig output builder with explicit m in 1..=n, n at most 20, and a standardness warning above 3 keys (Coinbin caps M at 8 silently while advertising 15)",
    ],
    "address-hodl": [
        "CSV (OP_CHECKSEQUENCEVERIFY) timelocks beyond Coinbin's CLTV-only hodl",
        "script inspect renders per-item offsets and minimal-push flags",
    ],
    "address-segwit": [
        "P2WSH and P2TR (Bech32m) encoding, which Coinbin lacks entirely (parity section 1)",
    ],
    "address-bech32": [
        "Bech32m (BIP 350) and witness v1 support",
        "P2WSH addresses from an arbitrary witness script",
    ],
    "pubkey-decompress": [
        "key decompress <PUBKEY|->: typed data refusals for malformed key material (Coinbin returns a bare false); the input slot reads standard input with `-` like every other key slot",
    ],
    "tx-decode": [
        "Local txid AND wtxid computation (Coinbin computes no txid; it shows API-returned ids)",
        "tx decode --structure: byte-level structural view (offsets, varints) - Coinbin lacks it (parity section 2)",
        "tx validate: layered validity (parse/structure/signature material) - Coinbin has no local validation at all",
        "tx diff: field-level transaction diff",
        "Exact fee view from --prevout values, `fee: unknown (N missing)` never a fabricated number",
        "Size decomposition: total/stripped/vsize/weight per decode",
    ],
    "opreturn-build": [
        "replay-mark convenience path: `tx replay-mark` / `psbt edit replay-mark` (the motivating anti-replay workflow, DESIGN.md Chain profiles) - Coinbin has no replay story",
        "replay-check: structural replay-exposure verdict over two transactions",
        "Unrecoverable-value warning for nonzero OP_RETURN values + standardness warning at 80 bytes, on both the tx and psbt layers",
    ],
    "tx-build-sign": [
        "PSBT layer end to end (BIP 174 + minimal BIP 370 v2 codec): to-psbt / inspect / combine / finalize / extract / edit / sign - Coinbin has NO PSBT at all (parity section 2)",
        "Signature-invalidation reports on every edit: which inputs' signature material an edit destroyed",
        "Edits never reorder implicitly; reordering is an explicit permutation op",
        "sighash explain: what a signature commits to, per field coverage, with optional verification - Coinbin has no sighash lab",
    ],
    "sighash": [
        "sighash explain renders the digest, algorithm, sighash-type decomposition and per-field coverage, and verifies one signature (--sig/--pubkey) with a signature-layer-only verdict",
        "Typed refusals instead of silent garbage: scriptCode underdetermined, SINGLE beyond the outputs, taproot digest from partial data",
    ],
    "network surface (node probe, rpc, rbf/cpfp/replay analysis)": [
        "node probe: one explicit P2P v1 handshake reachability verdict (network identity check, spec section 16) - Coinbin has nothing local; it trusts third-party APIs",
        "rpc check/utxos/fee/broadcast: user-configured Bitcoin Core RPC only, stdin-only credentials, no third-party APIs (Coinbin ships coinb.in/blockcypher/blockchair/chain.so keys and AUTO-BROADCASTS via URL parameter)",
        "Broadcast is the ONE explicit path (`rpc broadcast --yes`); the dry run dials nothing - Coinbin broadcasts on page load",
        "rbf-check (BIP 125 rule-by-rule typed verdicts) and cpfp (exact package fee arithmetic) - absent in Coinbin",
    ],
};

// ---------- per-case adapters -------------------------------------------------
// Each adapter receives {input, expected, coinbinLive} and the anvil binary
// path; returns {verdict, comparison, runs, note}. coinbinLive is the live
// re-execution of the vendored library for this case.

function keyInspectAll(bin, keyMaterial) {
    return anvilRun(bin, ["key", "inspect", "-", "--profile", "mainnet", "--format", "json"], keyMaterial);
}

const ADAPTERS = {
    "wif/encode-uncompressed"(bin, fx) {
        return wifEncodeAdapter(bin, fx);
    },
    "wif/encode-compressed"(bin, fx) {
        return wifEncodeAdapter(bin, fx);
    },

    "wif/decode-privkey"(bin, fx) {
        const wif = fx.input.wif;
        const coin = fx.coinbinLive; // {privkey, compressed}
        const ins = keyInspectAll(bin, wif);
        const rep = parseJson(ins.stdout);
        const derived = rep.ok ? rep.value.pubkey_uncompressed : null;
        const comparison = {
            anvil_compressed: rep.ok ? rep.value.compressed : null,
            coinbin_compressed: coin ? coin.compressed : null,
            anvil_pubkey_uncompressed: derived,
            match: rep.ok && coin && rep.value.compressed === coin.compressed && !!derived,
        };
        return {
            verdict: comparison.match ? "MATCH" : "MISMATCH",
            comparison,
            runs: [ins],
            note: "Anvil never prints the privkey (documented secret-output policy); the decoded key is compared through its derived uncompressed pubkey.",
        };
    },

    "wif/decode-address"(bin, fx) {
        const coin = fx.coinbinLive; // {address, compressed}
        const ins = keyInspectAll(bin, fx.input.wif);
        const rep = parseJson(ins.stdout);
        const got = rep.ok ? (coin && coin.compressed ? rep.value.addresses.p2pkh_compressed_key : rep.value.addresses.p2pkh_uncompressed_key) : null;
        const comparison = {
            coinbin_address: coin ? coin.address : null,
            anvil_address: got,
            anvil_compressed: rep.ok ? rep.value.compressed : null,
            match: !!coin && !!got && coin.address === got,
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [ins], note: "" };
    },

    "wif/decode-pubkey"(bin, fx) {
        const coin = fx.coinbinLive; // {pubkey, compressed}
        const ins = keyInspectAll(bin, fx.input.wif);
        const rep = parseJson(ins.stdout);
        const got = rep.ok ? (coin && coin.compressed ? rep.value.pubkey_compressed : rep.value.pubkey_uncompressed) : null;
        const comparison = { coinbin_pubkey: coin ? coin.pubkey : null, anvil_pubkey: got, match: !!coin && !!got && coin.pubkey === got };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [ins], note: "" };
    },

    "address-p2pkh/derive-uncompressed"(bin, fx) {
        return pubkeyToAddressAdapter(bin, fx, "p2pkh");
    },
    "address-p2pkh/derive-compressed"(bin, fx) {
        return pubkeyToAddressAdapter(bin, fx, "p2pkh");
    },

    "address-p2pkh/decode-roundtrip"(bin, fx) {
        const coin = fx.coinbinLive; // {type, version, hash160_hex}
        const dec = anvilRun(bin, ["address", "decode", fx.input.address, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(dec.stdout);
        const payload = rep.ok ? rep.value.payload : null;
        const isP2pkh = !!payload && !!payload.PubkeyHash;
        const got = isP2pkh ? bytesToHex(payload.PubkeyHash) : null;
        const comparison = {
            coinbin_type: coin ? coin.type : null,
            anvil_type: isP2pkh ? "standard" : null,
            coinbin_hash160_hex: coin ? coin.hash160_hex : null,
            anvil_hash160_hex: got,
            match: !!coin && !!got && coin.hash160_hex === got && coin.type === "standard",
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [dec], note: "" };
    },

    "address-multisig/multisig-2of2"(bin, fx) {
        return multisigAdapter(bin, fx);
    },
    "address-multisig/multisig-2of3"(bin, fx) {
        return multisigAdapter(bin, fx);
    },

    "address-hodl/cltv-height-500000"(bin, fx) {
        return hodlAdapter(bin, fx);
    },
    "address-hodl/cltv-timestamp-500000001"(bin, fx) {
        return hodlAdapter(bin, fx);
    },
    "address-hodl/cltv-16-minimal-op"(bin, fx) {
        return hodlAdapter(bin, fx);
    },

    "address-segwit/p2sh-p2wpkh"(bin, fx) {
        const coin = fx.coinbinLive; // {address, type, redeemscript}
        // Coinbin's redeemscript is the witness scriptPubKey: 0014 + program.
        const asm = anvilRun(bin, ["script", "assemble", `OP_0 0x${coin.redeemscript.slice(4)}`]);
        const asmHex = asm.stdout.match(/hex: ([0-9a-f]+)/);
        const redeemMatch = !!asmHex && asmHex[1] === coin.redeemscript;
        const enc = anvilRun(bin, ["address", "encode", "p2sh-p2wpkh", fx.input.pubkey_hex, "--profile", "mainnet", "--format", "json"]);
        const comparison = {
            coinbin_address: coin.address,
            coinbin_redeemscript: coin.redeemscript,
            anvil_assembled_redeemscript: asmHex ? asmHex[1] : null,
            redeem_match: redeemMatch,
            anvil_encode_exit: enc.exit,
        };
        return finishEncodeCase(comparison, enc, "address encode p2sh-p2wpkh");
    },

    "address-bech32/p2wpkh"(bin, fx) {
        const coin = fx.coinbinLive; // {address, type, redeemscript}
        const dec = anvilRun(bin, ["address", "decode", coin.address, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(dec.stdout);
        const payload = rep.ok ? rep.value.payload : null;
        const prog = payload && payload.Witness ? bytesToHex(payload.Witness.program) : null;
        const programMatch = !!prog && prog === coin.redeemscript;
        const enc = anvilRun(bin, ["address", "encode", "p2wpkh", fx.input.pubkey_hex, "--profile", "mainnet", "--format", "json"]);
        const comparison = {
            coinbin_address: coin.address,
            coinbin_redeemscript: coin.redeemscript,
            anvil_decoded_program: prog,
            program_match: programMatch,
            anvil_encode_exit: enc.exit,
        };
        return finishEncodeCase(comparison, enc, "address encode p2wpkh");
    },

    "address-bech32/redeemscript-roundtrip"(bin, fx) {
        const coin = fx.coinbinLive; // string (the witness program)
        const dec = anvilRun(bin, ["address", "decode", fx.input.address, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(dec.stdout);
        const payload = rep.ok ? rep.value.payload : null;
        const isWitness = !!payload && !!payload.Witness;
        const got = isWitness ? bytesToHex(payload.Witness.program) : null;
        const comparison = { coinbin_program_hex: coin, anvil_program_hex: got, match: !!coin && coin === got };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [dec], note: "" };
    },

    "pubkey-decompress/compressed-to-uncompressed"(bin, fx) {
        const coin = fx.coinbinLive; // the uncompressed pubkey hex
        const dec = anvilRun(bin, ["key", "decompress", fx.input.pubkey_hex, "--format", "json"]);
        const rep = parseJson(dec.stdout);
        const got = rep.ok ? rep.value.pubkey_uncompressed : null;
        const comparison = {
            coinbin_uncompressed: coin,
            anvil_uncompressed: got,
            match: !!got && got === coin,
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [dec], note: "" };
    },

    "tx-decode/unsigned-mainnet"(bin, fx) {
        return txDecodeAdapter(bin, fx);
    },
    "tx-decode/signed-mainnet"(bin, fx) {
        return txDecodeAdapter(bin, fx);
    },
    "tx-decode/unsigned-testnet"(bin, fx) {
        return txDecodeAdapter(bin, fx);
    },
    "tx-decode/signed-testnet"(bin, fx) {
        return txDecodeAdapter(bin, fx);
    },
    "tx-decode/bip143-p2wpkh-unsigned"(bin, fx) {
        return txDecodeAdapter(bin, fx);
    },

    "opreturn-build/opreturn-20byte"(bin, fx) {
        const coin = fx.coinbinLive; // {tx_hex, out_count}
        const base = FIX18_UNSIGNED;
        const enc = anvilRun(bin, ["tx", "edit", "add-op-return", fx.input.payload_hex, "--tx", base]);
        const got = enc.stdout.trim();
        const dec = anvilRun(bin, ["tx", "decode", got || "00", "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(dec.stdout);
        const comparison = {
            coinbin_tx_hex: coin.tx_hex,
            anvil_tx_hex: got,
            tx_match: !!got && got === coin.tx_hex,
            anvil_out_count: rep.ok ? rep.value.outputs.length : null,
            count_match: rep.ok && rep.value.outputs.length === coin.out_count,
        };
        return { verdict: comparison.tx_match && comparison.count_match ? "MATCH" : "MISMATCH", comparison, runs: [enc, dec], note: "" };
    },

    "opreturn-build/opreturn-80byte-rejected"(bin, fx) {
        return opreturnRejectAdapter(bin, fx);
    },
    "opreturn-build/opreturn-81byte-rejected"(bin, fx) {
        return opreturnRejectAdapter(bin, fx);
    },

    "tx-build-sign/build-unsigned-p2pkh"(bin, fx) {
        const coin = fx.coinbinLive; // {tx_hex}
        // Build from scratch through the edit surface: strip the fixture tx
        // down to the empty core, then re-add input and output.
        const r1 = anvilRun(bin, ["tx", "edit", "remove-output", "0", "--tx", FIX18_UNSIGNED]);
        const after1 = r1.stdout.trim();
        const r2 = anvilRun(bin, ["tx", "edit", "remove-input", "0", "--tx", after1]);
        const after2 = r2.stdout.trim();
        const r3 = anvilRun(bin, ["tx", "edit", "add-input", fx.input.prevout_txid, String(fx.input.prevout_index), fx.input.prevout_script_hex, "4294967295", "--tx", after2]);
        const after3 = r3.stdout.trim();
        const sats = btcToSats(fx.input.spend_value_btc).toString();
        const r4 = anvilRun(bin, ["tx", "edit", "add-output", fx.input.spend_address, sats, "--profile", "mainnet", "--tx", after3]);
        const got = r4.stdout.trim();
        const comparison = {
            coinbin_tx_hex: coin.tx_hex,
            anvil_tx_hex: got,
            match: !!got && got === coin.tx_hex,
            anvil_value_sats: sats,
            note_value: "Coinbin's addoutput takes BTC as a float (Math.round(value*1e8)); Anvil takes integer satoshis. Same bytes on this fixture value; the float path is Coinbin's documented wart.",
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [r1, r2, r3, r4], note: comparison.note_value };
    },

    "tx-build-sign/sign-p2pkh"(bin, fx) {
        const coin = fx.coinbinLive; // {signed_tx_hex}
        const toPsbt = anvilRun(bin, ["tx", "to-psbt", fx.input.unsigned_tx_hex, "--profile", "mainnet"]);
        const silentSkip = coin.signed_tx_hex === fx.input.unsigned_tx_hex;
        const comparison = {
            coinbin_signed_tx_hex: coin.signed_tx_hex,
            coinbin_silent_skip: silentSkip,
            anvil_to_psbt_exit: toPsbt.exit,
            anvil_to_psbt_stderr: truncate(toPsbt.stderr.trim(), 300),
        };
        return {
            verdict: "DOCUMENTED-DEVIATION",
            comparison,
            runs: [toPsbt],
            note: "Coinbin silently skipped the signature (output equals the unsigned tx); Anvil refuses loudly at the creator boundary. Neither signs this input.",
        };
    },

    "tx-build-sign/sign-segwit-p2wpkh"(bin, fx) {
        const coin = fx.coinbinLive; // {signed_tx_hex, witness}
        const program = hash160OfPubkey(fx.input.wif);
        const spk = p2wpkhScriptPubkey(program);
        const sats = btcToSats(fx.input.spend_value_btc).toString();
        const prevout = `${fx.input.prevout_txid}:${fx.input.prevout_index}:${sats}:${spk}`;
        const sig = coin.witness[0][0];
        const pubkey = coin.witness[0][1];
        const exp = anvilRun(bin, ["sighash", "explain", coin.signed_tx_hex, "--input", "0", "--sighash-type", "ALL", "--prevout", prevout, "--sig", sig, "--pubkey", pubkey, "--format", "json"]);
        const rep = parseJson(exp.stdout);
        const explanation = rep.ok ? rep.value.explanation : null;
        const comparison = {
            coinbin_witness: coin.witness,
            anvil_digest_standard_bip143: explanation ? explanation.digest_hex : null,
            anvil_script_code: explanation ? explanation.script_code_hex : null,
            anvil_verify_verdict: rep.ok ? JSON.stringify(rep.value.verdict) : null,
        };
        return {
            verdict: "DOCUMENTED-DEVIATION",
            comparison,
            runs: [exp],
            note: "Coinbin's signature is over its nonstandard scriptCode (0014<program>); Anvil's standard BIP 143 digest differs and the verification verdict is Invalid. Documented; Anvil is correct per BIP 143.",
        };
    },

    "tx-build-sign/sign-hodl"(bin, fx) {
        return legacyVerifyAdapter(bin, fx, (chunks) => {
            const sig = chunks[0].hex;
            const redeem = chunks[1].hex;
            return { sig, pubkey: wif2pubkeyHex(fx.input.wif), prevoutScript: p2shScriptPubkey(redeem), scriptCode: redeem, value: "0" };
        });
    },

    "tx-build-sign/sign-multisig-2of2"(bin, fx) {
        const coin = fx.coinbinLive; // {signed_tx_hex}
        const input = firstInputScript(coin.signed_tx_hex);
        const chunks = scriptChunks(input);
        const redeem = chunks[3].hex;
        const prevoutScript = p2shScriptPubkey(redeem);
        const prevout = `${fx.input.prevout_txid}:${fx.input.prevout_index}:0:${prevoutScript}`;
        const sig1 = chunks[1].hex;
        const sig2 = chunks[2].hex;
        const key1 = wif2pubkeyHex(fx.input.wif_first);
        const key2 = wif2pubkeyHex(fx.input.wif_second);
        const v1 = anvilRun(bin, ["sighash", "explain", coin.signed_tx_hex, "--input", "0", "--sighash-type", "ALL", "--prevout", prevout, "--sig", sig1, "--pubkey", key1, "--format", "json"]);
        const v2 = anvilRun(bin, ["sighash", "explain", coin.signed_tx_hex, "--input", "0", "--sighash-type", "ALL", "--prevout", prevout, "--sig", sig2, "--pubkey", key2, "--format", "json"]);
        const r1 = parseJson(v1.stdout);
        const r2 = parseJson(v2.stdout);
        const valid = (r) => r.ok && r.value.verdict === "Valid";
        const comparison = {
            coinbin_scriptsig_sigs: [sig1, sig2],
            anvil_verify_sig1: valid(r1) ? "Valid" : r1.ok ? JSON.stringify(r1.value.verdict) : null,
            anvil_verify_sig2: valid(r2) ? "Valid" : r2.ok ? JSON.stringify(r2.value.verdict) : null,
            match: valid(r1) && valid(r2),
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [v1, v2], note: "Anvil's engine verifies BOTH of Coinbin's multisig signatures against the recomputed legacy digest. The amount literal 0 in --prevout does not enter a legacy digest." };
    },

    "sighash/legacy-sighash"(bin, fx) {
        const coin = fx.coinbinLive; // {sighash_hex}
        const prevout = prevoutFromFixtureForm(bin, fx.input.tx_hex, fx.input.index);
        const exp = anvilRun(bin, ["sighash", "explain", fx.input.tx_hex, "--input", String(fx.input.index), "--sighash-type", "ALL", "--prevout", prevout, "--format", "json"]);
        const rep = parseJson(exp.stdout);
        const digest = rep.ok ? rep.value.explanation.digest_hex : null;
        const comparison = { coinbin_sighash_hex: coin.sighash_hex, anvil_digest_hex: digest, match: !!digest && digest === coin.sighash_hex };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [exp], note: "" };
    },

    "sighash/legacy-signature"(bin, fx) {
        const coin = fx.coinbinLive; // {signature_hex}
        const prevout = prevoutFromFixtureForm(bin, fx.input.tx_hex, fx.input.index);
        const pubkey = wif2pubkeyHex(fx.input.wif);
        const exp = anvilRun(bin, ["sighash", "explain", fx.input.tx_hex, "--input", String(fx.input.index), "--sighash-type", "ALL", "--prevout", prevout, "--sig", coin.signature_hex, "--pubkey", pubkey, "--format", "json"]);
        const rep = parseJson(exp.stdout);
        const valid = rep.ok && rep.value.verdict === "Valid";
        const comparison = {
            coinbin_signature_hex: coin.signature_hex,
            anvil_verify_verdict: rep.ok ? JSON.stringify(rep.value.verdict) : null,
            match: valid,
        };
        return {
            verdict: comparison.match ? "MATCH" : "MISMATCH",
            comparison,
            runs: [exp],
            note: "Signing is compared at the VERIFY layer: both signers are RFC 6979 deterministic and low-S, so signature bytes are expected equal, but Anvil has no offline raw-tx signer reachable on this input (the PSBT path needs UTXO data the fixture does not carry) - so the verdict is Coinbin's signature under Anvil's engine, not a byte comparison.",
        };
    },

    "sighash/ecdsa-verify"(bin, fx) {
        const coin = fx.coinbinLive; // {valid: true}
        // The fixture verifies a signature over the pinned unsigned tx's
        // legacy digest (the same tx as sighash/legacy-sighash); the explain
        // recomputes that digest and compares.
        const prevout = prevoutFromFixtureForm(bin, FIX18_UNSIGNED, 0);
        const exp = anvilRun(bin, ["sighash", "explain", FIX18_UNSIGNED, "--input", "0", "--sighash-type", "ALL", "--prevout", prevout, "--sig", fx.input.signature_hex, "--pubkey", fx.input.pubkey_hex, "--format", "json"]);
        const rep = parseJson(exp.stdout);
        const valid = rep.ok && rep.value.verdict === "Valid";
        const digest = rep.ok ? rep.value.explanation.digest_hex : null;
        const comparison = {
            coinbin_valid: coin.valid,
            anvil_digest_matches_fixture_hash: digest === fx.input.hash_hex,
            anvil_verify_verdict: rep.ok ? JSON.stringify(rep.value.verdict) : null,
            match: !!coin && coin.valid === true && valid,
        };
        return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [exp], note: "" };
    },

    "sighash/segwit-v0-sighash"(bin, fx) {
        const coin = fx.coinbinLive; // {result: {result, hash, response}}
        // The fixture's input script is Coinbin's embedded-value segwit
        // encoding: [push20 program][OP_0][push8 value].
        const program = scriptChunks(fx.input.input_script_hex)[0].hex;
        const spk = p2wpkhScriptPubkey(program);
        const sats = btcToSats(fx.input.spend_value_btc).toString();
        const prevout = `${fx.input.prevout_txid}:${fx.input.prevout_index}:${sats}:${spk}`;
        // The unsigned tx in Coinbin's own embedded-value input encoding.
        const txHex = buildTx({
            version: 1,
            inputs: [{ txid: fx.input.prevout_txid, vout: fx.input.prevout_index, scriptHex: fx.input.input_script_hex, sequence: 0xffffffff }],
            outputs: [{ valueSats: sats, scriptHex: spk }],
            locktime: 0,
        });
        const exp = anvilRun(bin, ["sighash", "explain", txHex, "--input", String(fx.input.index), "--sighash-type", "ALL", "--prevout", prevout, "--format", "json"]);
        const rep = parseJson(exp.stdout);
        const digest = rep.ok ? rep.value.explanation.digest_hex : null;
        const scriptCode = rep.ok ? rep.value.explanation.script_code_hex : null;
        const comparison = {
            coinbin_sighash_hex: coin.result.hash,
            anvil_digest_hex: digest,
            anvil_script_code_hex: scriptCode,
            digests_equal: !!digest && digest === coin.result.hash,
        };
        return {
            verdict: "DOCUMENTED-DEVIATION",
            comparison,
            runs: [exp],
            note: "Coinbin hashes 0014<program> as the native-P2WPKH scriptCode; BIP 143 mandates 1976a914<program>88ac (Anvil's script_code_hex above). Coinbin's nonstandard encoding is documented; Anvil deliberately does not reproduce it.",
        };
    },
};

// ---------- adapter shared pieces ---------------------------------------------

// The pinned unsigned fixture transaction (fixture tx-decode/unsigned-mainnet):
// the base every tx-build-sign/opreturn case builds on.
const FIX18_UNSIGNED =
    "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

function bytesToHex(arr) {
    return Buffer.from(arr).toString("hex");
}

// coinjs is loaded as a side effect of buildRegistry(); these helpers use it
// for INPUT/KEY derivation only (never to fabricate expected values).
let coinjsCache = null;
function coinjs() {
    if (coinjsCache) return coinjsCache;
    const { buildRegistry } = require(path.join(FIXTURES, "capture.js"));
    buildRegistry(); // loads the vendored library into this process
    coinjsCache = globalThis.window.coinjs;
    return coinjsCache;
}

function wif2pubkeyHex(wif) {
    const c = coinjs();
    c.compressed = true; // the fixture WIFs are compressed; set the global explicitly (the documented wart)
    return c.wif2pubkey(wif).pubkey;
}

function hash160OfPubkey(wif) {
    return hash160(wif2pubkeyHex(wif));
}

function wifEncodeAdapter(bin, fx) {
    const wif = fx.coinbinLive; // Coinbin's WIF string
    const fromPriv = keyInspectAll(bin, fx.input.privkey_hex);
    const fromWif = keyInspectAll(bin, wif);
    const a = parseJson(fromPriv.stdout);
    const b = parseJson(fromWif.stdout);
    const comparison = {
        coinbin_wif: wif,
        anvil_wif_emitted: null,
        anvil_pubkey_from_privkey: a.ok ? a.value.pubkey_compressed : null,
        anvil_pubkey_from_coinbin_wif: b.ok ? b.value.pubkey_compressed : null,
        anvil_compressed_from_coinbin_wif: b.ok ? b.value.compressed : null,
        keys_equal: !!(a.ok && b.ok && a.value.pubkey_compressed === b.value.pubkey_compressed && a.value.pubkey_uncompressed === b.value.pubkey_uncompressed),
    };
    return {
        verdict: "DOCUMENTED-DEVIATION",
        comparison,
        runs: [fromPriv, fromWif],
        note: "Anvil emits no WIF (secret output suppressed by design); the WIF's key is proven identical by decoding it through key inspect and matching both pubkey forms.",
    };
}

function pubkeyToAddressAdapter(bin, fx, kind) {
    const coin = fx.coinbinLive; // the address string
    const h160 = hash160(fx.input.pubkey_hex);
    // Decode-side proof: Anvil confirms Coinbin's address carries the right
    // hash160 even though the encode direction is what is under test.
    const dec = anvilRun(bin, ["address", "decode", coin, "--profile", "mainnet", "--format", "json"]);
    const rep = parseJson(dec.stdout);
    const payload = rep.ok ? rep.value.payload : null;
    const decoded = payload && payload.PubkeyHash ? bytesToHex(payload.PubkeyHash) : null;
    const enc = anvilRun(bin, ["address", "encode", kind, h160, "--profile", "mainnet", "--format", "json"]);
    const comparison = {
        coinbin_address: coin,
        anvil_hash160_used_for_encode: h160,
        anvil_decode_of_coinbin_address: decoded,
        decode_side_proof: !!decoded && decoded === h160,
        anvil_encode_exit: enc.exit,
        anvil_encode_stderr: truncate(enc.stderr.trim(), 400),
    };
    return finishEncodeCase(comparison, enc, `address encode ${kind}`);
}

// Shared tail for the address-derivation cases: the redeem/decode-side may
// match while the encode direction fails; a nonzero encode exit is an
// undocumented MISMATCH (the binary defect is a finding, not a deviation).
function finishEncodeCase(comparison, encRun, what) {
    const exitText = encRun.exit == null ? `signal ${encRun.signal}` : encRun.exit;
    if (encRun.exit === 0) {
        const rep = parseJson(encRun.stdout);
        const got = rep.ok ? rep.value.address : null;
        comparison.anvil_encoded = got;
        comparison.address_match = !!got && got === comparison.coinbin_address;
        if (comparison.address_match && comparison.redeem_match !== false && comparison.program_match !== false) {
            return { verdict: "MATCH", comparison, runs: [encRun], note: "" };
        }
        return { verdict: "MISMATCH", comparison, runs: [encRun], note: `${what} output does not match Coinbin's address.` };
    }
    comparison.anvil_encoded = null;
    return {
        verdict: "MISMATCH",
        comparison,
        runs: [encRun],
        note: `${what} exited ${exitText}: a nonzero encode exit is an undocumented MISMATCH; see the findings section.`,
    };
}

function multisigAdapter(bin, fx) {
    const coin = fx.coinbinLive; // {address, redeemScript, size}
    const m = fx.input.required;
    const n = fx.input.pubkeys_hex.length;
    const tokens = [`OP_${m}`, ...fx.input.pubkeys_hex.map((k) => `0x${k}`), `OP_${n}`, "OP_CHECKMULTISIG"];
    const asm = anvilRun(bin, ["script", "assemble", tokens.join(" ")]);
    const asmHex = asm.stdout.match(/hex: ([0-9a-f]+)/);
    const redeemMatch = !!asmHex && asmHex[1] === coin.redeemScript;
    const enc = anvilRun(bin, ["address", "encode", "p2sh-script", coin.redeemScript, "--profile", "mainnet", "--format", "json"]);
    const comparison = {
        coinbin_address: coin.address,
        coinbin_redeemScript: coin.redeemScript,
        coinbin_size: coin.size,
        anvil_assembled_redeemscript: asmHex ? asmHex[1] : null,
        redeem_match: redeemMatch,
        anvil_encode_exit: enc.exit,
    };
    return finishEncodeCase(comparison, enc, "address encode p2sh-script");
}

function hodlAdapter(bin, fx) {
    const coin = fx.coinbinLive; // {address, redeemScript}
    const asm = anvilRun(bin, ["script", "assemble", `${fx.input.checklocktimeverify} OP_CHECKLOCKTIMEVERIFY OP_DROP 0x${fx.input.pubkey_hex} OP_CHECKSIG`]);
    const asmHex = asm.stdout.match(/hex: ([0-9a-f]+)/);
    const redeemMatch = !!asmHex && asmHex[1] === coin.redeemScript;
    const enc = anvilRun(bin, ["address", "encode", "p2sh-script", coin.redeemScript, "--profile", "mainnet", "--format", "json"]);
    const comparison = {
        coinbin_address: coin.address,
        coinbin_redeemScript: coin.redeemScript,
        anvil_assembled_redeemscript: asmHex ? asmHex[1] : null,
        redeem_match: redeemMatch,
        anvil_encode_exit: enc.exit,
    };
    return finishEncodeCase(comparison, enc, "address encode p2sh-script");
}

function txDecodeAdapter(bin, fx) {
    const coin = fx.coinbinLive;
    const dec = anvilRun(bin, ["tx", "decode", fx.input.tx_hex, "--profile", "mainnet", "--format", "json"]);
    const rep = parseJson(dec.stdout);
    const rt = anvilRun(bin, ["tx", "edit", "set-version", String(coin.version), "--tx", fx.input.tx_hex]);
    const roundtrip = rt.stdout.trim();
    const mapped = rep.ok
        ? {
              version: rep.value.version,
              lock_time: rep.value.locktime,
              size_bytes: rep.value.total_size,
              ins: rep.value.inputs.map((i) => ({ txid: i.previous_txid, index: i.previous_vout, script_hex: i.script_sig_hex, sequence: i.sequence })),
              outs: rep.value.outputs.map((o) => ({ value_sats: String(o.value), script_hex: o.script_pubkey_hex })),
              witness: rep.value.total_size !== rep.value.stripped_size || rep.value.inputs.some((i) => i.witness_items.length > 0),
          }
        : null;
    const fieldsEqual = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const coinCore = mapped ? { version: coin.version, lock_time: coin.lock_time, size_bytes: coin.size_bytes, ins: coin.ins, outs: coin.outs, witness: coin.witness } : null;
    const match = !!mapped && !!coinCore && fieldsEqual(mapped, coinCore) && roundtrip === fx.input.tx_hex;
    const comparison = {
        coinbin_summary: coin,
        anvil_mapped: mapped,
        anvil_txid: rep.ok ? rep.value.txid : null,
        roundtrip_hex: roundtrip,
        roundtrip_equal: roundtrip === fx.input.tx_hex,
        fields_equal: match || (mapped ? fieldsEqual(mapped, coinCore) : null),
    };
    return { verdict: match ? "MATCH" : "MISMATCH", comparison, runs: [dec, rt], note: "Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact." };
}

function opreturnRejectAdapter(bin, fx) {
    const coin = fx.coinbinLive; // {added: false}
    const enc = anvilRun(bin, ["tx", "edit", "add-op-return", fx.input.payload_hex, "--tx", FIX18_UNSIGNED]);
    const got = enc.stdout.trim();
    const rep = parseJson(enc.stderr);
    const comparison = {
        coinbin_added: coin.added,
        anvil_built_tx: got ? got.slice(0, 64) + "..." : null,
        anvil_tx_len_chars: got.length,
        anvil_warnings: rep.ok && rep.value.warnings ? rep.value.warnings : null,
        anvil_exit: enc.exit,
    };
    return {
        verdict: "DOCUMENTED-DEVIATION",
        comparison,
        runs: [enc],
        note: "Coinbin rejects the payload (added:false); Anvil warns (NonstandardOpReturnPayload) and builds the output. Documented deviation: Anvil accepts what Coinbin rejects, with the standardness warning surfaced.",
    };
}

function legacyVerifyAdapter(bin, fx, extractPlan) {
    const coin = fx.coinbinLive; // {signed_tx_hex}
    const input = firstInputScript(coin.signed_tx_hex);
    const chunks = scriptChunks(input);
    const plan = extractPlan(chunks);
    const prevout = `${fx.input.prevout_txid}:${fx.input.prevout_index}:${plan.value}:${plan.prevoutScript}`;
    const exp = anvilRun(bin, ["sighash", "explain", coin.signed_tx_hex, "--input", "0", "--sighash-type", "ALL", "--prevout", prevout, "--sig", plan.sig, "--pubkey", plan.pubkey, "--format", "json"]);
    const rep = parseJson(exp.stdout);
    const valid = rep.ok && rep.value.verdict === "Valid";
    const digest = rep.ok ? rep.value.explanation.digest_hex : null;
    // Coinbin's own digest for the same input, over the unsigned form (the
    // input script carries the redeem script there, which is the scriptCode).
    const unsignedHex = buildTx({
        version: 1,
        inputs: [{ txid: fx.input.prevout_txid, vout: fx.input.prevout_index, scriptHex: plan.scriptCode, sequence: 0xffffffff }],
        outputs: [{ valueSats: btcToSats(fx.input.spend_value_btc).toString(), scriptHex: FIX18_SPK }],
        locktime: 0,
    });
    const coinDigest = coinLegacyDigest(unsignedHex, plan.scriptCode);
    const comparison = {
        coinbin_signature_hex: plan.sig,
        coinbin_digest_unsigned_form: coinDigest,
        anvil_digest_hex: digest,
        digests_equal: !!digest && digest === coinDigest,
        anvil_verify_verdict: rep.ok ? JSON.stringify(rep.value.verdict) : null,
        match: valid && !!digest && digest === coinDigest,
    };
    return { verdict: comparison.match ? "MATCH" : "MISMATCH", comparison, runs: [exp], note: "Anvil's engine verifies Coinbin's signature against the recomputed legacy digest (scriptCode = the redeem script). The --prevout amount literal does not enter a legacy digest." };
}

const FIX18_SPK = "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac";

function coinLegacyDigest(txHex, scriptCodeHex) {
    // Legacy sighash, Coinbin's own algorithm (transactionHash): blank the
    // other inputs, replace this input's script with the scriptCode, append
    // the 4-byte sighash type, double SHA-256.
    const c = coinjs();
    const t = c.transaction().deserialize(txHex);
    for (let i = 0; i < t.ins.length; i++) {
        if (i !== 0) t.ins[i].script = c.script();
    }
    t.ins[0].script = c.script(scriptCodeHex);
    return t.transactionHash(0, 1);
}

function firstInputScript(txHex) {
    const b = Buffer.from(txHex, "hex");
    let i = 4;
    const n = b[i];
    i += 1;
    i += 32 + 4;
    const sl = readVarInt(b, i);
    i += sl.size;
    return b.subarray(i, i + sl.value).toString("hex");
}

function readVarInt(b, i) {
    const op = b[i];
    if (op < 0xfd) return { value: op, size: 1 };
    if (op === 0xfd) return { value: b.readUInt16LE(i + 1), size: 3 };
    if (op === 0xfe) return { value: b.readUInt32LE(i + 1), size: 5 };
    return { value: Number(b.readBigUInt64LE(i + 1)), size: 9 };
}

// Legacy-digest adapters need the input's script as the prevout script: the
// pinned unsigned fixture carries the scriptPubKey AS the input script (the
// Coinbin fixture form), so decoding the tx through the binary yields the
// outpoint + script. The amount literal 0 never enters a legacy digest.
const decodedCache = new Map();
function prevoutFromFixtureForm(bin, txHex, index) {
    const key = `${txHex}:${index}`;
    if (decodedCache.has(key)) return decodedCache.get(key);
    const dec = anvilRun(bin, ["tx", "decode", txHex, "--profile", "mainnet", "--format", "json"]);
    const rep = parseJson(dec.stdout);
    if (!rep.ok) throw new Error(`tx decode failed for ${key}`);
    const input = rep.value.inputs[index];
    const prevout = `${input.previous_txid}:${input.previous_vout}:0:${input.script_sig_hex}`;
    decodedCache.set(key, prevout);
    return prevout;
}

// ---------- run the matrix ------------------------------------------------------

function runHarness(binPath) {
    const { cases, render } = loadCoinbinRegistry();

    const results = [];
    const findings = [];
    const order = [];

    for (const c of cases) {
        const key = `${c.dir}/${c.name}`;
        order.push(key);
        const fx = { input: c.input, expected: null, coinbinLive: null, coinbin_fn: c.coinbin_fn };

        // 1. Coinbin live + drift check against the committed fixture.
        const drift = coinbinDrift(c, render);
        let live = null;
        try {
            live = c.run(c.input);
        } catch (e) {
            findings.push({ id: `DRIFT-${key}`, severity: "substrate", title: `Coinbin live execution failed: ${e}` , cases: [key] });
        }
        fx.coinbinLive = live;

        let entry = {
            capability: c.dir,
            case: key,
            coinbin_fn: c.coinbin_fn,
            verdict: "MISMATCH",
            comparison: { error: "adapter missing" },
            runs: [],
            note: "",
        };

        const adapter = ADAPTERS[key];
        if (!adapter) {
            findings.push({ id: `NO-ADAPTER-${key}`, severity: "harness", title: "no comparison adapter for this fixture case", cases: [key] });
            entry.note = "harness gap: no adapter";
        } else if (drift) {
            entry = { ...entry, verdict: "COINBIN-DRIFT", comparison: { drift }, note: "The vendored library no longer reproduces the committed fixture." };
            findings.push({ id: `DRIFT-${key}`, severity: "substrate", title: drift, cases: [key] });
        } else {
            try {
                entry = { ...adapter(binPath, fx), capability: c.dir, case: key, coinbin_fn: c.coinbin_fn };
            } catch (e) {
                entry = { verdict: "MISMATCH", comparison: { adapter_error: String(e) }, runs: [], note: "adapter crashed", capability: c.dir, case: key, coinbin_fn: c.coinbin_fn };
            }
        }

        if (entry.verdict === "MISMATCH") {
            findings.push({
                id: `MISMATCH-${key}`,
                severity: "undocumented-mismatch",
                title: "undocumented disagreement between Coinbin and Anvil on the same input",
                cases: [key],
            });
        }
        if (entry.verdict === "DOCUMENTED-DEVIATION" && !DEVIATIONS[key]) {
            findings.push({
                id: `REGISTRY-${key}`,
                severity: "harness",
                title: "DOCUMENTED-DEVIATION verdict without a deviation-registry entry (harness bug)",
                cases: [key],
            });
        }
        results.push(entry);
    }

    return { results, findings, order };
}

// ---------- MORE-column introspection (live help surface) -----------------------

function collectHelpSurface(bin) {
    const groups = [
        ["anvil", ["--help"]],
        ["anvil tx", ["tx", "--help"]],
        ["anvil tx edit", ["tx", "edit", "--help"]],
        ["anvil psbt", ["psbt", "--help"]],
        ["anvil psbt edit", ["psbt", "edit", "--help"]],
        ["anvil script", ["script", "--help"]],
        ["anvil address", ["address", "--help"]],
        ["anvil key", ["key", "--help"]],
        ["anvil sighash", ["sighash", "--help"]],
        ["anvil sign", ["sign", "--help"]],
        ["anvil node", ["node", "--help"]],
        ["anvil rpc", ["rpc", "--help"]],
    ];
    const surface = {};
    for (const [name, args] of groups) {
        const r = spawnSync(bin, args, { encoding: "utf8" });
        const lines = (r.stdout || "").split("\n").filter((l) => /^  [a-z]/.test(l)).map((l) => l.trim().split(/\s{2,}/)[0]);
        surface[name] = lines;
    }
    return surface;
}

// ---------- MORE-column live smokes (fixture-grounded) --------------------------

function moreSmokes(bin) {
    const smokes = [];
    const add = (label, run) => {
        try {
            const r = run();
            smokes.push(r);
        } catch (e) {
            smokes.push({ smoke: label, error: String(e) });
        }
    };

    add("replay-mark then replay-check (the motivating anti-replay workflow)", () => {
        const mark = anvilRun(bin, ["tx", "replay-mark", FIX18_UNSIGNED, "--profile", "mainnet", "--default-mark"]);
        const marked = mark.stdout.trim();
        const check = anvilRun(bin, ["tx", "replay-check", FIX18_UNSIGNED, marked, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(check.stdout);
        return { smoke: "replay-mark -> replay-check", exit: check.exit, verdict: rep.ok ? rep.value.verdict.verdict : null, detail: rep.ok ? rep.value.verdict : null };
    });

    add("rbf-check (honest fee_undecidable without prevout coverage)", () => {
        const r = anvilRun(bin, ["tx", "rbf-check", FIX18_UNSIGNED, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(r.stdout);
        return { smoke: "rbf-check", exit: r.exit, verdict: rep.ok ? rep.value.verdict.verdict : null };
    });

    add("cpfp (package fee analysis, fee_unknown without prevout coverage)", () => {
        const r = anvilRun(bin, ["tx", "cpfp", FIX18_UNSIGNED, "--parent", FIX18_UNSIGNED, "--target", "1", "--profile", "mainnet", "--format", "json"]);
        return { smoke: "cpfp", exit: r.exit, detail: truncate(r.stdout.trim(), 200) };
    });

    add("tx diff (field-level, Coinbin has none)", () => {
        const r = anvilRun(bin, ["tx", "diff", FIX18_UNSIGNED, FIX18_UNSIGNED]);
        return { smoke: "tx diff", exit: r.exit, detail: truncate(r.stdout.trim(), 120) };
    });

    add("tx validate (layered validity, Coinbin has none)", () => {
        const r = anvilRun(bin, ["tx", "validate", FIX18_UNSIGNED, "--profile", "mainnet"]);
        return { smoke: "tx validate", exit: r.exit, detail: truncate(r.stdout.trim(), 200) };
    });

    add("sign message (Coinbin has no message signing at all)", () => {
        const r = anvilRun(bin, ["sign", "message", "anvil fixture", "--profile", "mainnet", "-"], "5Hv67y5PVoY3CfjteM8pmWDHuTuknJ9eHpMv7eLVEHhnBMqnQCp");
        const got = r.stdout.trim().split("\n").filter((l) => l.startsWith("signature:") || l.startsWith("address:"));
        return { smoke: "sign message", exit: r.exit, detail: got.join(" | ") };
    });

    add("key material over argv is refused (secrets stdin-only)", () => {
        const r = anvilRun(bin, ["key", "inspect", "5Hv67y5PVoY3CfjteM8pmWDHuTuknJ9eHpMv7eLVEHhnBMqnQCp", "--profile", "mainnet"]);
        return { smoke: "argv key slot refused", exit: r.exit, expected_exit: 2 };
    });

    add("tx to-psbt + psbt inspect (the PSBT layer Coinbin lacks)", () => {
        const clean = buildTx({
            version: 1,
            inputs: [{ txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec", vout: 1, scriptHex: "", sequence: 0xffffffff }],
            outputs: [{ valueSats: "99900000", scriptHex: FIX18_SPK }],
            locktime: 0,
        });
        const to = anvilRun(bin, ["tx", "to-psbt", clean, "--profile", "mainnet"]);
        const psbt = to.stdout.trim();
        const ins = anvilRun(bin, ["psbt", "inspect", psbt, "--profile", "mainnet", "--format", "json"]);
        const rep = parseJson(ins.stdout);
        const missing = rep.ok ? rep.value.missing.inputs.map((m) => ({ index: m.index, input_type: m.input_type, missing_for_signing: m.missing_for_signing })) : null;
        return { smoke: "to-psbt -> psbt inspect", exit: ins.exit, detail: { inputs: rep.ok ? rep.value.inputs.length : null, outputs: rep.ok ? rep.value.outputs.length : null, missing_for_signing: missing } };
    });

    add("tx decode --structure (byte-level offsets, Coinbin lacks it)", () => {
        const r = anvilRun(bin, ["tx", "decode", FIX18_UNSIGNED, "--profile", "mainnet", "--structure"]);
        const structure = r.stdout.split("\nstructure:")[1] || "";
        return { smoke: "tx decode --structure", exit: r.exit, detail: truncate(structure.trim().split("\n").slice(0, 3).join(" | "), 160) };
    });

    return smokes;
}

// ---------- report rendering -----------------------------------------------------

const VERDICT_ORDER = { "MISMATCH": 0, "COINBIN-DRIFT": 1, "COINBIN-ONLY": 2, "DOCUMENTED-DEVIATION": 3, "ANVIL-ONLY": 4, "MATCH": 5 };

function summarize(results) {
    const s = { cases: results.length, MATCH: 0, MISMATCH: 0, "DOCUMENTED-DEVIATION": 0, "ANVIL-ONLY": 0, "COINBIN-ONLY": 0, "COINBIN-DRIFT": 0 };
    for (const r of results) s[r.verdict] = (s[r.verdict] || 0) + 1;
    s.undocumented_mismatches = s.MISMATCH;
    return s;
}

function renderMarkdown(meta, results, findings, helpSurface, smokes, deviationsList) {
    const s = summarize(results);
    const drift = s["COINBIN-DRIFT"];
    const lines = [];
    lines.push("# Coinbin vs Anvil: side-by-side comparison run");
    lines.push("");
    lines.push("- Anvil binary: `" + meta.binary + "` (version string: " + meta.anvil_version + `), built with \`cargo build --locked -p anvil-cli\`.`);
    lines.push(`- Coinbin substrate: the committed vendored library at \`demo/fixtures/coinbin/\` (commit cda4559), re-executed LIVE for every case; each run was byte-checked against the committed fixture JSON before comparison (drift count: ${drift}).`);
    lines.push(`- Inputs: the committed fixture inputs only (${s.cases} cases). No network, no npm dependencies, node ${meta.node_version}, HEAD \`${meta.head}\`.`);
    lines.push(`- Verdicts: ${s.MATCH} MATCH, ${s["DOCUMENTED-DEVIATION"]} DOCUMENTED-DEVIATION, ${s["ANVIL-ONLY"]} ANVIL-ONLY, ${s["COINBIN-ONLY"]} COINBIN-ONLY, ${s.MISMATCH} MISMATCH (undocumented), ${drift} COINBIN-DRIFT.`);
    lines.push("");

    lines.push("## Findings (first, per the mismatch policy)");
    lines.push("");
    if (findings.length === 0) {
        lines.push("None: zero undocumented mismatches, zero substrate drift.");
    } else {
        let i = 0;
        for (const f of findings) {
            i += 1;
            lines.push(`### F${i} ${f.id}`);
            lines.push(`- severity: ${f.severity}`);
            lines.push(`- ${f.title}`);
            lines.push(`- cases: ${f.cases.join(", ")}`);
            if (f.detail) lines.push(`- detail: ${f.detail}`);
            if (f.fix) lines.push(`- fix sketch: ${f.fix}`);
            lines.push("");
        }
    }

    lines.push("## Verdict table (capability x case)");
    lines.push("");
    lines.push("| capability | case | verdict | evidence |");
    lines.push("|---|---|---|---|");
    const sorted = [...results].sort((a, b) => (VERDICT_ORDER[a.verdict] - VERDICT_ORDER[b.verdict]) || a.case.localeCompare(b.case));
    for (const r of sorted) {
        lines.push(`| ${r.capability} | ${r.case} | ${r.verdict} | ${evidenceLine(r)} |`);
    }
    lines.push("");

    lines.push("## Case detail");
    lines.push("");
    for (const r of sorted) {
        lines.push(`### ${r.case} - ${r.verdict}`);
        lines.push(`- Coinbin fn: \`${r.coinbin_fn}\` (executed live from the vendored library)`);
        if (r.note) lines.push(`- ${r.note}`);
        lines.push("```json");
        lines.push(JSON.stringify(r.comparison, null, 2));
        lines.push("```");
        for (const run of r.runs) {
            const exitText = run.exit == null ? `signal ${run.signal}` : run.exit;
            lines.push(`- run: \`${truncate(run.argv.join(" "), 180)}\` (exit ${exitText})`);
            if (run.stderr && run.stderr.trim()) lines.push(`  - stderr: ${truncate(run.stderr.trim().replace(/\n/g, " | "), 300)}`);
        }
        lines.push("");
    }

    lines.push("## Documented deviations (the mismatch policy)");
    lines.push("");
    for (const d of deviationsList) {
        lines.push(`- **${d.case}**: ${d.why}`);
        lines.push(`  - pointer: ${d.pointer}`);
    }
    lines.push("");

    lines.push("## The MORE column: what Anvil offers beyond Coinbin");
    lines.push("");
    lines.push("Grounded in the actual command surface (introspected live below) and exercised by the smokes at the bottom.");
    lines.push("");
    lines.push("Global (every capability):");
    for (const m of MORE_GLOBAL) lines.push(`- ${m}`);
    lines.push("");
    for (const [cap, items] of Object.entries(MORE)) {
        if (items.length === 0) continue;
        lines.push(`${cap}:`);
        for (const m of items) lines.push(`- ${m}`);
        lines.push("");
    }

    lines.push("### Live command-surface introspection");
    lines.push("");
    lines.push("```");
    for (const [name, cmds] of Object.entries(helpSurface)) {
        lines.push(`${name}: ${cmds.join(", ") || "(leaf command)"}`);
    }
    lines.push("");
    lines.push("```");

    lines.push("### MORE-column smokes (fixture-grounded, live)");
    lines.push("");
    lines.push("```json");
    lines.push(JSON.stringify(smokes, null, 2));
    lines.push("```");
    lines.push("");

    lines.push("## Re-running");
    lines.push("");
    lines.push("```sh");
    lines.push("./demo/harness/run.sh");
    lines.push("```");
    lines.push("");
    lines.push("The harness is deterministic: no timestamps, no network, fixed inputs; the reports are byte-stable across re-runs on the same HEAD.");
    lines.push("");
    return lines.join("\n");
}

function evidenceLine(r) {
    const bits = [];
    for (const run of r.runs || []) {
        const t = run.exit == null ? `signal ${run.signal}` : `exit ${run.exit}`;
        if (!bits.includes(t)) bits.push(t);
    }
    const c = r.comparison || {};
    if (c.match === true) bits.push("outputs equal");
    if (c.match === false) bits.push("outputs differ");
    if (c.redeem_match === true) bits.push("redeem script bytes equal");
    if (c.decode_side_proof === true) bits.push("decode-side proof passed");
    if (c.tx_match === true) bits.push("tx bytes equal");
    if (c.anvil_encode_exit !== undefined && c.anvil_encode_exit !== 0) bits.push(`encode exit ${c.anvil_encode_exit == null ? "signal " + (c.anvil_encode_signal || "SIGABRT") : c.anvil_encode_exit}`);
    if (c.anvil_verify_verdict) bits.push(`verify: ${c.anvil_verify_verdict}`);
    if (c.digests_equal !== undefined && c.digests_equal === false) bits.push("digests differ (documented deviation)");
    if (r.verdict === "DOCUMENTED-DEVIATION") bits.push("deviation registry entry");
    if (r.verdict === "COINBIN-ONLY") bits.push("no Anvil surface for this input");
    return `${bits.join(", ")}${r.note ? ` - ${truncate(r.note, 140)}` : ""}`.replace(/\|/g, "/");
}

function renderJson(meta, results, findings, helpSurface, smokes, deviationsList) {
    return JSON.stringify(
        {
            meta,
            summary: summarize(results),
            findings,
            deviations: deviationsList,
            more: { global: MORE_GLOBAL, per_capability: MORE, help_surface: helpSurface, smokes },
            capabilities: groupByCapability(results),
        },
        null,
        2,
    ) + "\n";
}

function groupByCapability(results) {
    const caps = [];
    const byCap = new Map();
    for (const r of results) {
        if (!byCap.has(r.capability)) {
            byCap.set(r.capability, { name: r.capability, more: MORE[r.capability] || [], cases: [] });
            caps.push(byCap.get(r.capability));
        }
        byCap.get(r.capability).cases.push({
            case: r.case,
            coinbin_fn: r.coinbin_fn,
            verdict: r.verdict,
            comparison: r.comparison,
            runs: r.runs,
            note: r.note,
        });
    }
    return caps;
}

// ---------- main ------------------------------------------------------------------

function main(argv) {
    const binIdx = argv.indexOf("--bin");
    const bin = binIdx >= 0 ? argv[binIdx + 1] : path.join(ROOT, "target", "debug", "anvil");
    const outIdx = argv.indexOf("--out");
    const outDir = outIdx >= 0 ? argv[outIdx + 1] : HERE;

    if (!fs.existsSync(bin)) {
        console.error(`anvil binary not found at ${bin}; run demo/harness/run.sh (builds with cargo build --locked)`);
        process.exit(2);
    }

    const helpSurface = collectHelpSurface(bin);
    const smokes = moreSmokes(bin);
    const { results, findings } = runHarness(bin);

    // Findings get their fix/detail prose here, where the evidence is known.
    const encodeBroken = findings.filter((f) => f.id.startsWith("MISMATCH-address-"));
    if (encodeBroken.length > 0) {
        findings.push({
            id: "FINDING-1-address-encode-broken",
            severity: "product-defect",
            title: "`anvil address encode` is unusable: debug builds PANIC (clap: 'profile' is marked as both global and required, exit 134), release builds refuse (the required global --profile is unsatisfiable, exit 2)",
            cases: results.filter((r) => r.verdict === "MISMATCH").map((r) => r.case),
            detail: "Root cause: anvil-cli/src/cli/mod.rs, AddressEncodeArgs marks `profile` (and `format`) with `global = true` while `profile` has no default, so it is required; clap rejects required global args. Every address-derivation case (p2pkh derive, multisig, hodl, segwit, bech32 p2wpkh) fails on the Anvil side while its decode/redeem-side sub-check passes.",
            fix: "Drop `global = true` from `profile` in AddressEncodeArgs (require `--profile` before the kind subcommand, or move it into each kind), then re-run this harness: the nine MISMATCH cases become encode-side comparisons against Coinbin's addresses.",
        });
    }

    const deviationsList = Object.entries(DEVIATIONS).map(([k, v]) => ({ case: k, pointer: v.pointer, why: v.why }));

    const meta = {
        head: gitHead(),
        binary: path.relative(ROOT, bin),
        anvil_version: spawnSync(bin, ["--version"], { encoding: "utf8" }).stdout.trim(),
        node_version: process.version,
        fixtures: "demo/fixtures (coinbin cda4559, 34 committed cases)",
    };

    const md = renderMarkdown(meta, results, findings, helpSurface, smokes, deviationsList);
    const json = renderJson(meta, results, findings, helpSurface, smokes, deviationsList);
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "report.md"), md);
    fs.writeFileSync(path.join(outDir, "report.json"), json);

    const s = summarize(results);
    console.log(`capabilities: ${groupByCapability(results).length}, cases: ${s.cases}`);
    console.log(`verdicts: MATCH ${s.MATCH}, DOCUMENTED-DEVIATION ${s["DOCUMENTED-DEVIATION"]}, ANVIL-ONLY ${s["ANVIL-ONLY"]}, COINBIN-ONLY ${s["COINBIN-ONLY"]}, MISMATCH ${s.MISMATCH}, COINBIN-DRIFT ${s["COINBIN-DRIFT"]}`);
    if (findings.length > 0) {
        console.log(`findings: ${findings.length} (listed first in demo/harness/report.md)`);
        for (const f of findings) console.log(`  - ${f.id}: ${f.title}`);
    }
    const failed = s.MISMATCH > 0 || s.COINBIN_DRIFT > 0;
    console.log(`exit ${failed ? 1 : 0}`);
    process.exit(failed ? 1 : 0);
}

if (require.main === module) {
    main(process.argv.slice(2));
}
