"use strict";

// Captures Coinbin's own behavior for fixed inputs into JSON fixtures, by
// running the vendored library in ./coinbin/ (verbatim from Coinbin commit
// cda4559) under node. Expected values are never hand-written: every value
// under "expected" is produced by executing the vendored coin.js here.
// Inputs are deterministic and mainnet-safe: the fixture keys are
// SHA-256-of-passphrase scratch keys created for fixtures only, never held
// funds.
//
// Usage (node v26.15.1):
//   PATH="/home/samer/pi-env/runtime/node/bin:$PATH" \
//     node demo/fixtures/capture.js --write [--only <capability-dir>]
//
// Drift verification is done by run.js, which recomputes every case in
// memory and byte-compares it against the committed JSON.

const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const HERE = __dirname;
const CAPTURED_FROM = "coinbin cda4559";

// Load order copied from Coinbin's own index.html (library subset only;
// jquery/bootstrap/qrcode/moment/aes and the coinbin.js app layer are not
// needed by any captured function).
const LOAD_ORDER = [
    "crypto-min.js",
    "crypto-sha256.js",
    "crypto-sha256-hmac.js",
    "sha512.js",
    "ripemd160.js",
    "jsbn.js",
    "ellipticcurve.js",
    "coin.js",
];

// Minimal browser-globals stub, documented in stub.js.
function loadCoinbin() {
    require("./stub.js");
    for (const f of LOAD_ORDER) {
        const code = fs.readFileSync(path.join(HERE, "coinbin", f), "utf8");
        vm.runInThisContext(code, { filename: f });
    }
    return globalThis.window.coinjs;
}

// Fixtures derived from anvil-core/src/fixtures.rs (Coinbin test.html
// vectors at commit cda4559). Inputs only; expected values come from runs.
const FIX18_UNSIGNED =
    "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";
const FIX18_SIGNED =
    "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";
const FIX19_UNSIGNED =
    "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";
const FIX19_SIGNED =
    "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2ffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";
const BIP143_P2WPKH_UNSIGNED =
    "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";
const FIX18_PREV_TXID = "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec";
const FIX18_PREV_SCRIPT = "76a914010966776006953d5567439e5e39f86a0d273bee88ac";
const FIX18_OUT_HASH160 = "097072524438d003d23a2f23edb65aae1bb3e469";

// Scratch passphrases for the fixture keys; the private key is
// SHA256(passphrase) via coinjs.newKeys (deterministic, offline). No real
// funds can exist on these keys.
const PASS_A = "anvil fixture alpha 001";
const PASS_B = "anvil fixture beta 002";
const PASS_C = "anvil fixture gamma 003";

// OP_RETURN payload literals: "anvil" + zero padding, 20 bytes;
// then 80 and 81 byte payloads to pin Coinbin's own size limit behavior.
const PAYLOAD_20 = "616e76696c" + "00".repeat(15);
const PAYLOAD_80 = "61".repeat(80);
const PAYLOAD_81 = "61".repeat(81);

function hex(bytes) {
    return Crypto.util.bytesToHex(bytes);
}

function decodeSummary(tx) {
    return {
        version: tx.version,
        lock_time: tx.lock_time,
        size_bytes: Number(tx.size()),
        ins: tx.ins.map((i) => ({
            txid: i.outpoint.hash,
            index: i.outpoint.index,
            script_hex: hex(i.script.buffer),
            sequence: i.sequence,
        })),
        outs: tx.outs.map((o) => ({
            value_sats: String(o.value),
            script_hex: hex(o.script.buffer),
        })),
        witness: tx.witness === false ? false : tx.witness,
    };
}

// Builds the full case registry. Everything derived (keys, addresses,
// unsigned transactions used as inputs to later cases) is computed here in a
// fixed order. coinjs.compressed is global state in coin.js; it is set
// explicitly before every group of calls that depends on it.
function buildRegistry() {
    const c = loadCoinbin();

    // Fixture key material, derived from the passphrases.
    c.compressed = false;
    const kA_u = c.newKeys(PASS_A);
    c.compressed = true;
    const kA_c = c.newKeys(PASS_A);
    const kB_c = c.newKeys(PASS_B);
    const kC_c = c.newKeys(PASS_C);

    // Addresses reused as inputs by later cases.
    const spendAddr18 = c.scripthash2address(FIX18_OUT_HASH160);
    const programA = hex(ripemd160(Crypto.SHA256(Crypto.util.hexToBytes(kA_c.pubkey), { asBytes: true }), { asBytes: true }));

    // Rebuild of the pinned unsigned fixture from parts; used as the input
    // to signing cases. The result is byte-identical to
    // anvil-core's COINBIN_MAINNET_UNSIGNED_HEX (cross-check noted in
    // README.md); the captured value is Coinbin's own output either way.
    const built18 = (() => {
        const t = c.transaction();
        t.addinput(FIX18_PREV_TXID, 1, FIX18_PREV_SCRIPT);
        t.addoutput(spendAddr18, 0.999);
        return t.serialize();
    })();

    // Hodl / multisig redeem scripts reused as spend-input scripts.
    const hodl = c.simpleHodlAddress(kA_c.pubkey, 500000);
    const ms22 = c.pubkeys2MultisigAddress([kA_c.pubkey, kB_c.pubkey], 2);

    // Segwit input script in Coinbin's own embedded-value encoding (the
    // value is stored in the input script; see coin.js
    // transactionHashSegWitV0's comment). Built with coinjs.script().
    const segwitScriptHex = (() => {
        const s = c.script();
        s.writeBytes(Crypto.util.hexToBytes(programA));
        s.writeOp(0);
        s.writeBytes(c.numToBytes(499900000, 8));
        return hex(s.buffer);
    })();

    const unsigned18 = c.transaction().deserialize(FIX18_UNSIGNED);
    const legacyHash = unsigned18.transactionHash(0, 1);
    const legacySig = unsigned18.transactionSig(0, kA_u.wif, 1);

    const cases = [
        // --- tx decode: deserialize + re-serialize round trip ------------
        {
            dir: "tx-decode",
            name: "unsigned-mainnet",
            coinbin_fn: "coinjs.transaction().deserialize + serialize",
            input: { tx_hex: FIX18_UNSIGNED },
            run: () => {
                const t = c.transaction().deserialize(FIX18_UNSIGNED);
                return Object.assign(decodeSummary(t), { roundtrip_hex: t.serialize() });
            },
        },
        {
            dir: "tx-decode",
            name: "signed-mainnet",
            coinbin_fn: "coinjs.transaction().deserialize + serialize",
            input: { tx_hex: FIX18_SIGNED },
            run: () => {
                const t = c.transaction().deserialize(FIX18_SIGNED);
                return Object.assign(decodeSummary(t), { roundtrip_hex: t.serialize() });
            },
        },
        {
            dir: "tx-decode",
            name: "unsigned-testnet",
            coinbin_fn: "coinjs.transaction().deserialize + serialize",
            input: { tx_hex: FIX19_UNSIGNED },
            run: () => {
                const t = c.transaction().deserialize(FIX19_UNSIGNED);
                return Object.assign(decodeSummary(t), { roundtrip_hex: t.serialize() });
            },
        },
        {
            dir: "tx-decode",
            name: "signed-testnet",
            coinbin_fn: "coinjs.transaction().deserialize + serialize",
            input: { tx_hex: FIX19_SIGNED },
            run: () => {
                const t = c.transaction().deserialize(FIX19_SIGNED);
                return Object.assign(decodeSummary(t), { roundtrip_hex: t.serialize() });
            },
        },
        {
            dir: "tx-decode",
            name: "bip143-p2wpkh-unsigned",
            coinbin_fn: "coinjs.transaction().deserialize + serialize",
            input: { tx_hex: BIP143_P2WPKH_UNSIGNED },
            run: () => {
                const t = c.transaction().deserialize(BIP143_P2WPKH_UNSIGNED);
                return Object.assign(decodeSummary(t), { roundtrip_hex: t.serialize() });
            },
        },

        // --- P2PKH address derivation + decode round trip ----------------
        {
            dir: "address-p2pkh",
            name: "derive-uncompressed",
            coinbin_fn: "coinjs.pubkey2address",
            input: { pubkey_hex: kA_u.pubkey },
            run: (input) => c.pubkey2address(input.pubkey_hex),
        },
        {
            dir: "address-p2pkh",
            name: "derive-compressed",
            coinbin_fn: "coinjs.pubkey2address",
            input: { pubkey_hex: kA_c.pubkey },
            run: (input) => c.pubkey2address(input.pubkey_hex),
        },
        {
            dir: "address-p2pkh",
            name: "decode-roundtrip",
            coinbin_fn: "coinjs.addressDecode",
            input: { address: kA_u.address },
            run: (input) => {
                const d = c.addressDecode(input.address);
                return { type: d.type, version: d.version, hash160_hex: hex(d.bytes) };
            },
        },

        // --- multisig addresses ------------------------------------------
        {
            dir: "address-multisig",
            name: "multisig-2of2",
            coinbin_fn: "coinjs.pubkeys2MultisigAddress",
            input: { pubkeys_hex: [kA_c.pubkey, kB_c.pubkey], required: 2 },
            run: (input) => c.pubkeys2MultisigAddress(input.pubkeys_hex, input.required),
        },
        {
            dir: "address-multisig",
            name: "multisig-2of3",
            coinbin_fn: "coinjs.pubkeys2MultisigAddress",
            input: { pubkeys_hex: [kA_c.pubkey, kB_c.pubkey, kC_c.pubkey], required: 2 },
            run: (input) => c.pubkeys2MultisigAddress(input.pubkeys_hex, input.required),
        },

        // --- hodl (CLTV) addresses ---------------------------------------
        {
            dir: "address-hodl",
            name: "cltv-height-500000",
            coinbin_fn: "coinjs.simpleHodlAddress",
            input: { pubkey_hex: kA_c.pubkey, checklocktimeverify: 500000 },
            run: (input) => c.simpleHodlAddress(input.pubkey_hex, input.checklocktimeverify),
        },
        {
            dir: "address-hodl",
            name: "cltv-timestamp-500000001",
            coinbin_fn: "coinjs.simpleHodlAddress",
            input: { pubkey_hex: kA_c.pubkey, checklocktimeverify: 500000001 },
            run: (input) => c.simpleHodlAddress(input.pubkey_hex, input.checklocktimeverify),
        },
        {
            dir: "address-hodl",
            name: "cltv-16-minimal-op",
            coinbin_fn: "coinjs.simpleHodlAddress",
            input: { pubkey_hex: kA_c.pubkey, checklocktimeverify: 16 },
            run: (input) => c.simpleHodlAddress(input.pubkey_hex, input.checklocktimeverify),
        },

        // --- P2SH-P2WPKH and native bech32 addresses ----------------------
        {
            dir: "address-segwit",
            name: "p2sh-p2wpkh",
            coinbin_fn: "coinjs.segwitAddress",
            input: { pubkey_hex: kA_c.pubkey },
            run: (input) => c.segwitAddress(input.pubkey_hex),
        },
        {
            dir: "address-bech32",
            name: "p2wpkh",
            coinbin_fn: "coinjs.bech32Address",
            input: { pubkey_hex: kA_c.pubkey },
            run: (input) => c.bech32Address(input.pubkey_hex),
        },
        {
            dir: "address-bech32",
            name: "redeemscript-roundtrip",
            coinbin_fn: "coinjs.bech32redeemscript",
            input: { address: c.bech32Address(kA_c.pubkey).address },
            run: (input) => c.bech32redeemscript(input.address),
        },

        // --- pubkey decompression ----------------------------------------
        {
            dir: "pubkey-decompress",
            name: "compressed-to-uncompressed",
            coinbin_fn: "coinjs.pubkeydecompress",
            input: { pubkey_hex: kA_c.pubkey },
            run: (input) => c.pubkeydecompress(input.pubkey_hex),
        },

        // --- WIF encode / decode ------------------------------------------
        {
            dir: "wif",
            name: "encode-uncompressed",
            coinbin_fn: "coinjs.privkey2wif",
            input: { privkey_hex: kA_u.privkey },
            run: (input) => {
                c.compressed = false;
                return c.privkey2wif(input.privkey_hex);
            },
        },
        {
            dir: "wif",
            name: "encode-compressed",
            coinbin_fn: "coinjs.privkey2wif",
            input: { privkey_hex: kA_c.privkey },
            run: (input) => {
                c.compressed = true;
                return c.privkey2wif(input.privkey_hex);
            },
        },
        {
            dir: "wif",
            name: "decode-privkey",
            coinbin_fn: "coinjs.wif2privkey",
            input: { wif: kA_u.wif },
            run: (input) => c.wif2privkey(input.wif),
        },
        {
            dir: "wif",
            name: "decode-address",
            coinbin_fn: "coinjs.wif2address",
            input: { wif: kA_c.wif },
            run: (input) => c.wif2address(input.wif),
        },
        {
            dir: "wif",
            name: "decode-pubkey",
            coinbin_fn: "coinjs.wif2pubkey",
            input: { wif: kA_c.wif },
            run: (input) => c.wif2pubkey(input.wif),
        },

        // --- OP_RETURN output build ---------------------------------------
        {
            dir: "opreturn-build",
            name: "opreturn-20byte",
            coinbin_fn: "coinjs.transaction().adddata + serialize",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 1,
                prevout_script_hex: FIX18_PREV_SCRIPT,
                spend_address: spendAddr18,
                spend_value_btc: "0.999",
                payload_hex: PAYLOAD_20,
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.prevout_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                t.adddata(input.payload_hex);
                return { tx_hex: t.serialize(), out_count: t.outs.length };
            },
        },
        {
            dir: "opreturn-build",
            name: "opreturn-80byte-rejected",
            // Wart captured as-is: Coinbin's adddata rejects an 80-byte
            // payload even though 80 bytes is the standardness limit
            // (adddata requires data.length < 160 hex chars, coin.js line
            // ~1046). Documented in README.md.
            coinbin_fn: "coinjs.transaction().adddata",
            input: { payload_hex: PAYLOAD_80 },
            run: (input) => ({ added: c.transaction().adddata(input.payload_hex) }),
        },
        {
            dir: "opreturn-build",
            name: "opreturn-81byte-rejected",
            // The 81-byte replay-mark payload Anvil's motivating workflow
            // uses; Coinbin rejects it the same way as 80 bytes.
            coinbin_fn: "coinjs.transaction().adddata",
            input: { payload_hex: PAYLOAD_81 },
            run: (input) => ({ added: c.transaction().adddata(input.payload_hex) }),
        },

        // --- tx build + sign ----------------------------------------------
        {
            dir: "tx-build-sign",
            name: "build-unsigned-p2pkh",
            coinbin_fn: "coinjs.transaction().addinput/addoutput + serialize",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 1,
                prevout_script_hex: FIX18_PREV_SCRIPT,
                spend_address: spendAddr18,
                spend_value_btc: "0.999",
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.prevout_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                return { tx_hex: t.serialize() };
            },
        },
        {
            dir: "tx-build-sign",
            name: "sign-p2pkh",
            coinbin_fn: "coinjs.transaction().sign (signinput, RFC6979 deterministicK)",
            input: { unsigned_tx_hex: built18, wif: kA_u.wif, sighash_type: 1 },
            run: (input) => {
                const t = c.transaction().deserialize(input.unsigned_tx_hex);
                return { signed_tx_hex: t.sign(input.wif, input.sighash_type) };
            },
        },
        {
            dir: "tx-build-sign",
            name: "sign-segwit-p2wpkh",
            // Coinbin's own embedded-value segwit encoding on the input
            // script; signsegwit strips it from the scriptSig and emits a
            // witness stack.
            coinbin_fn: "coinjs.transaction().signsegwit",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 0,
                input_script_hex: segwitScriptHex,
                spend_address: c.bech32Address(kA_c.pubkey).address,
                spend_value_btc: "0.004999",
                wif: kA_c.wif,
                sighash_type: 1,
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.input_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                t.signsegwit(0, input.wif, input.sighash_type);
                return { signed_tx_hex: t.serialize(), witness: t.witness };
            },
        },
        {
            dir: "tx-build-sign",
            name: "sign-hodl",
            coinbin_fn: "coinjs.transaction().signhodl",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 0,
                input_script_hex: hodl.redeemScript,
                spend_address: spendAddr18,
                spend_value_btc: "0.005",
                wif: kA_c.wif,
                sighash_type: 1,
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.input_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                t.sign(input.wif, input.sighash_type);
                return { signed_tx_hex: t.serialize() };
            },
        },
        {
            dir: "tx-build-sign",
            name: "sign-multisig-2of2",
            coinbin_fn: "coinjs.transaction().signmultisig",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 0,
                input_script_hex: ms22.redeemScript,
                spend_address: spendAddr18,
                spend_value_btc: "0.005",
                wif_first: kA_c.wif,
                wif_second: kB_c.wif,
                sighash_type: 1,
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.input_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                t.sign(input.wif_first, input.sighash_type);
                t.sign(input.wif_second, input.sighash_type);
                return { signed_tx_hex: t.serialize() };
            },
        },

        // --- sighash + ECDSA verify ----------------------------------------
        {
            dir: "sighash",
            name: "legacy-sighash",
            coinbin_fn: "coinjs.transaction().transactionHash",
            input: { tx_hex: FIX18_UNSIGNED, index: 0, sighash_type: 1 },
            run: (input) => {
                const t = c.transaction().deserialize(input.tx_hex);
                return { sighash_hex: t.transactionHash(input.index, input.sighash_type) };
            },
        },
        {
            dir: "sighash",
            name: "legacy-signature",
            coinbin_fn: "coinjs.transaction().transactionSig",
            input: { tx_hex: FIX18_UNSIGNED, index: 0, wif: kA_u.wif, sighash_type: 1 },
            run: (input) => {
                const t = c.transaction().deserialize(input.tx_hex);
                return { signature_hex: t.transactionSig(input.index, input.wif, input.sighash_type) };
            },
        },
        {
            dir: "sighash",
            name: "ecdsa-verify",
            coinbin_fn: "coinjs.verifySignature",
            input: { hash_hex: legacyHash, signature_hex: legacySig, pubkey_hex: kA_u.pubkey },
            run: (input) => ({
                valid: c.verifySignature(
                    Crypto.util.hexToBytes(input.hash_hex),
                    Crypto.util.hexToBytes(input.signature_hex),
                    Crypto.util.hexToBytes(input.pubkey_hex)
                ),
            }),
        },
        {
            dir: "sighash",
            name: "segwit-v0-sighash",
            // BIP 143-style hash over Coinbin's embedded-value segwit input
            // encoding (see the non-standard note in coin.js
            // transactionHashSegWitV0).
            coinbin_fn: "coinjs.transaction().transactionHashSegWitV0",
            input: {
                prevout_txid: FIX18_PREV_TXID,
                prevout_index: 0,
                input_script_hex: segwitScriptHex,
                spend_address: c.bech32Address(kA_c.pubkey).address,
                spend_value_btc: "0.004999",
                index: 0,
                sighash_type: 1,
            },
            run: (input) => {
                const t = c.transaction();
                t.addinput(input.prevout_txid, input.prevout_index, input.input_script_hex);
                t.addoutput(input.spend_address, Number(input.spend_value_btc));
                const u = c.transaction().deserialize(t.serialize());
                return { result: u.transactionHashSegWitV0(input.index, input.sighash_type) };
            },
        },
    ];

    return { cases, built18, fix18Unsigned: FIX18_UNSIGNED };
}

function render(c) {
    const payload = {
        input: c.input,
        expected: c.run(c.input),
        coinbin_fn: c.coinbin_fn,
        captured_from: CAPTURED_FROM,
    };
    return JSON.stringify(payload, null, 2) + "\n";
}

function dirReadme(dir) {
    const nodeBin = "/home/samer/pi-env/runtime/node/bin";
    return [
        `Captured Coinbin behavior fixtures: ${dir}.`,
        "",
        `Re-capture (node v26.15.1): PATH="${nodeBin}:$PATH" node demo/fixtures/capture.js --write --only ${dir}`,
        `Drift check (all capabilities): PATH="${nodeBin}:$PATH" node demo/fixtures/run.js`,
        "",
        "Substrate: ../coinbin/ verbatim from Coinbin commit cda4559 (MIT).",
        "Expected values are Coinbin's own outputs, captured as-is; see ../README.md.",
        "",
    ].join("\n");
}

function main(argv) {
    const write = argv.includes("--write");
    const onlyIdx = argv.indexOf("--only");
    const only = onlyIdx >= 0 ? argv[onlyIdx + 1] : null;
    const { cases, built18 } = buildRegistry();

    // Provenance cross-check, reported to the operator on every run: the
    // rebuilt fixture-18 unsigned tx must equal anvil-core's pinned hex.
    const crossCheck = built18 === FIX18_UNSIGNED ? "MATCH" : "DIFFERS";

    let written = 0;
    for (const c of cases) {
        if (only && c.dir !== only) continue;
        const text = render(c);
        const dir = path.join(HERE, c.dir);
        fs.mkdirSync(dir, { recursive: true });
        const file = path.join(dir, `${c.name}.json`);
        if (write) fs.writeFileSync(file, text);
        written++;
    }
    if (write) {
        const seen = new Set();
        for (const c of cases) {
            if (only && c.dir !== only) continue;
            if (seen.has(c.dir)) continue;
            seen.add(c.dir);
            fs.writeFileSync(path.join(HERE, c.dir, "README.md"), dirReadme(c.dir));
        }
    }
    console.log(`build-18 cross-check vs anvil-core fixture: ${crossCheck}`);
    console.log(`${write ? "wrote" : "rendered"} ${written} case(s)${only ? ` in ${only}` : " across all capability dirs"}`);
    if (!write) console.log("(dry run; pass --write to write files)");
}

if (require.main === module) {
    main(process.argv.slice(2));
}

module.exports = { buildRegistry, render, CAPTURED_FROM };
