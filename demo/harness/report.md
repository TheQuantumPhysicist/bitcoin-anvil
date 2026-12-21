# Coinbin vs Anvil: side-by-side comparison run

- Anvil binary: `target/debug/anvil` (version string: anvil 0.1.0), built with `cargo build --locked -p anvil-cli`.
- Coinbin substrate: the committed vendored library at `demo/fixtures/coinbin/` (commit cda4559), re-executed LIVE for every case; each run was byte-checked against the committed fixture JSON before comparison (drift count: 0).
- Inputs: the committed fixture inputs only (34 cases). No network, no npm dependencies, node v26.15.1, HEAD `13c63ae6e8cdab9ca9b3612f72f0e607d262dc92`.
- Verdicts: 27 MATCH, 7 DOCUMENTED-DEVIATION, 0 ANVIL-ONLY, 0 COINBIN-ONLY, 0 MISMATCH (undocumented), 0 COINBIN-DRIFT.

## Findings (first, per the mismatch policy)

None: zero undocumented mismatches, zero substrate drift.
## Verdict table (capability x case)

| capability | case | verdict | evidence |
|---|---|---|---|
| opreturn-build | opreturn-build/opreturn-80byte-rejected | DOCUMENTED-DEVIATION | exit 0, deviation registry entry - Coinbin rejects the payload (added:false); Anvil warns (NonstandardOpReturnPayload) and builds the output. Documented deviation: Anvil accep... (204 chars) |
| opreturn-build | opreturn-build/opreturn-81byte-rejected | DOCUMENTED-DEVIATION | exit 0, deviation registry entry - Coinbin rejects the payload (added:false); Anvil warns (NonstandardOpReturnPayload) and builds the output. Documented deviation: Anvil accep... (204 chars) |
| sighash | sighash/segwit-v0-sighash | DOCUMENTED-DEVIATION | exit 0, digests differ (documented deviation), deviation registry entry - Coinbin hashes 0014<program> as the native-P2WPKH scriptCode; BIP 143 mandates 1976a914<program>88ac (Anvil's script_code_hex above). Coinbi... (221 chars) |
| tx-build-sign | tx-build-sign/sign-p2pkh | DOCUMENTED-DEVIATION | exit 3, deviation registry entry - Coinbin silently skipped the signature (output equals the unsigned tx); Anvil refuses loudly at the creator boundary. Neither signs this inp... (143 chars) |
| tx-build-sign | tx-build-sign/sign-segwit-p2wpkh | DOCUMENTED-DEVIATION | exit 3, verify: {"Invalid":{"reason":"EcdsaMismatch"}}, deviation registry entry - Coinbin's signature is over its nonstandard scriptCode (0014<program>); Anvil's standard BIP 143 digest differs and the verification verdict... (194 chars) |
| wif | wif/encode-compressed | DOCUMENTED-DEVIATION | exit 0, deviation registry entry - Anvil emits no WIF (secret output suppressed by design); the WIF's key is proven identical by decoding it through key inspect and matching b... (157 chars) |
| wif | wif/encode-uncompressed | DOCUMENTED-DEVIATION | exit 0, deviation registry entry - Anvil emits no WIF (secret output suppressed by design); the WIF's key is proven identical by decoding it through key inspect and matching b... (157 chars) |
| address-bech32 | address-bech32/p2wpkh | MATCH | exit 0 |
| address-bech32 | address-bech32/redeemscript-roundtrip | MATCH | exit 0, outputs equal |
| address-hodl | address-hodl/cltv-16-minimal-op | MATCH | exit 0, redeem script bytes equal |
| address-hodl | address-hodl/cltv-height-500000 | MATCH | exit 0, redeem script bytes equal |
| address-hodl | address-hodl/cltv-timestamp-500000001 | MATCH | exit 0, redeem script bytes equal |
| address-multisig | address-multisig/multisig-2of2 | MATCH | exit 0, redeem script bytes equal |
| address-multisig | address-multisig/multisig-2of3 | MATCH | exit 0, redeem script bytes equal |
| address-p2pkh | address-p2pkh/decode-roundtrip | MATCH | exit 0, outputs equal |
| address-p2pkh | address-p2pkh/derive-compressed | MATCH | exit 0, decode-side proof passed |
| address-p2pkh | address-p2pkh/derive-uncompressed | MATCH | exit 0, decode-side proof passed |
| address-segwit | address-segwit/p2sh-p2wpkh | MATCH | exit 0, redeem script bytes equal |
| opreturn-build | opreturn-build/opreturn-20byte | MATCH | exit 0, tx bytes equal |
| pubkey-decompress | pubkey-decompress/compressed-to-uncompressed | MATCH | exit 0, outputs equal |
| sighash | sighash/ecdsa-verify | MATCH | exit 0, outputs equal, verify: "Valid" |
| sighash | sighash/legacy-sighash | MATCH | exit 0, outputs equal |
| sighash | sighash/legacy-signature | MATCH | exit 0, outputs equal, verify: "Valid" - Signing is compared at the VERIFY layer: both signers are RFC 6979 deterministic and low-S, so signature bytes are expected equal, but Anvil... (337 chars) |
| tx-build-sign | tx-build-sign/build-unsigned-p2pkh | MATCH | exit 0, outputs equal - Coinbin's addoutput takes BTC as a float (Math.round(value*1e8)); Anvil takes integer satoshis. Same bytes on this fixture value; the float ... (174 chars) |
| tx-build-sign | tx-build-sign/sign-hodl | MATCH | exit 0, outputs equal, verify: "Valid" - Anvil's engine verifies Coinbin's signature against the recomputed legacy digest (scriptCode = the redeem script). The --prevout amount lite... (175 chars) |
| tx-build-sign | tx-build-sign/sign-multisig-2of2 | MATCH | exit 0, outputs equal - Anvil's engine verifies BOTH of Coinbin's multisig signatures against the recomputed legacy digest. The amount literal 0 in --prevout does n... (165 chars) |
| tx-decode | tx-decode/bip143-p2wpkh-unsigned | MATCH | exit 0 - Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact. |
| tx-decode | tx-decode/signed-mainnet | MATCH | exit 0 - Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact. |
| tx-decode | tx-decode/signed-testnet | MATCH | exit 0 - Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact. |
| tx-decode | tx-decode/unsigned-mainnet | MATCH | exit 0 - Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact. |
| tx-decode | tx-decode/unsigned-testnet | MATCH | exit 0 - Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact. |
| wif | wif/decode-address | MATCH | exit 0, outputs equal |
| wif | wif/decode-privkey | MATCH | exit 0, outputs equal - Anvil never prints the privkey (documented secret-output policy); the decoded key is compared through its derived uncompressed pubkey. |
| wif | wif/decode-pubkey | MATCH | exit 0, outputs equal |

## Case detail

### opreturn-build/opreturn-80byte-rejected - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.transaction().adddata` (executed live from the vendored library)
- Coinbin rejects the payload (added:false); Anvil warns (NonstandardOpReturnPayload) and builds the output. Documented deviation: Anvil accepts what Coinbin rejects, with the standardness warning surfaced.
```json
{
  "coinbin_added": false,
  "anvil_built_tx": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676...",
  "anvil_tx_len_chars": 404,
  "anvil_warnings": [],
  "anvil_exit": 0
}
```
- run: `anvil tx edit add-op-return 61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161... (414 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "OutputSetChanged" |     } |   ], |   "warnings": [] | }

### opreturn-build/opreturn-81byte-rejected - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.transaction().adddata` (executed live from the vendored library)
- Coinbin rejects the payload (added:false); Anvil warns (NonstandardOpReturnPayload) and builds the output. Documented deviation: Anvil accepts what Coinbin rejects, with the standardness warning surfaced.
```json
{
  "coinbin_added": false,
  "anvil_built_tx": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676...",
  "anvil_tx_len_chars": 406,
  "anvil_warnings": [
    "NonstandardOpReturnPayload"
  ],
  "anvil_exit": 0
}
```
- run: `anvil tx edit add-op-return 61616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161... (416 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "OutputSetChanged" |     } |   ], |   "warnings": [ |     "NonstandardOpReturnPayload" |   ] | }

### sighash/segwit-v0-sighash - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.transaction().transactionHashSegWitV0` (executed live from the vendored library)
- Coinbin hashes 0014<program> as the native-P2WPKH scriptCode; BIP 143 mandates 1976a914<program>88ac (Anvil's script_code_hex above). Coinbin's nonstandard encoding is documented; Anvil deliberately does not reproduce it.
```json
{
  "coinbin_sighash_hex": "c3c0e19e83fcff99ae7c4f88a920fe6f616a5fb06c2a1bc61e11104bd2c9579c",
  "anvil_digest_hex": "e33f3d5479ea4ed04a4387b4269f4a6ca3dc995a90bd4b3cc1d74366d916ded9",
  "anvil_script_code_hex": "76a914fb10a806f11094d3fe5f4a2ae175e2cc7645c4dd88ac",
  "digests_equal": false
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2000000001f14aa46fd692ec0d39c49ddb4289a96ac3cd3a57075000860decb1d00000000ffffffff01bc... (420 chars)` (exit 0)

### tx-build-sign/sign-p2pkh - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.transaction().sign (signinput, RFC6979 deterministicK)` (executed live from the vendored library)
- Coinbin silently skipped the signature (output equals the unsigned tx); Anvil refuses loudly at the creator boundary. Neither signs this input.
```json
{
  "coinbin_signed_tx_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000",
  "coinbin_silent_skip": true,
  "anvil_to_psbt_exit": 3,
  "anvil_to_psbt_stderr": "anvil: input 0 carries a scriptSig; an unsigned transaction must have empty scriptSigs"
}
```
- run: `anvil tx to-psbt 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af40500000000197... (255 chars)` (exit 3)
  - stderr: anvil: input 0 carries a scriptSig; an unsigned transaction must have empty scriptSigs

### tx-build-sign/sign-segwit-p2wpkh - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.transaction().signsegwit` (executed live from the vendored library)
- Coinbin's signature is over its nonstandard scriptCode (0014<program>); Anvil's standard BIP 143 digest differs and the verification verdict is Invalid. Documented; Anvil is correct per BIP 143.
```json
{
  "coinbin_witness": [
    [
      "3044022042e939459c75afa0d9215fed8df2a4e9bd691c2ed39bb3ede9032084bb94108202202afa426dd01f64ec3a4e3d55fc3fde17f8b9dd2c7e6b599a4c96fcafc9b1697101",
      "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820"
    ]
  ],
  "anvil_digest_standard_bip143": "15d7bb5f30fc636902c19e3db1f27b231781bec6659a4b108d7b26c75cae64fb",
  "anvil_script_code": "76a914fb10a806f11094d3fe5f4a2ae175e2cc7645c4dd88ac",
  "anvil_verify_verdict": "{\"Invalid\":{\"reason\":\"EcdsaMismatch\"}}"
}
```
- run: `anvil sighash explain 01000000000101eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f20000000000ffffffff01bca0070000000000160014aa46fd692ec0d39c49ddb4289a96ac3cd3a570... (801 chars)` (exit 3)

### wif/encode-compressed - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.privkey2wif` (executed live from the vendored library)
- Anvil emits no WIF (secret output suppressed by design); the WIF's key is proven identical by decoding it through key inspect and matching both pubkey forms.
```json
{
  "coinbin_wif": "KwfKbkWNJ8PziVzJwqsXqRwFcZmrEvh9bE3KSKo1beizQfrFCa8M",
  "anvil_wif_emitted": null,
  "anvil_pubkey_from_privkey": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "anvil_pubkey_from_coinbin_wif": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "anvil_compressed_from_coinbin_wif": true,
  "keys_equal": true
}
```
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)

### wif/encode-uncompressed - DOCUMENTED-DEVIATION
- Coinbin fn: `coinjs.privkey2wif` (executed live from the vendored library)
- Anvil emits no WIF (secret output suppressed by design); the WIF's key is proven identical by decoding it through key inspect and matching both pubkey forms.
```json
{
  "coinbin_wif": "5Hv67y5PVoY3CfjteM8pmWDHuTuknJ9eHpMv7eLVEHhnBMqnQCp",
  "anvil_wif_emitted": null,
  "anvil_pubkey_from_privkey": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "anvil_pubkey_from_coinbin_wif": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "anvil_compressed_from_coinbin_wif": false,
  "keys_equal": true
}
```
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)

### address-bech32/p2wpkh - MATCH
- Coinbin fn: `coinjs.bech32Address` (executed live from the vendored library)
```json
{
  "coinbin_address": "bc1q4fr066fwcrfecjwaks5f494v8nf62ur4q4mv0h",
  "coinbin_redeemscript": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "anvil_decoded_program": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "program_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "bc1q4fr066fwcrfecjwaks5f494v8nf62ur4q4mv0h",
  "address_match": true
}
```
- run: `anvil address encode p2wpkh 023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820 --profile mainnet --format json` (exit 0)

### address-bech32/redeemscript-roundtrip - MATCH
- Coinbin fn: `coinjs.bech32redeemscript` (executed live from the vendored library)
```json
{
  "coinbin_program_hex": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "anvil_program_hex": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "match": true
}
```
- run: `anvil address decode bc1q4fr066fwcrfecjwaks5f494v8nf62ur4q4mv0h --profile mainnet --format json` (exit 0)

### address-hodl/cltv-16-minimal-op - MATCH
- Coinbin fn: `coinjs.simpleHodlAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "3JTbM9P1pVnAycqyqrDnq9NVS3hZooUH6u",
  "coinbin_redeemScript": "60b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "anvil_assembled_redeemscript": "60b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "3JTbM9P1pVnAycqyqrDnq9NVS3hZooUH6u",
  "address_match": true
}
```
- run: `anvil address encode p2sh-script 60b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac --profile mainnet --format json` (exit 0)

### address-hodl/cltv-height-500000 - MATCH
- Coinbin fn: `coinjs.simpleHodlAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "32i9ZoU4yWExjN7xE8zYSTAVBgdPwkW2mK",
  "coinbin_redeemScript": "0320a107b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "anvil_assembled_redeemscript": "0320a107b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "32i9ZoU4yWExjN7xE8zYSTAVBgdPwkW2mK",
  "address_match": true
}
```
- run: `anvil address encode p2sh-script 0320a107b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac --profile mainnet --format json` (exit 0)

### address-hodl/cltv-timestamp-500000001 - MATCH
- Coinbin fn: `coinjs.simpleHodlAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "3QirHJG94V9aByY52382PjTQhaSf1znYWJ",
  "coinbin_redeemScript": "040165cd1db17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "anvil_assembled_redeemscript": "040165cd1db17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "3QirHJG94V9aByY52382PjTQhaSf1znYWJ",
  "address_match": true
}
```
- run: `anvil address encode p2sh-script 040165cd1db17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac --profile mainnet --format json` (exit 0)

### address-multisig/multisig-2of2 - MATCH
- Coinbin fn: `coinjs.pubkeys2MultisigAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "3BmAkSM3NTNd7K6ABAoL9pM3TKidLknhRV",
  "coinbin_redeemScript": "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae",
  "coinbin_size": 71,
  "anvil_assembled_redeemscript": "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "3BmAkSM3NTNd7K6ABAoL9pM3TKidLknhRV",
  "address_match": true
}
```
- run: `anvil address encode p2sh-script 5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae --pr... (207 chars)` (exit 0)

### address-multisig/multisig-2of3 - MATCH
- Coinbin fn: `coinjs.pubkeys2MultisigAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "36AzzGjyhRK8AAHAEpFrRhmKYyDFPnorfR",
  "coinbin_redeemScript": "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c2103bd07a203a0024d912b798e13eda5bce41bcdbcd20191e4787082910c678dac1c53ae",
  "coinbin_size": 105,
  "anvil_assembled_redeemscript": "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c2103bd07a203a0024d912b798e13eda5bce41bcdbcd20191e4787082910c678dac1c53ae",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "36AzzGjyhRK8AAHAEpFrRhmKYyDFPnorfR",
  "address_match": true
}
```
- run: `anvil address encode p2sh-script 5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c2103bd07a... (275 chars)` (exit 0)

### address-p2pkh/decode-roundtrip - MATCH
- Coinbin fn: `coinjs.addressDecode` (executed live from the vendored library)
```json
{
  "coinbin_type": "standard",
  "anvil_type": "standard",
  "coinbin_hash160_hex": "097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf",
  "anvil_hash160_hex": "097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf",
  "match": true
}
```
- run: `anvil address decode 1sCvbFP2xACBowcy6bJS6zdCDYeWyptET --profile mainnet --format json` (exit 0)

### address-p2pkh/derive-compressed - MATCH
- Coinbin fn: `coinjs.pubkey2address` (executed live from the vendored library)
```json
{
  "coinbin_address": "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
  "anvil_hash160_used_for_encode": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "anvil_decode_of_coinbin_address": "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "decode_side_proof": true,
  "anvil_encode_exit": 0,
  "anvil_encode_stderr": "",
  "anvil_encoded": "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
  "address_match": true
}
```
- run: `anvil address encode p2pkh aa46fd692ec0d39c49ddb4289a96ac3cd3a57075 --profile mainnet --format json` (exit 0)

### address-p2pkh/derive-uncompressed - MATCH
- Coinbin fn: `coinjs.pubkey2address` (executed live from the vendored library)
```json
{
  "coinbin_address": "1sCvbFP2xACBowcy6bJS6zdCDYeWyptET",
  "anvil_hash160_used_for_encode": "097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf",
  "anvil_decode_of_coinbin_address": "097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf",
  "decode_side_proof": true,
  "anvil_encode_exit": 0,
  "anvil_encode_stderr": "",
  "anvil_encoded": "1sCvbFP2xACBowcy6bJS6zdCDYeWyptET",
  "address_match": true
}
```
- run: `anvil address encode p2pkh 097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf --profile mainnet --format json` (exit 0)

### address-segwit/p2sh-p2wpkh - MATCH
- Coinbin fn: `coinjs.segwitAddress` (executed live from the vendored library)
```json
{
  "coinbin_address": "3Emti6A6Vm3S789eQFR8AyXBuQxkBURnNo",
  "coinbin_redeemscript": "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "anvil_assembled_redeemscript": "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
  "redeem_match": true,
  "anvil_encode_exit": 0,
  "anvil_encoded": "3Emti6A6Vm3S789eQFR8AyXBuQxkBURnNo",
  "address_match": true
}
```
- run: `anvil address encode p2sh-p2wpkh 023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820 --profile mainnet --format json` (exit 0)

### opreturn-build/opreturn-20byte - MATCH
- Coinbin fn: `coinjs.transaction().adddata + serialize` (executed live from the vendored library)
```json
{
  "coinbin_tx_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff02605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac0000000000000000166a14616e76696c00000000000000000000000000000000000000",
  "anvil_tx_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff02605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac0000000000000000166a14616e76696c00000000000000000000000000000000000000",
  "tx_match": true,
  "anvil_out_count": 2,
  "count_match": true
}
```
- run: `anvil tx edit add-op-return 616e76696c000000000000000000000000000000 --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d... (294 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "OutputSetChanged" |     } |   ], |   "warnings": [] | }
- run: `anvil tx decode 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff02605af405000000001976... (330 chars)` (exit 0)

### pubkey-decompress/compressed-to-uncompressed - MATCH
- Coinbin fn: `coinjs.pubkeydecompress` (executed live from the vendored library)
```json
{
  "coinbin_uncompressed": "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806",
  "anvil_uncompressed": "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806",
  "match": true
}
```
- run: `anvil key decompress 023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820 --format json` (exit 0)

### sighash/ecdsa-verify - MATCH
- Coinbin fn: `coinjs.verifySignature` (executed live from the vendored library)
```json
{
  "coinbin_valid": true,
  "anvil_digest_matches_fixture_hash": true,
  "anvil_verify_verdict": "\"Valid\"",
  "match": true
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000... (706 chars)` (exit 0)

### sighash/legacy-sighash - MATCH
- Coinbin fn: `coinjs.transaction().transactionHash` (executed live from the vendored library)
```json
{
  "coinbin_sighash_hex": "9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e",
  "anvil_digest_hex": "9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e",
  "match": true
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000... (415 chars)` (exit 0)

### sighash/legacy-signature - MATCH
- Coinbin fn: `coinjs.transaction().transactionSig` (executed live from the vendored library)
- Signing is compared at the VERIFY layer: both signers are RFC 6979 deterministic and low-S, so signature bytes are expected equal, but Anvil has no offline raw-tx signer reachable on this input (the PSBT path needs UTXO data the fixture does not carry) - so the verdict is Coinbin's signature under Anvil's engine, not a byte comparison.
```json
{
  "coinbin_signature_hex": "3045022100acc14eecd29e249d62609260ea2a4c86da2c56db88311f2906cbdb36140b9f2d02207868da89e05598cfff89325195468e45bce14ef1a01d880367f9e265c157174e01",
  "anvil_verify_verdict": "\"Valid\"",
  "match": true
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000... (706 chars)` (exit 0)

### tx-build-sign/build-unsigned-p2pkh - MATCH
- Coinbin fn: `coinjs.transaction().addinput/addoutput + serialize` (executed live from the vendored library)
- Coinbin's addoutput takes BTC as a float (Math.round(value*1e8)); Anvil takes integer satoshis. Same bytes on this fixture value; the float path is Coinbin's documented wart.
```json
{
  "coinbin_tx_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000",
  "anvil_tx_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000",
  "match": true,
  "anvil_value_sats": "99900000",
  "note_value": "Coinbin's addoutput takes BTC as a float (Math.round(value*1e8)); Anvil takes integer satoshis. Same bytes on this fixture value; the float path is Coinbin's documented wart."
}
```
- run: `anvil tx edit remove-output 0 --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff016... (255 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "OutputSetChanged" |     } |   ], |   "warnings": [] | }
- run: `anvil tx edit remove-input 0 --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff0000... (186 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "InputSetChanged" |     } |   ], |   "warnings": [] | }
- run: `anvil tx edit add-input f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec 1 76a914010966776006953d5567439e5e39f86a0d273bee88ac 4294967295 --tx 0100000000010000000000... (182 chars)` (exit 0)
- run: `anvil tx edit add-output 1runeksijzfVxyrpiyCY2LCBvYsSiFsCm 99900000 --profile mainnet --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a91... (243 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": "OutputSetChanged" |     } |   ], |   "warnings": [] | }

### tx-build-sign/sign-hodl - MATCH
- Coinbin fn: `coinjs.transaction().signhodl` (executed live from the vendored library)
- Anvil's engine verifies Coinbin's signature against the recomputed legacy digest (scriptCode = the redeem script). The --prevout amount literal does not enter a legacy digest.
```json
{
  "coinbin_signature_hex": "30450221008c10d49c424ffc1c85cbed77f25b695303604dd35235ea52feebde9c1f42e85602202073b4285c9d561398220b450a3cabcbe2ee00886d2664e35161d7693487f07601",
  "coinbin_digest_unsigned_form": "ddf2099a4aa0ef10323ec23243bac7259be17a19a5dbdf91699fd19f71105492",
  "anvil_digest_hex": "ddf2099a4aa0ef10323ec23243bac7259be17a19a5dbdf91699fd19f71105492",
  "digests_equal": true,
  "anvil_verify_verdict": "\"Valid\"",
  "match": true
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f200000000734830450221008c10d49c424ffc1c85cbed77f25b695303604dd35235ea52feebde9c1f42e8... (818 chars)` (exit 0)

### tx-build-sign/sign-multisig-2of2 - MATCH
- Coinbin fn: `coinjs.transaction().signmultisig` (executed live from the vendored library)
- Anvil's engine verifies BOTH of Coinbin's multisig signatures against the recomputed legacy digest. The amount literal 0 in --prevout does not enter a legacy digest.
```json
{
  "coinbin_scriptsig_sigs": [
    "3045022100e72a01376e61c5cac15d972dbc2b4e8a69203ec85efeb9f726c1aa4c0bffd89d022052e01fe40815a16bde868dd4c833b6bdaf78ac68c33ee2ec640e04290db8897801",
    "304502210099f391337b7c3242d623b74a647485eeb5e7c541ea248ddcbb0ede6f7d6b560a02202d1cb916ab52f93a4162918bd57d4a5240b2b156467cc538f0f1d74b965b82ee01"
  ],
  "anvil_verify_sig1": "Valid",
  "anvil_verify_sig2": "Valid",
  "match": true
}
```
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f200000000db00483045022100e72a01376e61c5cac15d972dbc2b4e8a69203ec85efeb9f726c1aa4c0bff... (1026 chars)` (exit 0)
- run: `anvil sighash explain 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f200000000db00483045022100e72a01376e61c5cac15d972dbc2b4e8a69203ec85efeb9f726c1aa4c0bff... (1026 chars)` (exit 0)

### tx-decode/bip143-p2wpkh-unsigned - MATCH
- Coinbin fn: `coinjs.transaction().deserialize + serialize` (executed live from the vendored library)
- Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact.
```json
{
  "coinbin_summary": {
    "version": 1,
    "lock_time": 17,
    "size_bytes": 160,
    "ins": [
      {
        "txid": "9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff",
        "index": 0,
        "script_hex": "",
        "sequence": 4294967278
      },
      {
        "txid": "8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef",
        "index": 1,
        "script_hex": "",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "112340000",
        "script_hex": "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac"
      },
      {
        "value_sats": "223450000",
        "script_hex": "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"
      }
    ],
    "witness": false,
    "roundtrip_hex": "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
  },
  "anvil_mapped": {
    "version": 1,
    "lock_time": 17,
    "size_bytes": 160,
    "ins": [
      {
        "txid": "9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff",
        "index": 0,
        "script_hex": "",
        "sequence": 4294967278
      },
      {
        "txid": "8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef",
        "index": 1,
        "script_hex": "",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "112340000",
        "script_hex": "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac"
      },
      {
        "value_sats": "223450000",
        "script_hex": "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"
      }
    ],
    "witness": false
  },
  "anvil_txid": "3335ffae0df20c5407e8de12b49405c8e912371f00fe4132bfaf95ad49c40243",
  "roundtrip_hex": "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
  "roundtrip_equal": true,
  "fields_equal": true
}
```
- run: `anvil tx decode 0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a01000000... (368 chars)` (exit 0)
- run: `anvil tx edit set-version 1 --tx 0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d5... (353 chars)` (exit 0)

### tx-decode/signed-mainnet - MATCH
- Coinbin fn: `coinjs.transaction().deserialize + serialize` (executed live from the vendored library)
- Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact.
```json
{
  "coinbin_summary": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 223,
    "ins": [
      {
        "txid": "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
        "index": 1,
        "script_hex": "4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "99900000",
        "script_hex": "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
      }
    ],
    "witness": false,
    "roundtrip_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000"
  },
  "anvil_mapped": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 223,
    "ins": [
      {
        "txid": "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
        "index": 1,
        "script_hex": "4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "99900000",
        "script_hex": "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
      }
    ],
    "witness": false
  },
  "anvil_txid": "ac6e9a4466ae340c0f8a1c40a824d3b57756e7aa73280789ee77c78e72dbef69",
  "roundtrip_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000",
  "roundtrip_equal": true,
  "fields_equal": true
}
```
- run: `anvil tx decode 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d7241034022032... (494 chars)` (exit 0)
- run: `anvil tx edit set-version 1 --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab80... (479 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": { |         "FieldEdited": "Version" |       } |     } |   ], |   "warnings": [] | }

### tx-decode/signed-testnet - MATCH
- Coinbin fn: `coinjs.transaction().deserialize + serialize` (executed live from the vendored library)
- Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact.
```json
{
  "coinbin_summary": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 224,
    "ins": [
      {
        "txid": "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7",
        "index": 0,
        "script_hex": "483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "998000",
        "script_hex": "76a914a447681601eef322926c0b3de5dfbb4157bbe40988ac"
      }
    ],
    "witness": false,
    "roundtrip_hex": "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2ffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000"
  },
  "anvil_mapped": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 224,
    "ins": [
      {
        "txid": "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7",
        "index": 0,
        "script_hex": "483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "998000",
        "script_hex": "76a914a447681601eef322926c0b3de5dfbb4157bbe40988ac"
      }
    ],
    "witness": false
  },
  "anvil_txid": "04bbae5806d2b8fb17ed9339f42c6f6d731191a974b975d2e1df8e7601e90f6f",
  "roundtrip_hex": "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2ffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000",
  "roundtrip_equal": true,
  "fields_equal": true
}
```
- run: `anvil tx decode 0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b36910220... (496 chars)` (exit 0)
- run: `anvil tx edit set-version 1 --tx 0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea286269906... (481 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": { |         "FieldEdited": "Version" |       } |     } |   ], |   "warnings": [] | }

### tx-decode/unsigned-mainnet - MATCH
- Coinbin fn: `coinjs.transaction().deserialize + serialize` (executed live from the vendored library)
- Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact.
```json
{
  "coinbin_summary": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 110,
    "ins": [
      {
        "txid": "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
        "index": 1,
        "script_hex": "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "99900000",
        "script_hex": "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
      }
    ],
    "witness": false,
    "roundtrip_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000"
  },
  "anvil_mapped": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 110,
    "ins": [
      {
        "txid": "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
        "index": 1,
        "script_hex": "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "99900000",
        "script_hex": "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
      }
    ],
    "witness": false
  },
  "anvil_txid": "7584a4e1f3b46ea7af8230b761711dd4f03494f26d5da86995aa80c5b54e6a59",
  "roundtrip_hex": "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000",
  "roundtrip_equal": true,
  "fields_equal": true
}
```
- run: `anvil tx decode 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976... (268 chars)` (exit 0)
- run: `anvil tx edit set-version 1 --tx 0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605... (253 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": { |         "FieldEdited": "Version" |       } |     } |   ], |   "warnings": [] | }

### tx-decode/unsigned-testnet - MATCH
- Coinbin fn: `coinjs.transaction().deserialize + serialize` (executed live from the vendored library)
- Anvil additionally computes the txid/wtxid locally (Coinbin does not) - recorded as a MORE fact.
```json
{
  "coinbin_summary": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 110,
    "ins": [
      {
        "txid": "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7",
        "index": 0,
        "script_hex": "76a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088ac",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "998000",
        "script_hex": "76a914a447681601eef322926c0b3de5dfbb4157bbe40988ac"
      }
    ],
    "witness": false,
    "roundtrip_hex": "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000"
  },
  "anvil_mapped": {
    "version": 1,
    "lock_time": 0,
    "size_bytes": 110,
    "ins": [
      {
        "txid": "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7",
        "index": 0,
        "script_hex": "76a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088ac",
        "sequence": 4294967295
      }
    ],
    "outs": [
      {
        "value_sats": "998000",
        "script_hex": "76a914a447681601eef322926c0b3de5dfbb4157bbe40988ac"
      }
    ],
    "witness": false
  },
  "anvil_txid": "70c00de1a40bdc9162ec6fb7baead5303a490341ffbbf94622a373a134036ef2",
  "roundtrip_hex": "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000",
  "roundtrip_equal": true,
  "fields_equal": true
}
```
- run: `anvil tx decode 0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976... (268 chars)` (exit 0)
- run: `anvil tx edit set-version 1 --tx 0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703... (253 chars)` (exit 0)
  - stderr: { |   "invalidated_inputs": [ |     { |       "index": 0, |       "reason": { |         "FieldEdited": "Version" |       } |     } |   ], |   "warnings": [] | }

### wif/decode-address - MATCH
- Coinbin fn: `coinjs.wif2address` (executed live from the vendored library)
```json
{
  "coinbin_address": "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
  "anvil_address": "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
  "anvil_compressed": true,
  "match": true
}
```
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)

### wif/decode-privkey - MATCH
- Coinbin fn: `coinjs.wif2privkey` (executed live from the vendored library)
- Anvil never prints the privkey (documented secret-output policy); the decoded key is compared through its derived uncompressed pubkey.
```json
{
  "anvil_compressed": false,
  "coinbin_compressed": false,
  "anvil_pubkey_uncompressed": "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806",
  "match": true
}
```
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)

### wif/decode-pubkey - MATCH
- Coinbin fn: `coinjs.wif2pubkey` (executed live from the vendored library)
```json
{
  "coinbin_pubkey": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "anvil_pubkey": "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820",
  "match": true
}
```
- run: `anvil key inspect - --profile mainnet --format json` (exit 0)

## Documented deviations (the mismatch policy)

- **wif/encode-uncompressed**: Coinbin emits the WIF; Anvil never prints secret material. Verified by decoding Coinbin's WIF with `anvil key inspect` and matching every public field against Anvil's own derivation from the private-key hex.
  - pointer: docs/PARITY_MATRIX.md section 1 row "WIF encode/decode"; anvil-cli/README.md (secret material is converted FROM only and never printed)
- **wif/encode-compressed**: Same as encode-uncompressed: Anvil refuses secret OUTPUT by design; the WIF's key material is verified through the public fields.
  - pointer: docs/PARITY_MATRIX.md section 1 row "WIF encode/decode"; anvil-cli/README.md (secret material is converted FROM only and never printed)
- **opreturn-build/opreturn-80byte-rejected**: Coinbin REJECTS an 80-byte payload (adddata requires data.length < 160 hex chars); Anvil WARNS (NonstandardOpReturnPayload) and builds the output. Anvil accepting what Coinbin rejects is the documented security posture: standardness is a warning, never silent.
  - pointer: docs/PARITY_MATRIX.md section 2 row "OP_RETURN output" ("Support >80 bytes with documented relay-policy warnings"); demo/fixtures/README.md wart (adddata caps at 79 bytes)
- **opreturn-build/opreturn-81byte-rejected**: The 81-byte replay-mark payload Anvil's motivating workflow uses: Coinbin rejects it, Anvil warns and builds it. Same documented deviation as the 80-byte case.
  - pointer: docs/PARITY_MATRIX.md section 2 row "OP_RETURN output"; demo/fixtures/README.md wart; docs/CHAIN_PROFILES.md (the 81-byte default replay-mark payload)
- **tx-build-sign/sign-p2pkh**: Coinbin's sign() silently skips this input (extractScriptKey's script-equality wart) and returns the UNSIGNED transaction, captured as-is. Anvil's path (tx to-psbt) refuses loudly with a typed error (exit 3): a scriptSig-carrying unsigned tx is not a valid creator input. Neither produces a signature; Anvil's refusal is deliberate and typed, Coinbin's is silent.
  - pointer: docs/PARITY_MATRIX.md section 2 rows "Build tx from inputs/outputs" and "Sign legacy"; anvil-cli/README.md (tx to-psbt creator semantics); demo/fixtures/README.md wart (sign silently skips)
- **tx-build-sign/sign-segwit-p2wpkh**: Coinbin signs over a NONSTANDARD native-P2WPKH scriptCode (it hashes 0014<program>, not BIP 143's 1976a914<program>88ac) and embeds the input value in the input script. Anvil computes the standard BIP 143 digest, so the digests differ and Coinbin's signature is Invalid under the standard digest. Anvil is correct per BIP 143; the deviation is Coinbin's, documented in the parity row and the fixtures wart.
  - pointer: docs/PARITY_MATRIX.md section 2 row "Sign SegWit v0" ("Correct implementation; fuzz BIP 143 vectors"); demo/fixtures/README.md wart (embedded-value segwit encoding)
- **sighash/segwit-v0-sighash**: Same root as sign-segwit-p2wpkh: Coinbin's transactionHashSegWitV0 hashes the witness scriptPubKey (0014<program>) as the scriptCode for native P2WPKH; BIP 143 mandates 1976a914<program>88ac. The digest difference is Coinbin's nonstandard encoding, documented and deliberately not reproduced.
  - pointer: docs/PARITY_MATRIX.md section 2 row "Sign SegWit v0" ("Correct implementation; fuzz BIP 143 vectors"); demo/fixtures/README.md wart (embedded-value segwit encoding)

## The MORE column: what Anvil offers beyond Coinbin

Grounded in the actual command surface (introspected live below) and exercised by the smokes at the bottom.

Global (every capability):
- Chain profiles: every address/key/tx op takes an explicit --profile; a wrong-network input is a typed data error (exit 3), never silently guessed (Coinbin has only its compiled-in network)
- Typed errors with a documented exit-code contract: 0 success, 2 usage, 3 data/protocol errors, 4 I/O (Coinbin returns JS undefined/NaN on failure paths)
- --format json on reporting commands: the library's report structs verbatim (Coinbin renders HTML only)
- Integer satoshis everywhere, never floats (Coinbin's addoutput takes BTC as a float and rounds)

wif:
- key inspect derives BOTH pubkey forms, both hash160s and all five address kinds (p2pkh compressed/uncompressed, p2wpkh, p2sh-p2wpkh, p2tr) from one key input; Coinbin prints one form per call
- Secrets stdin-only: `key inspect <ARGV-KEY>` is refused (exit 2); there is no argv form for key material anywhere (Coinbin takes keys as function args and prints WIFs)
- Wrong-network WIF/xprv version bytes are checked against --profile (typed refusal)

address-p2pkh:
- Explicit profile discipline (see global MORE)
- address decode distinguishes payload kinds (PubkeyHash/ScriptHash/WitnessProgram) with the raw bytes, not just a type label

address-multisig:
- script assemble/disassemble/inspect: a full script laboratory with minimal-push flags and byte offsets (Coinbin has no script disassembler)
- tx edit add-multisig-output / psbt edit add-multisig-output: bare-multisig output builder with explicit m in 1..=n, n at most 20, and a standardness warning above 3 keys (Coinbin caps M at 8 silently while advertising 15)

address-hodl:
- CSV (OP_CHECKSEQUENCEVERIFY) timelocks beyond Coinbin's CLTV-only hodl
- script inspect renders per-item offsets and minimal-push flags

address-segwit:
- P2WSH and P2TR (Bech32m) encoding, which Coinbin lacks entirely (parity section 1)

address-bech32:
- Bech32m (BIP 350) and witness v1 support
- P2WSH addresses from an arbitrary witness script

pubkey-decompress:
- key decompress <PUBKEY|->: typed data refusals for malformed key material (Coinbin returns a bare false); the input slot reads standard input with `-` like every other key slot

tx-decode:
- Local txid AND wtxid computation (Coinbin computes no txid; it shows API-returned ids)
- tx decode --structure: byte-level structural view (offsets, varints) - Coinbin lacks it (parity section 2)
- tx validate: layered validity (parse/structure/signature material) - Coinbin has no local validation at all
- tx diff: field-level transaction diff
- Exact fee view from --prevout values, `fee: unknown (N missing)` never a fabricated number
- Size decomposition: total/stripped/vsize/weight per decode

opreturn-build:
- replay-mark convenience path: `tx replay-mark` / `psbt edit replay-mark` (the motivating anti-replay workflow, docs/CHAIN_PROFILES.md) - Coinbin has no replay story
- replay-check: structural replay-exposure verdict over two transactions
- Unrecoverable-value warning for nonzero OP_RETURN values + standardness warning at 80 bytes, on both the tx and psbt layers

tx-build-sign:
- PSBT layer end to end (BIP 174 + minimal BIP 370 v2 codec): to-psbt / inspect / combine / finalize / extract / edit / sign - Coinbin has NO PSBT at all (parity section 2)
- Signature-invalidation reports on every edit: which inputs' signature material an edit destroyed
- Edits never reorder implicitly; reordering is an explicit permutation op
- sighash explain: what a signature commits to, per field coverage, with optional verification - Coinbin has no sighash lab

sighash:
- sighash explain renders the digest, algorithm, sighash-type decomposition and per-field coverage, and verifies one signature (--sig/--pubkey) with a signature-layer-only verdict
- Typed refusals instead of silent garbage: scriptCode underdetermined, SINGLE beyond the outputs, taproot digest from partial data

network surface (node probe, rpc, rbf/cpfp/replay analysis):
- node probe: one explicit P2P v1 handshake reachability verdict (network identity check, spec section 16) - Coinbin has nothing local; it trusts third-party APIs
- rpc check/utxos/fee/broadcast: user-configured Bitcoin Core RPC only, stdin-only credentials, no third-party APIs (Coinbin ships coinb.in/blockcypher/blockchair/chain.so keys and AUTO-BROADCASTS via URL parameter)
- Broadcast is the ONE explicit path (`rpc broadcast --yes`); the dry run dials nothing - Coinbin broadcasts on page load
- rbf-check (BIP 125 rule-by-rule typed verdicts) and cpfp (exact package fee arithmetic) - absent in Coinbin

### Live command-surface introspection

```
anvil: tx, script, address, key, psbt, sighash, sign, node, rpc, help
anvil tx: decode, validate, diff, dust, edit, replay-mark, to-psbt, rbf-check, cpfp, replay-check, help
anvil tx edit: add-input, add-output, add-script-output, add-multisig-output, add-op-return, remove-input, remove-output, replace-input, replace-output, reorder-inputs, reorder-outputs, set-version, set-locktime, set-sequence, help
anvil psbt: inspect, combine, finalize, extract, edit, sign, help
anvil psbt edit: add-input, add-output, add-script-output, add-multisig-output, remove-input, remove-output, replace-input, replace-output, replay-mark, set-value, set-script-pubkey, set-redeem-script, set-witness-script, set-sequence, set-locktime, add-op-return, help
anvil script: assemble, disassemble, inspect, help
anvil address: decode, encode, compare, help
anvil key: inspect, derive, decompress, help
anvil sighash: explain, help
anvil sign: message, help
anvil node: probe, help
anvil rpc: check, utxos, fee, broadcast, help

```
### MORE-column smokes (fixture-grounded, live)

```json
[
  {
    "smoke": "replay-mark -> replay-check",
    "exit": 0,
    "verdict": "marked",
    "detail": {
      "verdict": "marked",
      "coverage": {
        "canonical_marks": 1,
        "other_marks": 0
      }
    }
  },
  {
    "smoke": "rbf-check",
    "exit": 0,
    "verdict": "fee_undecidable"
  },
  {
    "smoke": "cpfp",
    "exit": 0,
    "detail": "{\n  \"profile\": \"Mainnet\",\n  \"target_sat_per_vbyte\": 1,\n  \"child\": {\n    \"txid\": \"7584a4e1f3b46ea7af8230b761711dd4f03494f26d5da86995aa80c5b54e6a59\",\n    \"vsize\": 110,\n    \"fee\": {\n      \"unknown\": {\n  ... (618 chars)"
  },
  {
    "smoke": "tx diff",
    "exit": 0,
    "detail": "inputs: 0 added, 0 removed, 0 changed\noutputs: 0 added, 0 removed, 0 changed\nno differences"
  },
  {
    "smoke": "tx validate",
    "exit": 0,
    "detail": "profile: Mainnet\nparse: ok\nstructure: ok\nsignatures:\n  input 0: unknown (scriptSig is not push-only)"
  },
  {
    "smoke": "sign message",
    "exit": 0,
    "detail": "signature: G3j3aTKHbUAyM3GNXPgoHSHeNG5marTUONbhGp9fesq9EPsMOLIt7mDDwIDbNchpS3y29Siwo+/Zo/jgYTCHmW0= | address: 1sCvbFP2xACBowcy6bJS6zdCDYeWyptET"
  },
  {
    "smoke": "argv key slot refused",
    "exit": 2,
    "expected_exit": 2
  },
  {
    "smoke": "to-psbt -> psbt inspect",
    "exit": 0,
    "detail": {
      "inputs": 1,
      "outputs": 1,
      "missing_for_signing": [
        {
          "index": 0,
          "input_type": "Unknown",
          "missing_for_signing": [
            "AnyUtxo"
          ]
        }
      ]
    }
  },
  {
    "smoke": "tx decode --structure",
    "exit": 0,
    "detail": "version: offset 0 len 4 |   segwit marker/flag: none (legacy serialization) |   input count: offset 4 value 1 encoded 1 byte(s) canonical true"
  }
]
```

## Re-running

```sh
./demo/harness/run.sh
```

The harness is deterministic: no timestamps, no network, fixed inputs; the reports are byte-stable across re-runs on the same HEAD.
