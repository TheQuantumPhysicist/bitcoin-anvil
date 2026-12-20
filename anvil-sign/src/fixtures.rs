//! Test fixtures: published vectors ported with provenance. Immutable.
//!
//! The BIP 143 example 1 transaction and native P2WPKH prevout are the
//! published BIP 143 (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki)
//! values, also carried by anvil-core's own sighash tests.
//!
//! The BIP_341_* constants are from the published BIP 341 wallet test
//! vectors (https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json,
//! CC0, the "scriptPubKey" taptree-construction section and the
//! "keyPathSpending" section), fetched from the bitcoin/bips repository.

use bitcoin::hashes::{Hash, sha256d};
use bitcoin::secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, blockdata::transaction::Version, secp256k1::Secp256k1,
};

/// BIP 143 example 1: the two-input transaction, inputs unsigned (empty
/// scriptSigs), input 1 native P2WPKH.
pub const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// BIP 143 example 1 input 1: amount 6 BTC, the witness program the BIP
/// publishes.
pub fn bip143_native_prevout() -> TxOut {
    TxOut {
        value: Amount::from_sat(600_000_000),
        script_pubkey: ScriptBuf::from_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
            .expect("fixed valid P2WPKH program"),
    }
}

/// A deterministic one-input taproot key-path spend keyed to `secret`'s
/// x-only key: P2TR output back to the same key, empty witness (the key-path
/// to-be-signed form). Returns the transaction and its prevout slice.
pub fn taproot_spend_tx(secret: &SecretKey) -> (Transaction, Vec<Option<TxOut>>) {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
    let script_pubkey = ScriptBuf::new_p2tr(&secp, xonly, None);
    let tx = Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x11u8; 32])),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(5_000),
            script_pubkey: script_pubkey.clone(),
        }],
    };
    let prevouts = vec![Some(TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey,
    })];
    (tx, prevouts)
}

/// BIP 341 scriptPubKey vector 1: key-path-only output (no script tree).
/// Internal key, tweak, tweaked key, and P2TR scriptPubKey.
pub const BIP341_V1_INTERNAL: &str =
    "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d";
pub const BIP341_V1_TWEAK: &str =
    "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70";
pub const BIP341_V1_TWEAKED_PUBKEY: &str =
    "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";
pub const BIP341_V1_SCRIPT_PUBKEY: &str =
    "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";

/// BIP 341 scriptPubKey vector 2: single 0xC0 leaf. Internal key, the
/// leaf's script, leaf hash (= merkle root), tweak, tweaked key, and the
/// 33-byte control block (internal key only, no proof hashes).
pub const BIP341_V2_INTERNAL: &str =
    "187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27";
pub const BIP341_V2_SCRIPT: &str =
    "20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac";
pub const BIP341_V2_LEAF_HASH: &str =
    "5b75adecf53548f3ec6ad7d78383bf84cc57b55a3127c72b9a2481752dd88b21";
pub const BIP341_V2_TWEAKED_PUBKEY: &str =
    "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3";
pub const BIP341_V2_CONTROL: &str =
    "c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27";

/// BIP 341 scriptPubKey vector 5 (two 0xC0 leaves): internal key, both leaf
/// scripts, both leaf hashes, merkle root, and the two control blocks (the
/// vector's scriptPathControlBlocks order: leaf id 0 first, carrying the
/// sibling leaf's hash).
pub const BIP341_V5_INTERNAL: &str =
    "f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd8";
pub const BIP341_V5_SCRIPT_0: &str =
    "2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac";
pub const BIP341_V5_SCRIPT_1: &str = "07546170726f6f74";
pub const BIP341_V5_LEAF_HASH_0: &str =
    "64512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89";
pub const BIP341_V5_LEAF_HASH_1: &str =
    "2cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb";
pub const BIP341_V5_MERKLE_ROOT: &str =
    "ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc";
pub const BIP341_V5_CONTROL_0: &str = "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd82cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb";
pub const BIP341_V5_CONTROL_1: &str = "c1f9f400803e683727b14f463836e1e78e1c64417638aa066919291a225f0e8dd864512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89";

/// BIP 341 scriptPubKey vector 7 (three leaves, the second nested as a
/// branch, one leaf at version 0xFA): internal key, the three leaf scripts
/// with versions, the three leaf hashes, merkle root, and the three control
/// blocks in the vector's order (leaf id 0, 1, 2).
pub const BIP341_V6_INTERNAL: &str =
    "e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f";
pub const BIP341_V6_SCRIPT_0: &str =
    "2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac";
pub const BIP341_V6_SCRIPT_1: &str =
    "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac";
pub const BIP341_V6_SCRIPT_2: &str =
    "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac";
pub const BIP341_V6_LEAF_HASH_0: &str =
    "2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817";
pub const BIP341_V6_LEAF_HASH_1: &str =
    "ba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c";
pub const BIP341_V6_LEAF_HASH_2: &str =
    "9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf6";
pub const BIP341_V6_MERKLE_ROOT: &str =
    "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2";
pub const BIP341_V6_CONTROL_0: &str = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553";
pub const BIP341_V6_CONTROL_1: &str = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6f9e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817";
pub const BIP341_V6_CONTROL_2: &str = "c0e0dfe2300b0dd746a3f8674dfd4525623639042569d829c7f0eed9602d263e6fba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817";

/// BIP 341 scriptPubKey vector 4 (two leaves, the second at version
/// 0xFA): internal key, leaf scripts with versions, leaf hashes, merkle
/// root, and both control blocks (the 0xFA leaf's control block starts
/// 0xFA).
pub const BIP341_V4_INTERNAL: &str =
    "ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592";
pub const BIP341_V4_SCRIPT_0: &str =
    "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac";
pub const BIP341_V4_SCRIPT_1: &str = "06424950333431";
pub const BIP341_V4_LEAF_HASH_0: &str =
    "8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7";
pub const BIP341_V4_LEAF_HASH_1: &str =
    "f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a";
pub const BIP341_V4_MERKLE_ROOT: &str =
    "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef";
pub const BIP341_V4_CONTROL_0: &str = "c0ee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf3786592f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a";
pub const BIP341_V4_CONTROL_1: &str = "faee4fe085983462a184015d1f782d6a5f8b9c2b60130aff050ce221ecf37865928ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7";

/// BIP 341 keyPathSpending vector: the unsigned 9-input transaction hex.
pub const BIP341_KEYPATH_UNSIGNED_TX_HEX: &str = "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d";

/// BIP 341 keyPathSpending vector: the nine UTXOs spent, as
/// (scriptPubKey, amount sats) pairs in input order.
pub const BIP341_KEYPATH_UTXOS: &[(&str, u64)] = &[
    (
        "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        420_000_000,
    ),
    (
        "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
        462_000_000,
    ),
    (
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
        294_000_000,
    ),
    (
        "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
        504_000_000,
    ),
    (
        "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605",
        630_000_000,
    ),
    ("00147dd65592d0ab2fe0d0257d571abf032cd9db93dc", 378_000_000),
    (
        "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831",
        672_000_000,
    ),
    (
        "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5",
        546_000_000,
    ),
    (
        "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220",
        588_000_000,
    ),
];

/// BIP 341 keyPathSpending vector, inputSpending entry 0: the internal
/// secret key, and the expected key-path witness signature (65 bytes,
/// SIGHASH_SINGLE).
pub const BIP341_KEYPATH_0_SECRET: &str =
    "6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa";
pub const BIP341_KEYPATH_0_EXPECTED: &str = "ed7c1647cb97379e76892be0cacff57ec4a7102aa24296ca39af7541246d8ff14d38958d4cc1e2e478e4d4a764bbfd835b16d4e314b72937b29833060b87276c03";

/// BIP 341 keyPathSpending vector, inputSpending entry 6 (input 8): the
/// internal secret key, the spent output's taptree merkle root, and the
/// expected key-path witness signature (65 bytes, SIGHASH_ALL |
/// SIGHASH_ANYONECANPAY).
pub const BIP341_KEYPATH_8_SECRET: &str =
    "77863416be0d0665e517e1c375fd6f75839544eca553675ef7fdf4949518ebaa";
pub const BIP341_KEYPATH_8_EXPECTED: &str = "bbc9584a11074e83bc8c6759ec55401f0ae7b03ef290c3139814f545b58a9f8127258000874f44bc46db7646322107d4d86aec8e73b8719a61fff761d75b5dd981";
