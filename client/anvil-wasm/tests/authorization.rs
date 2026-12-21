use anvil_chain::ChainProfile;
use anvil_wasm::{sighash::SighashExplainArgs, sign, tx::TxOutSpec};
use bitcoin::{
    ScriptBuf,
    hex::DisplayHex as _,
    secp256k1::{Secp256k1, XOnlyPublicKey},
    taproot::{LeafVersion, TaprootBuilder},
};

#[test]
fn script_path_review_matches_signed_digest_and_rejects_wrong_leaf() {
    let generator = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let internal: XOnlyPublicKey = generator.parse().unwrap();
    let leaf = ScriptBuf::from_hex(&format!("20{generator}ac")).unwrap();
    let tree = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&Secp256k1::verification_only(), internal)
        .unwrap();
    let control = tree
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    let mut spec = sign::ScriptPathSpec {
        leaf_script_hex: leaf.to_hex_string(),
        control_block_hex: control.serialize().as_hex().to_string(),
    };
    let args = SighashExplainArgs {
        tx_hex: format!(
            "0200000001{}0000000000ffffffff01e803000000000000015100000000",
            "11".repeat(32)
        ),
        input_index: 0,
        sighash_type: 1,
        prevouts: vec![Some(TxOutSpec {
            value_sats: 2000,
            script_pubkey_hex: ScriptBuf::new_p2tr_tweaked(tree.output_key()).to_hex_string(),
        })],
    };
    let review = sign::explain_script_path(&args, &spec).unwrap();
    let key = sign::SignKeySpec {
        wif: "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn".into(),
        compressed: true,
    };
    let signed = sign::sign_input_script_path_typed(
        &args.tx_hex,
        0,
        &sign::SighashModeName("All".into()),
        &args.prevouts,
        &spec,
        &key,
        ChainProfile::Mainnet,
    )
    .unwrap();
    assert_eq!(review.digest_hex, signed.sighash_hex);
    spec.leaf_script_hex = "51".into();
    assert!(sign::explain_script_path(&args, &spec).is_err());
}
