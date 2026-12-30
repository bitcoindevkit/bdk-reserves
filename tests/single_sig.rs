use bdk_reserves::reserves::*;
use bdk_wallet::SignOptions;
use bdk_wallet::bitcoin::blockdata::script::{
    Builder, PushBytesBuf, ScriptBuf, witness_program::WitnessProgram,
    witness_version::WitnessVersion,
};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{Amount, OutPoint, ScriptHash, TxOut, Witness, psbt::Psbt};
use bdk_wallet::test_utils::get_funded_wallet_single;
use rstest::rstest;
use std::str::FromStr;

#[rstest]
#[case::p2pkh("pkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)", (0, 2, 0), true)]
#[case::p2wpkh("wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)", (0, 1, 1), true)]
#[case::p2sh_p2wpkh("sh(wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))", (0, 2, 1), true)]
#[case::p2wsh_pk("wsh(pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))", (0, 1, 1), true)]
#[case::p2tr_keypath("tr(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)", (0, 1, 1), false)]
#[case::p2tr_tree_keypath("tr(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW,pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))", (0, 1, 1), false)]
#[case::p2tr_scriptpath("tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))", (0, 1, 1), false)]
#[case::p2wsh_older("wsh(and_v(v:pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW),older(6)))", (0, 1, 1), true)]
#[case::p2wsh_after("wsh(and_v(v:pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW),after(100000)))", (0, 1, 1), true)]
fn test_proof_singlesig(
    #[case] descriptor: &'static str,
    #[case] expected_signature_counts: (usize, usize, usize),
    #[case] supported: bool,
) -> Result<(), ProofError> {
    let (mut wallet, _) = get_funded_wallet_single(descriptor);
    let balance = wallet.balance();

    let message = "This belongs to me.";
    let mut psbt = wallet.create_proof(message)?;
    let num_inp = psbt.inputs.len();
    assert!(
        num_inp > 1,
        "num_inp is {} but should be more than 1",
        num_inp
    );

    #[allow(deprecated)]
    let finalized = wallet.sign(
        &mut psbt,
        SignOptions {
            trust_witness_utxo: true,
            //remove_partial_sigs: false,
            ..Default::default()
        },
    )?;

    // returns a tuple with the counts of (partial_sigs, final_script_sig, final_script_witness)
    let count_signatures = |psbt: &Psbt| {
        psbt.inputs.iter().fold((0usize, 0, 0), |acc, i| {
            (
                acc.0 + i.partial_sigs.len(),
                acc.1 + usize::from(i.final_script_sig.is_some()),
                acc.2 + usize::from(i.final_script_witness.is_some()),
            )
        })
    };
    assert_eq!(count_signatures(&psbt), expected_signature_counts);
    assert!(finalized);

    let resp = wallet.verify_proof(&psbt, message, None);
    if supported {
        let spendable = resp?;
        assert_eq!(spendable, balance.confirmed);

        // now test with a forged signature
        psbt.inputs[1].final_script_sig = None;

        let invalid_signature = bdk_wallet::bitcoin::secp256k1::ecdsa::Signature::from_str("3045022100f3b7b0b1400287766edfe8ba66bc0412984cdb97da6bb4092d5dc63a84e1da6f02204da10796361dbeaeead8f68a23157dffa23b356ec14ec2c0c384ad68d582bb14").unwrap();
        let invalid_signature =
            bdk_wallet::bitcoin::ecdsa::Signature::sighash_all(invalid_signature);

        let mut invalid_witness = Witness::new();
        invalid_witness.push_ecdsa_signature(&invalid_signature);

        psbt.inputs[1].final_script_witness = Some(invalid_witness);

        let resp = wallet.verify_proof(&psbt, message, None);
        assert!(matches!(resp, Err(ProofError::SignatureValidation(_, _))));
    } else {
        assert!(matches!(resp, Err(ProofError::SignatureValidation(_, _))));
    }

    Ok(())
}

#[rstest]
#[case::p2a(WitnessVersion::V1, vec![0x4e, 0x73], false)]
#[case::witness_v2(WitnessVersion::V2, vec![1; 32], false)]
fn test_proof_future_witness_programs(
    #[case] version: WitnessVersion,
    #[case] program: Vec<u8>,
    #[case] supported: bool,
) -> Result<(), ProofError> {
    let (mut wallet, funding_txid) =
        get_funded_wallet_single("wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)");
    let message = "This belongs to me.";
    let mut psbt = wallet.create_proof(message)?;

    let outpoint = OutPoint::new(funding_txid, 1);
    let witness_utxo = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new_witness_program(
            &WitnessProgram::new(version, &program).expect("valid witness program"),
        ),
    };
    psbt.unsigned_tx.input[1].previous_output = outpoint;
    psbt.inputs[1].witness_utxo = Some(witness_utxo.clone());
    psbt.inputs[1].final_script_sig = None;
    psbt.inputs[1].final_script_witness = Some(Witness::default());

    let signature_counts = psbt.inputs.iter().fold((0usize, 0, 0), |acc, input| {
        (
            acc.0 + input.partial_sigs.len(),
            acc.1 + usize::from(input.final_script_sig.is_some()),
            acc.2 + usize::from(input.final_script_witness.is_some()),
        )
    });
    assert_eq!(signature_counts, (0, 1, 1));

    let resp = verify_proof(&psbt, message, vec![(outpoint, witness_utxo)]);
    if supported {
        let spendable = resp?;
        assert_eq!(spendable, Amount::from_sat(50_000));
    } else {
        assert!(matches!(resp, Err(ProofError::SignatureValidation(_, _))));
    }

    Ok(())
}

#[test]
fn test_proof_p2sh_wrapped_future_witness_program() {
    let (mut wallet, funding_txid) =
        get_funded_wallet_single("wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)");
    let message = "This belongs to me.";
    let mut psbt = wallet.create_proof(message).unwrap();

    let outpoint = OutPoint::new(funding_txid, 1);
    let redeem_script = ScriptBuf::new_witness_program(
        &WitnessProgram::new(WitnessVersion::V1, &[0; 32]).expect("valid witness program"),
    );
    let witness_utxo = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::hash(redeem_script.as_bytes())),
    };
    psbt.unsigned_tx.input[1].previous_output = outpoint;
    psbt.inputs[1].witness_utxo = Some(witness_utxo.clone());
    psbt.inputs[1].redeem_script = None;
    psbt.inputs[1].final_script_sig = Some(
        Builder::new()
            .push_slice(
                PushBytesBuf::try_from(redeem_script.as_bytes().to_vec())
                    .expect("redeem script fits in pushdata"),
            )
            .into_script(),
    );
    psbt.inputs[1].final_script_witness = Some(Witness::default());

    let result = verify_proof(&psbt, message, vec![(outpoint, witness_utxo.clone())]);
    assert!(matches!(
        result,
        Err(ProofError::SignatureValidation(1, ref error))
            if error == "unsupported witness version"
    ));

    psbt.inputs[1].redeem_script = Some(ScriptBuf::new_witness_program(
        &WitnessProgram::new(WitnessVersion::V0, &[0; 20]).expect("valid witness program"),
    ));
    let result = verify_proof(&psbt, message, vec![(outpoint, witness_utxo)]);
    assert!(matches!(
        result,
        Err(ProofError::SignatureValidation(1, ref error))
            if error == "unsupported witness version"
    ));
}
