use bdk_reserves::reserves::*;
use bdk_wallet::SignOptions;
use bdk_wallet::bitcoin::{Amount, sighash::TapSighashType};
use bdk_wallet::test_utils::get_funded_wallet_single;
use rstest::rstest;

#[rstest]
#[case::p2pkh("pkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2wpkh("wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2sh_p2wpkh("sh(wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))")]
#[case::p2wsh_pk("wsh(pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))")]
#[case::p2tr_keypath("tr(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2tr_scriptpath(
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))"
)]
#[should_panic(expected = "ChallengeInputMismatch")]
fn tampered_proof_message(#[case] descriptor: &'static str) {
    let (mut wallet, _) = get_funded_wallet_single(descriptor);
    let balance = wallet.balance();

    let message_alice = "This belongs to Alice.";
    let mut psbt_alice = wallet.create_proof(message_alice).unwrap();

    let signopt = SignOptions {
        trust_witness_utxo: true,
        ..Default::default()
    };
    #[allow(deprecated)]
    let _finalized = wallet.sign(&mut psbt_alice, signopt).unwrap();
    set_taproot_default_sighash(&mut psbt_alice, descriptor);

    let spendable = wallet
        .verify_proof(&psbt_alice, message_alice, None)
        .unwrap();
    assert_eq!(spendable, balance.confirmed);

    // change the message
    let message_bob = "This belongs to Bob.";
    let psbt_bob = wallet.create_proof(message_bob).unwrap();
    psbt_alice.unsigned_tx.input[0].previous_output = psbt_bob.unsigned_tx.input[0].previous_output;
    psbt_alice.inputs[0].witness_utxo = psbt_bob.inputs[0].witness_utxo.clone();

    let res_alice = wallet.verify_proof(&psbt_alice, message_alice, None);
    let res_bob = wallet.verify_proof(&psbt_alice, message_bob, None);
    assert!(res_alice.is_err());
    assert!(res_bob.is_err());
    res_alice.unwrap();
    res_bob.unwrap();
}

#[rstest]
#[case::p2pkh("pkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2wpkh("wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2sh_p2wpkh("sh(wpkh(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))")]
#[case::p2wsh_pk("wsh(pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))")]
#[case::p2tr_keypath("tr(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW)")]
#[case::p2tr_scriptpath(
    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,pk(cVpPVruEDdmutPzisEsYvtST1usBR3ntr8pXSyt6D2YYqXRyPcFW))"
)]
#[should_panic(expected = "InAndOutValueNotEqual")]
fn tampered_proof_miner_fee(#[case] descriptor: &'static str) {
    let (mut wallet, _) = get_funded_wallet_single(descriptor);

    let message = "This belongs to Alice.";
    let mut psbt = wallet.create_proof(message).unwrap();

    let signopt = SignOptions {
        trust_witness_utxo: true,
        allow_all_sighashes: true,
        ..Default::default()
    };

    // reduce the output value to grant a miner fee
    psbt.unsigned_tx.output[0].value -= Amount::from_sat(100);

    #[allow(deprecated)]
    let _finalized = wallet.sign(&mut psbt, signopt).unwrap();
    set_taproot_default_sighash(&mut psbt, descriptor);

    let _spendable = wallet.verify_proof(&psbt, message, None).unwrap();
}

fn set_taproot_default_sighash(psbt: &mut bdk_wallet::bitcoin::psbt::Psbt, descriptor: &str) {
    if descriptor.starts_with("tr(") {
        psbt.inputs[1].sighash_type = Some(TapSighashType::Default.into());
    }
}
