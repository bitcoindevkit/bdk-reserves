mod regtestenv;
use bdk_reserves::reserves::*;
use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::key::{PrivateKey, PublicKey};
use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use regtestenv::RegTestEnv;
use rstest::rstest;

enum MultisigType {
    Wsh,
    ShWsh,
    P2sh,
    Taproot,
}

fn construct_multisig_wallet(
    signer: &PrivateKey,
    pubkeys: &[PublicKey],
    script_type: &MultisigType,
) -> Result<Wallet, ProofError> {
    let secp = Secp256k1::new();
    let pub_derived = signer.public_key(&secp);

    let (prefix, postfix) = match script_type {
        MultisigType::Wsh => ("wsh(multi(2,", "))"),
        MultisigType::ShWsh => ("sh(wsh(multi(2,", ")))"),
        MultisigType::P2sh => ("sh(multi(2,", "))"),
        MultisigType::Taproot => (
            "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,multi_a(2,",
            "))",
        ),
    };
    let desc = pubkeys
        .iter()
        .enumerate()
        .fold(prefix.to_string(), |acc, (i, pubkey)| {
            let mut desc = acc;
            if i != 0 {
                desc += ",";
            }
            if *pubkey == pub_derived {
                desc += &signer.to_wif();
            } else {
                desc += &pubkey.to_string();
            }
            desc
        })
        + postfix;

    let wallet = Wallet::create_single(desc)
        .network(Network::Regtest)
        .create_wallet_no_persist()?;

    Ok(wallet)
}

#[rstest]
#[case::p2wsh_multisig(
    MultisigType::Wsh,
    Some("bcrt1qnmhmxkaqqz4lrruhew5mk6zqr0ezstn3stj6c3r2my6hgkescm0s9g276e"),
    (0, 0, 1), true
)]
#[case::p2sh_p2wsh_multisig(MultisigType::ShWsh, Some("2NDTiUegP4NwKMnxXm6KdCL1B1WHamhZHC1"), (0, 1, 1), true)]
#[case::p2sh_multisig(MultisigType::P2sh, Some("2N7yrzYXgQzNQQuHNTjcP3iwpzFVsqe6non"), (0, 1, 0), true)]
#[case::p2tr_tapscript_multisig(MultisigType::Taproot, None, (0, 0, 1), false)]
fn test_proof_multisig(
    #[case] script_type: MultisigType,
    #[case] expected_address: Option<&'static str>,
    #[case] expected_spend_input_signature_counts: (usize, usize, usize),
    #[case] supported: bool,
) -> Result<(), ProofError> {
    let signer1 =
        PrivateKey::from_wif("cQCi6JdidZN5HeiHhjE7zZAJ1XJrZbj6MmpVPx8Ri3Kc8UjPgfbn").unwrap();
    let signer2 =
        PrivateKey::from_wif("cTTgG6x13nQjAeECaCaDrjrUdcjReZBGspcmNavsnSRyXq7zXT7r").unwrap();
    let signer3 =
        PrivateKey::from_wif("cUPkz3JBZinD1RRU7ngmx8cssqJ4KgBvboq1QZcGfyjqm8L6etRH").unwrap();
    let secp = Secp256k1::new();
    let mut pubkeys = vec![
        signer1.public_key(&secp),
        signer2.public_key(&secp),
        signer3.public_key(&secp),
    ];
    pubkeys.sort_by_key(|item| item.to_string());

    let mut wallet0 = construct_multisig_wallet(&signer1, &pubkeys, &script_type)?;
    let mut wallet1 = construct_multisig_wallet(&signer2, &pubkeys, &script_type)?;
    let mut wallet2 = construct_multisig_wallet(&signer3, &pubkeys, &script_type)?;
    let mut wallets = [&mut wallet0, &mut wallet1, &mut wallet2];

    let addresses = wallets
        .iter_mut()
        .map(|wallet| {
            wallet
                .reveal_next_address(KeychainKind::External)
                .address
                .to_string()
        })
        .collect::<Vec<_>>();
    for (i, addr) in addresses.iter().enumerate() {
        if let Some(expected_address) = expected_address {
            assert!(
                addr == expected_address,
                "Wallet {} address is {} instead of {}",
                i,
                addr,
                expected_address
            );
        } else {
            assert!(
                addr.starts_with("bcrt1p"),
                "Wallet {} address {} is not a regtest Taproot address",
                i,
                addr
            );
            assert_eq!(addr, &addresses[0], "Wallet {} address differs", i);
        }
    }

    let regtestenv = RegTestEnv::new();
    regtestenv.generate(&mut wallets);

    wallets.iter().enumerate().for_each(|(i, wallet)| {
        let balance = wallet.balance();
        assert!(
            (49_999_999_256..=49_999_999_598).contains(&balance.confirmed.to_sat()),
            "balance of wallet {} is {} but should be between 49_999_999_256 and 49_999_999_596",
            i,
            balance.confirmed.to_sat()
        );
    });

    let message = "All my precious coins";
    let mut psbt = wallets[2].create_proof(message)?;
    let num_inp = psbt.inputs.len();
    assert!(
        num_inp > 1,
        "num_inp is {} but should be more than 1",
        num_inp
    );

    // returns a tuple with the counts of (partial_sigs, final_script_sig, final_script_witness)
    let count_signatures = |psbt: &Psbt| {
        psbt.inputs.iter().fold((0usize, 0, 0), |acc, i| {
            (
                acc.0 + i.partial_sigs.len() + i.tap_script_sigs.len(),
                acc.1 + usize::from(i.final_script_sig.is_some()),
                acc.2 + usize::from(i.final_script_witness.is_some()),
            )
        })
    };

    let signopts = SignOptions {
        trust_witness_utxo: true,
        //remove_partial_sigs: false,
        ..Default::default()
    };
    #[allow(deprecated)]
    let finalized = wallets[0].sign(&mut psbt, signopts.clone())?;
    assert_eq!(count_signatures(&psbt), (num_inp - 1, 1, 0));
    assert!(!finalized);

    #[allow(deprecated)]
    let finalized = wallets[1].sign(&mut psbt, signopts.clone())?;
    let expected_signature_counts = (
        (num_inp - 1) * expected_spend_input_signature_counts.0,
        1 + (num_inp - 1) * expected_spend_input_signature_counts.1,
        (num_inp - 1) * expected_spend_input_signature_counts.2,
    );
    assert_eq!(count_signatures(&psbt), expected_signature_counts);
    assert!(finalized);

    // 2 signatures are enough. Just checking what happens...
    #[allow(deprecated)]
    let finalized = wallets[2].sign(&mut psbt, signopts.clone())?;
    assert_eq!(count_signatures(&psbt), expected_signature_counts);
    assert!(finalized);

    let finalized = wallets[0].finalize_psbt(&mut psbt, signopts)?;
    assert_eq!(count_signatures(&psbt), expected_signature_counts);
    assert!(finalized);

    let resp = wallets[0].verify_proof(&psbt, message, None);
    if supported {
        let spendable = resp?;
        let balance = wallets[0].balance();
        assert!(
            spendable <= balance.confirmed,
            "spendable ({}) <= balance.confirmed ({})",
            spendable,
            balance.confirmed,
        );
    } else {
        assert!(matches!(resp, Err(ProofError::SignatureValidation(_, _))));
    }

    Ok(())
}
