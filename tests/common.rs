use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::miniscript::descriptor::KeyMapWrapper;
use bdk_wallet::{Wallet, bitcoin::psbt::Psbt};

pub fn sign_psbt(wallet: &Wallet, descriptor: &str, psbt: &mut Psbt) -> bool {
    let (_, keymap) = descriptor
        .into_wallet_descriptor(wallet.secp_ctx(), wallet.network().into())
        .expect("valid wallet descriptor");
    let signer = KeyMapWrapper::from(keymap);
    psbt.sign(&signer, wallet.secp_ctx())
        .unwrap_or_else(|(_, error)| panic!("failed to sign PSBT: {error:?}"));
    wallet.finalize_psbt(psbt).expect("valid PSBT for wallet")
}
