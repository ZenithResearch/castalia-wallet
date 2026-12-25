//! Public account descriptor for the opt-in Cardano Preprod pilot.
use bech32::{Bech32, Hrp};
use blake2::{Blake2bVar, digest::VariableOutput};
#[cfg(any(test, target_arch = "wasm32"))]
use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{OpenedWallet, Result, chain_accounts::derived_chain_seed, closed};

const PREPROD_PAYMENT_DOMAIN: &str = "castalia/chain-account/cardano-preprod-payment/v1";
pub(crate) const PREPROD_GENESIS: &str =
    "162d29c4e1cf6b8a84f2d692e67a3ac6bc7851bc3e6e4afe64d15778bed8bd86";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreprodPaymentAccount {
    pub schema: &'static str,
    pub network: &'static str,
    pub network_magic: u32,
    pub shelley_genesis_hash: &'static str,
    pub address: String,
    pub payment_key_hash: String,
    pub payment_public_key: String,
}

impl OpenedWallet {
    fn preprod_payment_key(&self) -> SigningKey {
        let root = Zeroizing::new(self.signing_key.to_bytes());
        let seed = Zeroizing::new(derived_chain_seed(&root, PREPROD_PAYMENT_DOMAIN, 0, 0));
        SigningKey::from_bytes(&seed)
    }

    /// Only the pilot custody worker may pass transaction bytes here, after it
    /// has independently checked the body and received an explicit approval.
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn preprod_payment_witness(
        &self,
        body: &[u8],
        expected_hash: &str,
    ) -> Result<String> {
        let body_hash = checked_body_hash(body, expected_hash)?;
        let key = self.preprod_payment_key();
        let signature = key.sign(&body_hash);
        Ok(serde_json::json!({
            "publicKey": hex::encode(key.verifying_key().to_bytes()),
            "signature": hex::encode(signature.to_bytes()),
        })
        .to_string())
    }

    #[cfg(all(feature = "mainnet-marsh-creation", any(test, target_arch = "wasm32")))]
    pub(crate) fn mainnet_creation_witness(
        &self,
        body: &[u8],
        expected_hash: &str,
        seed: &(String, u16),
    ) -> Result<String> {
        let hash = checked_body_hash(body, expected_hash)?;
        let account = self.cardano_funding_account(&crate::CardanoFundingNetworkV1::mainnet())?;
        crate::mainnet_marsh_preflight::check_creation_body(body, account.payment_key_hash(), seed)
            .map_err(|_| crate::CustodyError::InvalidWalletFile)?;
        let root = Zeroizing::new(self.signing_key.to_bytes());
        let (public, signature) = crate::chain_accounts::cardano_payment_witness(&root, &hash);
        Ok(
            serde_json::json!({"publicKey":hex::encode(public),"signature":hex::encode(signature)})
                .to_string(),
        )
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn checked_body_hash(body: &[u8], expected_hash: &str) -> Result<[u8; 32]> {
    if body.is_empty() || body.len() > 16_384 {
        return Err(crate::CustodyError::InvalidWalletFile);
    }
    let mut body_hash = [0_u8; 32];
    let mut hasher = Blake2bVar::new(body_hash.len()).map_err(closed)?;
    blake2::digest::Update::update(&mut hasher, body);
    hasher.finalize_variable(&mut body_hash).map_err(closed)?;
    if hex::encode(body_hash) != expected_hash {
        return Err(crate::CustodyError::InvalidWalletFile);
    }
    Ok(body_hash)
}

impl OpenedWallet {
    /// Derive a dedicated pilot key inside custody without changing the mainnet
    /// descriptor, membership key, or recovery file format.
    pub fn preprod_payment_account(&self) -> Result<PreprodPaymentAccount> {
        let public_key = self.preprod_payment_key().verifying_key().to_bytes();
        let mut address_bytes = [0_u8; 29];
        address_bytes[0] = 0x60;
        let mut hasher = Blake2bVar::new(28).map_err(closed)?;
        blake2::digest::Update::update(&mut hasher, &public_key);
        hasher
            .finalize_variable(&mut address_bytes[1..])
            .map_err(closed)?;
        let address =
            bech32::encode::<Bech32>(Hrp::parse("addr_test").map_err(closed)?, &address_bytes)
                .map_err(closed)?;
        Ok(PreprodPaymentAccount {
            schema: "castalia.preprod-payment-account.v1",
            network: "preprod",
            network_magic: 1,
            shelley_genesis_hash: PREPROD_GENESIS,
            address,
            payment_key_hash: hex::encode(&address_bytes[1..]),
            payment_public_key: hex::encode(public_key),
        })
    }
}
