//! Private custody-worker adapter for the opt-in Preprod pilot.
//!
//! The host verifies Cardano network, inputs, outputs and transaction intent and
//! obtains explicit approval. A hash authorizes the exact body bytes checked
//! by that host. The browser provider must keep this adapter inside custody.

use super::{WebWalletCustody, invalid, js_closed};
use crate::preprod_marsh::PendingPreprodMarsh;
use wasm_bindgen::prelude::*;

pub(super) enum Review {
    Holder(PendingPreprodMarsh),
    ApprovedHolder {
        request: String,
        mainnet_seed: Option<(String, u16)>,
    },
    CreationPayment {
        request: String,
        body: String,
        mainnet_seed: Option<(String, u16)>,
    },
    Contribution(String),
    Withdrawal(String),
}

fn body_hash(hash: &str) -> Result<String, JsValue> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(js_closed(invalid()));
    }
    Ok(hash.to_owned())
}

#[wasm_bindgen]
impl WebWalletCustody {
    #[cfg(feature = "mainnet-marsh-creation")]
    #[wasm_bindgen(js_name = mainnetCreationAccount)]
    pub fn mainnet_creation_account(&self) -> Result<String, JsValue> {
        let network = crate::CardanoFundingNetworkV1::mainnet();
        let account = self
            .wallet()?
            .cardano_funding_account(&network)
            .map_err(js_closed)?;
        Ok(serde_json::json!({
            "address": account.address(), "paymentKeyHash": account.payment_key_hash(),
            "paymentPublicKey": account.payment_public_key(), "networkMagic": network.network_magic(),
            "shelleyGenesisHash": network.genesis_hash()
        }).to_string())
    }

    #[cfg(feature = "mainnet-marsh-creation")]
    #[wasm_bindgen(js_name = prepareMainnetCreation)]
    pub fn prepare_mainnet_creation(&mut self, request: &str) -> Result<String, JsValue> {
        self.cancel_preprod_marsh();
        let (pending, review) = PendingPreprodMarsh::prepare_mainnet(self.wallet()?, request)
            .map_err(JsValue::from_str)?;
        self.preprod = Some(Review::Holder(pending));
        Ok(review)
    }

    #[wasm_bindgen(js_name = preprodPaymentAccount)]
    pub fn preprod_payment_account(&self) -> Result<String, JsValue> {
        let account = self
            .wallet()?
            .preprod_payment_account()
            .map_err(js_closed)?;
        serde_json::to_string(&account).map_err(|_| js_closed(invalid()))
    }

    #[wasm_bindgen(js_name = preprodMarshAuthorityVersion)]
    pub fn preprod_marsh_authority_version(&self) -> u8 {
        2
    }

    #[wasm_bindgen(js_name = preparePreprodMarsh)]
    pub fn prepare_preprod_marsh(&mut self, request: &str) -> Result<String, JsValue> {
        self.cancel_preprod_marsh();
        let (pending, review) =
            PendingPreprodMarsh::prepare(self.wallet()?, request).map_err(JsValue::from_str)?;
        self.preprod = Some(Review::Holder(pending));
        Ok(review)
    }

    #[wasm_bindgen(js_name = approvePreprodMarsh)]
    pub fn approve_preprod_marsh(&mut self, request_hash: &str) -> Result<String, JsValue> {
        let Some(Review::Holder(pending)) = self.preprod.take() else {
            return Err(JsValue::from_str("no pending Marsh review"));
        };
        let mainnet_seed = pending.mainnet_seed();
        let proof = pending
            .approve(self.wallet()?, request_hash)
            .map_err(JsValue::from_str)?;
        self.preprod = Some(Review::ApprovedHolder {
            request: request_hash.to_owned(),
            mainnet_seed,
        });
        Ok(proof)
    }

    #[wasm_bindgen(js_name = reviewPreprodMarshPayment)]
    pub fn review_preprod_marsh_payment(
        &mut self,
        request_hash: &str,
        hash: &str,
    ) -> Result<(), JsValue> {
        let Some(Review::ApprovedHolder {
            request,
            mainnet_seed,
        }) = self.preprod.take()
        else {
            return Err(JsValue::from_str("no approved Marsh holder review"));
        };
        if request != request_hash {
            return Err(JsValue::from_str("Marsh holder review changed"));
        }
        self.wallet()?;
        self.preprod = Some(Review::CreationPayment {
            request,
            body: body_hash(hash)?,
            mainnet_seed,
        });
        Ok(())
    }

    #[wasm_bindgen(js_name = witnessPreprodMarsh)]
    pub fn witness_preprod_marsh(
        &mut self,
        request_hash: &str,
        body: &[u8],
        hash: &str,
    ) -> Result<String, JsValue> {
        match self.preprod.take() {
            Some(Review::CreationPayment {
                request,
                body: reviewed,
                mainnet_seed,
            }) if request == request_hash && reviewed == hash => {
                let wallet = self.wallet()?;
                #[cfg(feature = "mainnet-marsh-creation")]
                if let Some(seed) = mainnet_seed {
                    return wallet
                        .mainnet_creation_witness(body, &reviewed, &seed)
                        .map_err(js_closed);
                }
                #[cfg(not(feature = "mainnet-marsh-creation"))]
                if mainnet_seed.is_some() {
                    return Err(js_closed(invalid()));
                }
                wallet
                    .preprod_payment_witness(body, &reviewed)
                    .map_err(js_closed)
            }
            _ => Err(JsValue::from_str("no matching Marsh payment review")),
        }
    }

    #[wasm_bindgen(js_name = preparePreprodWithdrawal)]
    pub fn prepare_preprod_withdrawal(&mut self, hash: &str) -> Result<(), JsValue> {
        self.cancel_preprod_marsh();
        self.wallet()?;
        self.preprod = Some(Review::Withdrawal(body_hash(hash)?));
        Ok(())
    }

    #[wasm_bindgen(js_name = witnessPreprodWithdrawal)]
    pub fn witness_preprod_withdrawal(
        &mut self,
        body: &[u8],
        hash: &str,
    ) -> Result<String, JsValue> {
        match self.preprod.take() {
            Some(Review::Withdrawal(reviewed)) if reviewed == hash => self
                .wallet()?
                .preprod_payment_witness(body, &reviewed)
                .map_err(js_closed),
            _ => Err(JsValue::from_str("no matching withdrawal review")),
        }
    }

    #[wasm_bindgen(js_name = preparePreprodContribution)]
    pub fn prepare_preprod_contribution(&mut self, hash: &str) -> Result<(), JsValue> {
        self.cancel_preprod_marsh();
        self.wallet()?;
        self.preprod = Some(Review::Contribution(body_hash(hash)?));
        Ok(())
    }

    #[wasm_bindgen(js_name = witnessPreprodContribution)]
    pub fn witness_preprod_contribution(
        &mut self,
        body: &[u8],
        hash: &str,
    ) -> Result<String, JsValue> {
        match self.preprod.take() {
            Some(Review::Contribution(reviewed)) if reviewed == hash => self
                .wallet()?
                .preprod_payment_witness(body, &reviewed)
                .map_err(js_closed),
            _ => Err(JsValue::from_str("no matching contribution review")),
        }
    }

    #[wasm_bindgen(js_name = cancelPreprodMarsh)]
    pub fn cancel_preprod_marsh(&mut self) {
        self.preprod = None;
    }
}
