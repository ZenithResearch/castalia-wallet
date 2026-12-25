//! Web bindings for reviewed signing. The host owns every application rule:
//! it checks intent and chain state, shows the review to the holder and only
//! then approves. Core signs the exact reviewed bytes once.
use super::{WebWalletCustody, invalid, js_closed};
use crate::CardanoFundingNetworkV1;
use wasm_bindgen::prelude::*;

fn refused(reason: &'static str) -> JsValue {
    JsValue::from_str(reason)
}

#[wasm_bindgen]
impl WebWalletCustody {
    /// Public account for a caller-supplied network profile.
    #[wasm_bindgen(js_name = cardanoAccount)]
    pub fn cardano_account(&self, network: &str) -> Result<String, JsValue> {
        let network = CardanoFundingNetworkV1::from_json(network.as_bytes()).map_err(js_closed)?;
        let account = self
            .wallet()?
            .cardano_funding_account(&network)
            .map_err(js_closed)?;
        serde_json::to_string(&account).map_err(|_| js_closed(invalid()))
    }

    #[wasm_bindgen(js_name = reviewTaggedSignature)]
    pub fn review_tagged_signature(
        &mut self,
        tag: &str,
        message: &[u8],
    ) -> Result<String, JsValue> {
        let wallet = self.inner.as_ref().ok_or_else(|| js_closed(invalid()))?;
        self.reviewed
            .review_tagged_signature(wallet, tag, message)
            .map_err(refused)
    }

    #[wasm_bindgen(js_name = approveTaggedSignature)]
    pub fn approve_tagged_signature(&mut self, review: &str) -> Result<Vec<u8>, JsValue> {
        let wallet = self.inner.as_ref().ok_or_else(|| js_closed(invalid()))?;
        self.reviewed
            .approve_tagged_signature(wallet, review)
            .map(|signature| signature.to_vec())
            .map_err(refused)
    }

    #[wasm_bindgen(js_name = reviewCardanoTransaction)]
    pub fn review_cardano_transaction(
        &mut self,
        network: &str,
        body: &[u8],
        anchors: &str,
    ) -> Result<String, JsValue> {
        self.reviewed.cancel();
        let network = CardanoFundingNetworkV1::from_json(network.as_bytes()).map_err(js_closed)?;
        let wallet = self.inner.as_ref().ok_or_else(|| js_closed(invalid()))?;
        self.reviewed
            .review_cardano_transaction(wallet, &network, body, anchors)
            .map_err(refused)
    }

    #[wasm_bindgen(js_name = witnessCardanoTransaction)]
    pub fn witness_cardano_transaction(
        &mut self,
        review: &str,
        body: &[u8],
    ) -> Result<String, JsValue> {
        let wallet = self.inner.as_ref().ok_or_else(|| js_closed(invalid()))?;
        self.reviewed
            .witness_cardano_transaction(wallet, review, body)
            .map_err(refused)
    }

    #[wasm_bindgen(js_name = cancelReviewedCustody)]
    pub fn cancel_reviewed_custody(&mut self) {
        self.reviewed.cancel();
    }
}
