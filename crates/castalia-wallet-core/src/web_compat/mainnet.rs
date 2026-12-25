use super::{WebWalletCustody, invalid, js_closed};
use crate::cardano_account::CardanoFundingNetworkV1;
use crate::mainnet_marsh_preflight::custody::*;
use wasm_bindgen::prelude::*;

pub(super) struct Session {
    custody: MarshCustody,
    challenge: Challenge,
    review: Option<(ReviewId, String)>,
}

fn point(block_hash: &str, slot: u64) -> Result<Point, JsValue> {
    let hash = hex::decode(block_hash).map_err(|_| js_closed(invalid()))?;
    if hex::encode(&hash) != block_hash {
        return Err(js_closed(invalid()));
    }
    Ok(Point {
        block_hash: hash.try_into().map_err(|_| js_closed(invalid()))?,
        slot,
    })
}

#[wasm_bindgen]
impl WebWalletCustody {
    #[wasm_bindgen(js_name=mainnetPaymentAccount)]
    pub fn mainnet_payment_account(&self) -> Result<String, JsValue> {
        let account = self
            .wallet()?
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .map_err(js_closed)?;
        Ok(serde_json::json!({"address":account.address(),"paymentKeyHash":account.payment_key_hash()}).to_string())
    }

    #[wasm_bindgen(js_name=beginMainnetMarsh)]
    pub fn begin_mainnet_marsh(&mut self, block_hash: &str, slot: u64) -> Result<String, JsValue> {
        self.cancel_mainnet_marsh();
        let mut custody = MarshCustody::open(self.wallet()?, point(block_hash, slot)?)
            .map_err(|_| js_closed(invalid()))?;
        let challenge = custody.begin().map_err(|_| js_closed(invalid()))?;
        let json = serde_jcs::to_string(&challenge).map_err(|_| js_closed(invalid()))?;
        self.mainnet = Some(Session {
            custody,
            challenge,
            review: None,
        });
        Ok(json)
    }

    #[wasm_bindgen(js_name=mainnetMarshEvidence)]
    pub fn mainnet_marsh_evidence(
        &mut self,
        body: &[u8],
        anchors: &str,
        terms: &str,
        source: &[u8],
        source_body: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        let session = self.mainnet.take().ok_or_else(|| js_closed(invalid()))?;
        let candidate = Candidate {
            body,
            anchors,
            terms,
            source,
            source_body,
        };
        let evidence = session
            .custody
            .evidence_statement(session.challenge, &candidate)
            .map_err(|_| js_closed(invalid()))?;
        self.mainnet = Some(session);
        Ok(evidence)
    }

    #[wasm_bindgen(js_name=prepareMainnetMarsh)]
    pub fn prepare_mainnet_marsh(
        &mut self,
        body: &[u8],
        anchors: &str,
        terms: &str,
        source: &[u8],
        source_body: &[u8],
        proof: &[u8],
    ) -> Result<String, JsValue> {
        let mut session = self.mainnet.take().ok_or_else(|| js_closed(invalid()))?;
        let candidate = Candidate {
            body,
            anchors,
            terms,
            source,
            source_body,
        };
        let signature = proof.try_into().map_err(|_| js_closed(invalid()))?;
        let (id, review) = session
            .custody
            .prepare(self.wallet()?, session.challenge, candidate, signature)
            .map_err(|_| js_closed(invalid()))?;
        session.review = Some((id, review.clone()));
        self.mainnet = Some(session);
        Ok(review)
    }

    #[wasm_bindgen(js_name=approveMainnetMarsh)]
    pub fn approve_mainnet_marsh(&mut self, review: &str) -> Result<(), JsValue> {
        let mut session = self.mainnet.take().ok_or_else(|| js_closed(invalid()))?;
        let (id, original) = session
            .review
            .as_ref()
            .ok_or_else(|| js_closed(invalid()))?;
        if original != review {
            return Err(js_closed(invalid()));
        }
        session
            .custody
            .approve(*id)
            .map_err(|_| js_closed(invalid()))?;
        self.mainnet = Some(session);
        Ok(())
    }

    #[wasm_bindgen(js_name=witnessMainnetMarsh)]
    pub fn witness_mainnet_marsh(
        &mut self,
        body: &[u8],
        block_hash: &str,
        slot: u64,
    ) -> Result<Vec<u8>, JsValue> {
        let mut session = self.mainnet.take().ok_or_else(|| js_closed(invalid()))?;
        let (id, _) = session.review.ok_or_else(|| js_closed(invalid()))?;
        let (key, signature) = session
            .custody
            .witness(self.wallet()?, id, body, &point(block_hash, slot)?)
            .map_err(|_| js_closed(invalid()))?;
        Ok([key.as_slice(), signature.as_slice()].concat())
    }

    #[wasm_bindgen(js_name=cancelMainnetMarsh)]
    pub fn cancel_mainnet_marsh(&mut self) {
        self.mainnet = None;
    }
}
