//! Controlled fixture custody only. The evidence signer must independently verify
//! every resolved input, script, datum and output against the fixture ledger.
use super::contribution_custody::{Candidate as ExistingCandidate, Review, Stage, sha256};
pub use super::contribution_custody::{Challenge, Point, ReviewId};
use super::*;
#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub body: &'a [u8],
    pub source: &'a [u8],
    pub source_body: &'a [u8],
    pub anchors: &'a str,
    pub terms: &'a str,
}
use crate::chain_accounts::cardano_payment_fixture_witness;
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;
mod envelope;
#[cfg(test)]
mod tests;

const DOMAIN: &[u8] = b"castalia/mainnet-marsh-fixture-evidence/v1\0";
const FIXTURE_AUTHORITY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

pub struct MarshCustody {
    session: [u8; 32],
    generation: u32,
    point: Point,
    signer: String,
    authority: VerifyingKey,
    manifest: String,
    stage: Option<Stage>,
}

impl MarshCustody {
    pub fn open(wallet: &OpenedWallet, point: Point) -> CborResult<Self> {
        if option_env!("CASTALIA_MAINNET_MARSH_MANIFEST_SHA256")
            != Some("abababababababababababababababababababababababababababababababab")
            || option_env!("CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY") != Some(FIXTURE_AUTHORITY)
        {
            return Err(CborError("fixture authority is not provisioned"));
        }
        Self::fixture(wallet, point)
    }

    fn fixture(wallet: &OpenedWallet, point: Point) -> CborResult<Self> {
        let mut session = [0; 32];
        OsRng
            .try_fill_bytes(&mut session)
            .map_err(|_| CborError("custody randomness unavailable"))?;
        let authority =
            VerifyingKey::from_bytes(&hex::decode(FIXTURE_AUTHORITY).unwrap().try_into().unwrap())
                .map_err(|_| CborError("invalid fixture authority"))?;
        let signer = wallet
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .map_err(|_| CborError("invalid payment account"))?
            .payment_key_hash()
            .to_owned();
        Ok(Self {
            session,
            generation: 0,
            point,
            signer,
            authority,
            manifest: "ab".repeat(32),
            stage: None,
        })
    }

    pub fn cancel(&mut self) {
        self.stage = None;
    }

    pub fn begin(&mut self) -> CborResult<Challenge> {
        self.cancel();
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(CborError("generation exhausted"))?;
        let challenge = Challenge {
            session: self.session,
            generation: self.generation,
        };
        self.stage = Some(Stage::Challenged(challenge));
        Ok(challenge)
    }

    pub fn evidence_statement(
        &self,
        challenge: Challenge,
        candidate: &Candidate<'_>,
    ) -> CborResult<Vec<u8>> {
        if !matches!(&self.stage, Some(Stage::Challenged(current)) if *current == challenge)
            || [
                candidate.body.len(),
                candidate.source.len(),
                candidate.source_body.len(),
                candidate.anchors.len(),
                candidate.terms.len(),
            ]
            .iter()
            .any(|size| *size > MAX_BYTES)
        {
            return Err(CborError("invalid fixture challenge or size"));
        }
        let mut bytes = DOMAIN.to_vec();
        let existing = ExistingCandidate {
            body: candidate.body,
            source: candidate.source,
            terms: candidate.terms,
            anchors: candidate.anchors,
        };
        bytes.extend(
            serde_jcs::to_vec(&existing.evidence(challenge, &self.point, &self.manifest))
                .map_err(|_| CborError("invalid fixture evidence"))?,
        );
        bytes.extend(sha256(candidate.source_body));
        Ok(bytes)
    }

    pub fn prepare(
        &mut self,
        wallet: &OpenedWallet,
        challenge: Challenge,
        candidate: Candidate<'_>,
        proof: &[u8; 64],
    ) -> CborResult<(ReviewId, String)> {
        let statement = self.evidence_statement(challenge, &candidate);
        self.cancel();
        let statement = statement?;
        self.authority
            .verify_strict(&statement, &Signature::from_bytes(proof))
            .map_err(|_| CborError("unauthenticated fixture evidence"))?;
        if self.point.block_hash != [0x93; 32] || self.point.slot != 99 {
            return Err(CborError("unknown fixture point"));
        }
        let anchors: Anchors =
            serde_json::from_str(candidate.anchors).map_err(|_| CborError("invalid anchors"))?;
        if anchors.manifest_sha256 != self.manifest || anchors.expected_signer != self.signer {
            return Err(CborError("fixture authority changed"));
        }
        let terms = match anchors.operation {
            Operation::Contribute => {
                let envelope = cardano_cbor::parse(candidate.source)?;
                let [body, witnesses, valid, aux] = envelope.array()? else {
                    return Err(CborError("invalid contribution envelope"));
                };
                if &candidate.source[body.start..body.end] != candidate.body
                    || !witnesses.map()?.is_empty()
                    || valid.value != cardano_cbor::Value::Bool(true)
                    || aux.value != cardano_cbor::Value::Null
                {
                    return Err(CborError("unexpected contribution envelope"));
                }
                wallet.preflight_mainnet_marsh_contribution(
                    candidate.body,
                    candidate.anchors,
                    candidate.terms,
                    candidate.source_body,
                )?;
                let terms: ContributionTerms = serde_json::from_str(candidate.terms)
                    .map_err(|_| CborError("invalid contribution terms"))?;
                let source = cardano_cbor::parse(candidate.source_body)?;
                source.closed_map(&[0, 1, 2, 15])?;
                let [input] = source.required(0)?.array()? else {
                    return Err(CborError("invalid fixture source"));
                };
                let [hash, index] = input.array()? else {
                    return Err(CborError("invalid fixture input"));
                };
                let [output] = source.required(1)?.array()? else {
                    return Err(CborError("invalid fixture output"));
                };
                let (_, destination) = bech32::decode(&terms.destination_address)
                    .map_err(|_| CborError("invalid fixture destination"))?;
                if self.point.slot < 95
                    || self.point.slot >= terms.expiry_slot
                    || terms.expiry_slot != 101
                    || terms.fee != 200_000
                    || terms.lovelace != 2_000_000
                    || terms.change_lovelace != 5_000_000
                    || destination != [&[0x71][..], &[0x5a; 28]].concat()
                    || hash.bytes()? != [0; 32]
                    || index.int()? != 0
                    || source.required(2)?.int()? != 20
                    || source.required(15)?.int()? != 1
                    || plain_ada(output)?.1 != 7_200_000
                {
                    return Err(CborError("unexpected fixture contribution"));
                }
                serde_json::to_value(terms)
            }
            _ => {
                if !candidate.source_body.is_empty() {
                    return Err(CborError("unexpected contribution source"));
                }
                wallet.preflight_mainnet_marsh(candidate.body, candidate.anchors)?;
                serde_json::to_value(envelope::validate(
                    wallet,
                    &candidate,
                    &anchors,
                    self.point.slot,
                )?)
            }
        }
        .map_err(|_| CborError("cannot display terms"))?;
        let id = ReviewId {
            request: challenge,
            evidence_sha256: sha256(&statement),
        };
        let review = serde_jcs::to_string(&serde_json::json!({
            "schema":"castalia.mainnet-marsh-fixture-review.v1","operation":anchors.operation,
            "network":CardanoFundingNetworkV1::mainnet(),"anchors":anchors,"terms":terms,
            "point":self.point,"reviewId":hex::encode(id.evidence_sha256)
        }))
        .map_err(|_| CborError("cannot display review"))?;
        self.stage = Some(Stage::Reviewed(Review {
            id,
            #[cfg(not(target_arch = "wasm32"))]
            display: review.clone(),
            body: candidate.body.to_vec(),
        }));
        Ok((id, review))
    }

    pub fn approve(&mut self, id: ReviewId) -> CborResult<()> {
        let Some(Stage::Reviewed(review)) = self.stage.take() else {
            return Err(CborError("no review"));
        };
        if review.id != id {
            return Err(CborError("review changed"));
        }
        self.stage = Some(Stage::Approved(review));
        Ok(())
    }

    pub fn witness(
        &mut self,
        wallet: &OpenedWallet,
        id: ReviewId,
        body: &[u8],
        point: &Point,
    ) -> CborResult<([u8; 32], [u8; 64])> {
        let Some(Stage::Approved(review)) = self.stage.take() else {
            return Err(CborError("no approval"));
        };
        let account = wallet
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .map_err(|_| CborError("invalid payment account"))?;
        if review.id != id
            || review.body != body
            || point != &self.point
            || account.payment_key_hash() != self.signer
        {
            return Err(CborError("changed body, wallet or point"));
        }
        let root = Zeroizing::new(wallet.signing_key.to_bytes());
        Ok(cardano_payment_fixture_witness(
            &root,
            &body_digest_bytes(body),
        ))
    }
}
