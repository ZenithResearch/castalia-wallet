//! Native-only mainnet contribution custody. Build pins and a trusted Wallet host are required.
use super::*;
use crate::chain_accounts::cardano_payment_fixture_witness;
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"castalia/mainnet-marsh-contribution-evidence/v1\0";

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Challenge {
    session: [u8; 32],
    generation: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Point {
    pub block_hash: [u8; 32],
    pub slot: u64,
}

#[derive(Serialize)]
struct Evidence<'a> {
    network: CardanoFundingNetworkV1,
    point: &'a Point,
    manifest_sha256: &'a str,
    request: Challenge,
    anchors_sha256: [u8; 32],
    terms_sha256: [u8; 32],
    body_hash: String,
    source_hash: String,
}

fn signature_bytes(evidence: &Evidence<'_>) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(serde_jcs::to_vec(evidence).expect("fixed contribution evidence"));
    bytes
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

pub struct Candidate<'a> {
    pub body: &'a [u8],
    pub source: &'a [u8],
    pub anchors: &'a str,
    pub terms: &'a str,
}

impl Candidate<'_> {
    fn evidence<'a>(
        &self,
        request: Challenge,
        point: &'a Point,
        manifest: &'a str,
    ) -> Evidence<'a> {
        Evidence {
            network: CardanoFundingNetworkV1::mainnet(),
            point,
            manifest_sha256: manifest,
            request,
            anchors_sha256: sha256(self.anchors.as_bytes()),
            terms_sha256: sha256(self.terms.as_bytes()),
            body_hash: body_digest(self.body),
            source_hash: body_digest(self.source),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewId {
    request: Challenge,
    evidence_sha256: [u8; 32],
}

struct Review {
    id: ReviewId,
    body: Vec<u8>,
}

enum Stage {
    Challenged(Challenge),
    Reviewed(Review),
    Approved(Review),
}

pub struct ContributionCustody {
    session: [u8; 32],
    generation: u32,
    point: Point,
    manifest: String,
    wallet: OpenedWallet,
    authority: VerifyingKey,
    stage: Option<Stage>,
}

impl ContributionCustody {
    /// Open inside a trusted native Wallet host. The point must be selected and
    /// refreshed from its independently qualified mainnet ledger source.
    pub fn open(wallet: OpenedWallet, point: Point) -> CborResult<Self> {
        let manifest = option_env!("CASTALIA_MAINNET_MARSH_MANIFEST_SHA256")
            .filter(|value| lowercase_hex(value, 32))
            .ok_or(CborError(
                "mainnet contribution authority is not provisioned",
            ))?;
        let authority = option_env!("CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY")
            .and_then(|value| hex::decode(value).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|key| VerifyingKey::from_bytes(&key).ok())
            .filter(|key| !key.is_weak())
            .ok_or(CborError(
                "mainnet contribution authority is not provisioned",
            ))?;
        Self::new(wallet, point, manifest.into(), authority)
    }

    fn new(
        wallet: OpenedWallet,
        point: Point,
        manifest: String,
        authority: VerifyingKey,
    ) -> CborResult<Self> {
        let mut session = [0; 32];
        OsRng
            .try_fill_bytes(&mut session)
            .map_err(|_| CborError("custody randomness unavailable"))?;
        Ok(Self {
            session,
            generation: 0,
            point,
            manifest,
            wallet,
            authority,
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
            .ok_or(CborError("contribution generation exhausted"))?;
        let request = Challenge {
            session: self.session,
            generation: self.generation,
        };
        self.stage = Some(Stage::Challenged(request));
        Ok(request)
    }

    /// Exact statement consumed by the independently provisioned evidence signer.
    pub fn evidence_statement(
        &self,
        request: Challenge,
        candidate: &Candidate<'_>,
    ) -> CborResult<Vec<u8>> {
        if candidate.body.len() > MAX_BYTES
            || candidate.source.len() > MAX_BYTES
            || candidate.anchors.len() > MAX_BYTES
            || candidate.terms.len() > 1024
        {
            return Err(CborError("contribution evidence size limit"));
        }
        Ok(signature_bytes(&candidate.evidence(
            request,
            &self.point,
            &self.manifest,
        )))
    }

    pub fn prepare(
        &mut self,
        request: Challenge,
        candidate: Candidate<'_>,
        proof: &Signature,
    ) -> CborResult<ReviewId> {
        let Some(Stage::Challenged(current)) = self.stage.take() else {
            return Err(CborError("no contribution challenge"));
        };
        if request != current {
            return Err(CborError("contribution challenge changed"));
        }
        self.wallet.preflight_mainnet_marsh_contribution(
            candidate.body,
            candidate.anchors,
            candidate.terms,
            candidate.source,
        )?;
        let anchors: Anchors = serde_json::from_str(candidate.anchors)
            .map_err(|_| CborError("invalid contribution anchors"))?;
        let terms: ContributionTerms = serde_json::from_str(candidate.terms)
            .map_err(|_| CborError("invalid contribution terms"))?;
        if anchors.manifest_sha256 != self.manifest || terms.expiry_slot <= self.point.slot {
            return Err(CborError(
                "contribution policy does not admit reviewed contribution",
            ));
        }
        let bytes = self.evidence_statement(current, &candidate)?;
        self.authority
            .verify_strict(&bytes, proof)
            .map_err(|_| CborError("unauthenticated contribution point or intent"))?;
        let id = ReviewId {
            request,
            evidence_sha256: sha256(&bytes),
        };
        self.stage = Some(Stage::Reviewed(Review {
            id,
            body: candidate.body.to_vec(),
        }));
        Ok(id)
    }

    /// Called by the trusted native Wallet consent controller after displaying the reviewed terms.
    pub fn approve(&mut self, id: ReviewId) -> CborResult<()> {
        let Some(Stage::Reviewed(review)) = self.stage.take() else {
            return Err(CborError("no contribution review to approve"));
        };
        if review.id != id {
            return Err(CborError("contribution review changed"));
        }
        self.stage = Some(Stage::Approved(review));
        Ok(())
    }

    pub fn witness(
        &mut self,
        id: ReviewId,
        body: &[u8],
        current_point: &Point,
    ) -> CborResult<([u8; 32], [u8; 64])> {
        let Some(Stage::Approved(review)) = self.stage.take() else {
            return Err(CborError("no contribution approval"));
        };
        if review.id != id || review.body != body || &self.point != current_point {
            return Err(CborError("contribution approval or body changed"));
        }
        let root = Zeroizing::new(self.wallet.signing_key.to_bytes());
        let hash = body_digest_bytes(body);
        Ok(cardano_payment_fixture_witness(&root, &hash))
    }
}

#[cfg(all(test, feature = "funding-fixtures"))]
#[path = "tests/fixture_custody.rs"]
mod tests;
