//! Native-only mainnet contribution custody. Build pins and a trusted Wallet host are required.
use super::*;
#[cfg(not(target_arch = "wasm32"))]
use {
    crate::chain_accounts::cardano_payment_fixture_witness,
    ed25519_dalek::{Signature, VerifyingKey},
    rand_core::{OsRng, RngCore},
    zeroize::Zeroizing,
};

#[cfg(all(
    test,
    any(feature = "funding-fixtures", feature = "mainnet-marsh-custody")
))]
pub(super) const TEST_ROOT: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

#[cfg(not(target_arch = "wasm32"))]
const DOMAIN: &[u8] = b"castalia/mainnet-marsh-contribution-evidence/v1\0";

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Challenge {
    pub(super) session: [u8; 32],
    pub(super) generation: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Point {
    pub block_hash: [u8; 32],
    pub slot: u64,
}

#[derive(Serialize)]
pub(super) struct Evidence<'a> {
    network: CardanoFundingNetworkV1,
    point: &'a Point,
    manifest_sha256: &'a str,
    request: Challenge,
    anchors_sha256: [u8; 32],
    terms_sha256: [u8; 32],
    body_hash: String,
    source_hash: String,
}

#[cfg(not(target_arch = "wasm32"))]
fn signature_bytes(evidence: &Evidence<'_>) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(serde_jcs::to_vec(evidence).expect("fixed contribution evidence"));
    bytes
}

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[derive(Clone, Copy)]
pub struct Candidate<'a> {
    pub body: &'a [u8],
    pub source: &'a [u8],
    pub anchors: &'a str,
    pub terms: &'a str,
}

impl Candidate<'_> {
    pub(super) fn evidence<'a>(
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
    pub(super) request: Challenge,
    pub(super) evidence_sha256: [u8; 32],
}

pub(super) struct Review {
    pub(super) id: ReviewId,
    pub(super) body: Vec<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) display: String,
}

pub(super) enum Stage {
    Challenged(Challenge),
    Reviewed(Review),
    Approved(Review),
}

#[cfg(not(target_arch = "wasm32"))]
pub struct ContributionCustody {
    session: [u8; 32],
    generation: u32,
    point: Point,
    manifest: String,
    wallet: OpenedWallet,
    authority: VerifyingKey,
    stage: Option<Stage>,
}

#[cfg(not(target_arch = "wasm32"))]
fn production_pins(manifest: &str, key: &str) -> CborResult<VerifyingKey> {
    if !lowercase_hex(manifest, 32)
        || manifest == "ab".repeat(32)
        || key.eq_ignore_ascii_case(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
    {
        return Err(CborError(
            "unprovisioned or fixture-only contribution authority",
        ));
    }
    hex::decode(key)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .filter(|key| !key.is_weak())
        .ok_or(CborError(
            "mainnet contribution authority is not provisioned",
        ))
}

#[cfg(not(target_arch = "wasm32"))]
impl ContributionCustody {
    /// Open inside a trusted native Wallet host. The point must be selected and
    /// refreshed from its independently qualified mainnet ledger source.
    pub fn open(wallet: OpenedWallet, point: Point) -> CborResult<Self> {
        let manifest = option_env!("CASTALIA_MAINNET_MARSH_MANIFEST_SHA256").unwrap_or_default();
        let key = option_env!("CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY").unwrap_or_default();
        let authority = production_pins(manifest, key)?;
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
        let network = CardanoFundingNetworkV1::mainnet();
        let account = self
            .wallet
            .cardano_funding_account(&network)
            .map_err(|_| CborError("could not derive change address"))?;
        let funding = terms
            .lovelace
            .checked_add(terms.change_lovelace)
            .and_then(|total| total.checked_add(terms.fee))
            .ok_or(CborError("contribution amount overflow"))?;
        let display = serde_jcs::to_string(&serde_json::json!({
            "schema": "castalia.mainnet-marsh-contribution-review.v1",
            "network": network,
            "point": self.point,
            "anchors": anchors,
            "terms": terms,
            "reviewId": hex::encode(id.evidence_sha256),
            "changeAddress": account.address(),
            "fundingLovelace": funding
        }))
        .map_err(|_| CborError("could not display contribution review"))?;
        self.stage = Some(Stage::Reviewed(Review {
            id,
            display,
            body: candidate.body.to_vec(),
        }));
        Ok(id)
    }

    /// Canonical display data is available only for the currently authenticated review.
    pub fn review(&self, id: ReviewId) -> CborResult<&str> {
        match &self.stage {
            Some(Stage::Reviewed(review)) if review.id == id => Ok(&review.display),
            _ => Err(CborError("contribution review is unavailable")),
        }
    }

    /// Trusted native host only. The UI must return the exact displayed review
    /// on explicit approval. The independent recheck verifies deployment,
    /// unspent source and tip immediately before the one-use witness.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "private adapter awaiting the trusted native UI")
    )]
    pub(crate) fn complete_host_review(
        &mut self,
        id: ReviewId,
        consent: Option<&str>,
        unsigned: &[u8],
        recheck: impl FnOnce() -> CborResult<Point>,
    ) -> CborResult<Vec<u8>> {
        let Some(Stage::Reviewed(review)) = self.stage.as_ref() else {
            self.cancel();
            return Err(CborError("no native contribution review"));
        };
        if review.id != id
            || consent != Some(review.display.as_str())
            || unsigned.len() != review.body.len() + 4
            || unsigned[0] != 0x84
            || unsigned[1..1 + review.body.len()] != review.body
            || unsigned[1 + review.body.len()..] != [0xa0, 0xf5, 0xf6]
        {
            self.cancel();
            return Err(CborError(
                "contribution consent or unsigned transaction changed",
            ));
        }
        let body = &unsigned[1..1 + review.body.len()];
        let point = match recheck() {
            Ok(point) => point,
            Err(error) => {
                self.cancel();
                return Err(error);
            }
        };
        self.approve(id)?;
        let (key, signature) = self.witness(id, body, &point)?;
        // CML encodes the singleton vkey set with tag 258. Preserve the body bytes.
        let mut signed = Vec::with_capacity(unsigned.len() + 106);
        signed.push(0x84);
        signed.extend_from_slice(body);
        signed.extend_from_slice(&[0xa1, 0x00, 0xd9, 0x01, 0x02, 0x81, 0x82, 0x58, 0x20]);
        signed.extend_from_slice(&key);
        signed.extend_from_slice(&[0x58, 0x40]);
        signed.extend_from_slice(&signature);
        signed.extend_from_slice(&[0xf5, 0xf6]);
        Ok(signed)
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

#[cfg(all(test, feature = "funding-fixtures", not(target_arch = "wasm32")))]
#[path = "tests/fixture_custody.rs"]
mod tests;
