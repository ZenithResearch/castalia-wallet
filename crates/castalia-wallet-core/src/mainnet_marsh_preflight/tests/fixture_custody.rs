//! Native unit-test fixture only. The verifier and signing state machine never
//! enter a shipped native or WASM build. This fixture owns its wallet and pin.
use super::*;
use crate::chain_accounts::cardano_payment_fixture_witness;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"castalia/mainnet-marsh-fixture-evidence/v1\0";
const TEST_ROOT: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const TEST_AUTHORITY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
struct Challenge {
    session: [u8; 32],
    generation: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct Point {
    block_hash: [u8; 32],
    slot: u64,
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
    bytes.extend(serde_jcs::to_vec(evidence).expect("fixed fixture evidence"));
    bytes
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

struct Candidate<'a> {
    body: &'a [u8],
    source: &'a [u8],
    anchors: &'a str,
    terms: &'a str,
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
struct ReviewId {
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

struct FixtureCustody {
    session: [u8; 32],
    generation: u64,
    point: Point,
    manifest: String,
    wallet: OpenedWallet,
    stage: Option<Stage>,
}

impl FixtureCustody {
    fn new() -> Self {
        let mut session = [0; 32];
        OsRng.fill_bytes(&mut session);
        Self {
            session,
            generation: 0,
            point: Point {
                block_hash: [0x93; 32],
                slot: 99,
            },
            manifest: "ab".repeat(32),
            wallet: vector_wallet(),
            stage: None,
        }
    }

    fn cancel(&mut self) {
        self.stage = None;
    }

    fn begin(&mut self) -> CborResult<Challenge> {
        self.cancel();
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(CborError("fixture generation exhausted"))?;
        let request = Challenge {
            session: self.session,
            generation: self.generation,
        };
        self.stage = Some(Stage::Challenged(request));
        Ok(request)
    }

    fn prepare(
        &mut self,
        request: Challenge,
        candidate: Candidate<'_>,
        proof: &Signature,
    ) -> CborResult<ReviewId> {
        let Some(Stage::Challenged(current)) = self.stage.take() else {
            return Err(CborError("no fixture challenge"));
        };
        if request != current {
            return Err(CborError("fixture challenge changed"));
        }
        self.wallet.preflight_mainnet_marsh_contribution(
            candidate.body,
            candidate.anchors,
            candidate.terms,
            candidate.source,
        )?;
        let anchors: Anchors = serde_json::from_str(candidate.anchors)
            .map_err(|_| CborError("invalid fixture anchors"))?;
        let terms: ContributionTerms = serde_json::from_str(candidate.terms)
            .map_err(|_| CborError("invalid fixture terms"))?;
        if anchors.manifest_sha256 != self.manifest || terms.expiry_slot <= self.point.slot {
            return Err(CborError(
                "fixture policy does not admit reviewed contribution",
            ));
        }
        let authority =
            VerifyingKey::from_bytes(&fixture_bytes(TEST_AUTHORITY)).expect("public fixture key");
        let bytes = signature_bytes(&candidate.evidence(current, &self.point, &self.manifest));
        authority
            .verify_strict(&bytes, proof)
            .map_err(|_| CborError("unauthenticated fixture point or intent"))?;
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

    // Only the fixture's custody-owned approval control can call this method.
    fn approve(&mut self, id: ReviewId) -> CborResult<()> {
        let Some(Stage::Reviewed(review)) = self.stage.take() else {
            return Err(CborError("no fixture review to approve"));
        };
        if review.id != id {
            return Err(CborError("fixture review changed"));
        }
        self.stage = Some(Stage::Approved(review));
        Ok(())
    }

    fn witness(&mut self, id: ReviewId, body: &[u8]) -> CborResult<([u8; 32], [u8; 64])> {
        let Some(Stage::Approved(review)) = self.stage.take() else {
            return Err(CborError("no fixture approval"));
        };
        if review.id != id || review.body != body {
            return Err(CborError("fixture approval or body changed"));
        }
        let root = Zeroizing::new(self.wallet.signing_key.to_bytes());
        let hash = fixture_bytes(&body_digest(body));
        Ok(cardano_payment_fixture_witness(&root, &hash))
    }
}

fn fixture_bytes(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn proof(
    candidate: &Candidate<'_>,
    request: Challenge,
    point: &Point,
    manifest: &str,
) -> Signature {
    SigningKey::from_bytes(&fixture_bytes(TEST_ROOT)).sign(&signature_bytes(
        &candidate.evidence(request, point, manifest),
    ))
}

struct Case {
    body: Vec<u8>,
    source: Vec<u8>,
    anchors: String,
    terms: String,
}

impl Case {
    fn new() -> Self {
        let (mut body, mut anchors, _) = fixture(1, 0x71);
        let source = hex::decode(format!(
            "a40081825820{}00018182581d61{KEY}186402140f01",
            "00".repeat(32)
        ))
        .unwrap();
        let source_hash = body_digest(&source);
        body[6..38].copy_from_slice(&fixture_bytes(&source_hash));
        anchors["bodyHash"] = json!(body_digest(&body));
        anchors["inputs"][0]["txHash"] = json!(source_hash);
        let destination = bech32::encode::<bech32::Bech32>(
            bech32::Hrp::parse("addr").unwrap(),
            &[vec![0x71], vec![0x5a; 28]].concat(),
        )
        .unwrap();
        let terms = json!({
            "destinationAddress": destination,
            "lovelace": 40, "fee": 10, "changeLovelace": 50, "expirySlot": 100,
        })
        .to_string();
        Self {
            body,
            source,
            anchors: anchors.to_string(),
            terms,
        }
    }

    fn candidate(&self) -> Candidate<'_> {
        Candidate {
            body: &self.body,
            source: &self.source,
            anchors: &self.anchors,
            terms: &self.terms,
        }
    }
}

fn prepare(custody: &mut FixtureCustody, case: &Case) -> ReviewId {
    let request = custody.begin().unwrap();
    let proof = proof(
        &case.candidate(),
        request,
        &custody.point,
        &custody.manifest,
    );
    custody.prepare(request, case.candidate(), &proof).unwrap()
}

#[test]
fn contribution_witness_uses_recovered_payment_key_and_is_consumed_once() {
    let mut custody = FixtureCustody::new();
    let case = Case::new();
    let request = prepare(&mut custody, &case);
    assert!(custody.witness(request, &case.body).is_err());
    let request = prepare(&mut custody, &case);
    custody.approve(request).unwrap();
    let (key, signature) = custody.witness(request, &case.body).unwrap();
    assert_eq!(
        hex::encode(key),
        custody
            .wallet
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .unwrap()
            .payment_public_key()
    );
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(
            &fixture_bytes(&body_digest(&case.body)),
            &Signature::from_bytes(&signature),
        )
        .unwrap();
    assert!(custody.witness(request, &case.body).is_err());
    let body_cbor = hex::encode(&case.body);
    let source_body_cbor = hex::encode(&case.source);
    let public_key = hex::encode(key);
    let signature = hex::encode(signature);
    let vector = json!({
        "schema": "castalia.mainnet-marsh-fixture-witness.v1",
        "bodyCbor": body_cbor,
        "bodyHash": body_digest(&case.body),
        "sourceBodyCbor": source_body_cbor,
        "sourceTransactionCbor": format!("84{source_body_cbor}a0f5f6"),
        "sourceBodyHash": body_digest(&case.source),
        "anchors": serde_json::from_str::<Value>(&case.anchors).unwrap(),
        "terms": serde_json::from_str::<Value>(&case.terms).unwrap(),
        "witness": { "publicKey": public_key, "signature": signature },
        "unsignedTransactionCbor": format!("84{body_cbor}a0f5f6"),
        "signedTransactionCbor": format!("84{body_cbor}a10081825820{public_key}5840{signature}f5f6"),
    });
    println!("CASTALIA_SYNTHETIC_WITNESS={vector}");
}

#[test]
fn refuses_point_substitution_and_stale_or_changed_approval() {
    let mut custody = FixtureCustody::new();
    let case = Case::new();
    let request = custody.begin().unwrap();
    let wrong = Point {
        block_hash: [0x94; 32],
        ..custody.point.clone()
    };
    let forged = proof(&case.candidate(), request, &wrong, &custody.manifest);
    assert!(custody.prepare(request, case.candidate(), &forged).is_err());
    assert!(
        custody
            .approve(ReviewId {
                request,
                evidence_sha256: [0; 32]
            })
            .is_err()
    );

    let request = prepare(&mut custody, &case);
    custody.approve(request).unwrap();
    custody.cancel();
    assert!(custody.witness(request, &case.body).is_err());

    let stale = prepare(&mut custody, &case);
    let current = prepare(&mut custody, &case);
    assert_ne!(stale, current);
    assert!(custody.approve(stale).is_err());
    assert!(custody.approve(current).is_err());

    let request = prepare(&mut custody, &case);
    custody.approve(request).unwrap();
    let mut changed = case.body.clone();
    changed.push(0);
    assert!(custody.witness(request, &changed).is_err());
    assert!(custody.witness(request, &case.body).is_err());
}

#[test]
fn evidence_cannot_cross_sessions_or_be_reissued_for_changed_terms() {
    let mut custody = FixtureCustody::new();
    let mut case = Case::new();
    let original = custody.begin().unwrap();
    let receipt = proof(
        &case.candidate(),
        original,
        &custody.point,
        &custody.manifest,
    );

    let mut replacement = FixtureCustody::new();
    let changed_session = replacement.begin().unwrap();
    assert_eq!(original.generation, changed_session.generation);
    assert_ne!(original.session, changed_session.session);
    assert!(
        replacement
            .prepare(changed_session, case.candidate(), &receipt)
            .is_err()
    );

    // Whitespace preserves contribution semantics but changes the signed
    // review statement. Custody requires fresh evidence for the new bytes.
    case.terms.push(' ');
    assert!(
        custody
            .prepare(original, case.candidate(), &receipt)
            .is_err()
    );
    assert!(
        custody
            .prepare(original, case.candidate(), &receipt)
            .is_err()
    );
}
