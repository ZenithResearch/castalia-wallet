use super::*;
use crate::mainnet_marsh_preflight::tests::{KEY, fixture, vector_wallet};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

use super::TEST_ROOT;
const TEST_AUTHORITY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn fixture_custody() -> ContributionCustody {
    ContributionCustody::new(
        vector_wallet(),
        Point {
            block_hash: [0x93; 32],
            slot: 99,
        },
        "ab".repeat(32),
        VerifyingKey::from_bytes(&fixture_bytes(TEST_AUTHORITY)).unwrap(),
    )
    .unwrap()
}

impl ContributionCustody {
    fn fixture_witness(&mut self, id: ReviewId, body: &[u8]) -> CborResult<([u8; 32], [u8; 64])> {
        self.witness(id, body, &self.point.clone())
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

fn prepare(custody: &mut ContributionCustody, case: &Case) -> ReviewId {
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
    let mut custody = fixture_custody();
    let case = Case::new();
    let request = prepare(&mut custody, &case);
    assert!(custody.fixture_witness(request, &case.body).is_err());
    let request = prepare(&mut custody, &case);
    custody.approve(request).unwrap();
    let (key, signature) = custody.fixture_witness(request, &case.body).unwrap();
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
    assert!(custody.fixture_witness(request, &case.body).is_err());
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
    let mut custody = fixture_custody();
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
    assert!(custody.fixture_witness(request, &case.body).is_err());

    let stale = prepare(&mut custody, &case);
    let current = prepare(&mut custody, &case);
    assert_ne!(stale, current);
    assert!(custody.approve(stale).is_err());
    assert!(custody.approve(current).is_err());

    let request = prepare(&mut custody, &case);
    custody.approve(request).unwrap();
    let mut changed = case.body.clone();
    changed.push(0);
    assert!(custody.fixture_witness(request, &changed).is_err());
    assert!(custody.fixture_witness(request, &case.body).is_err());
}

#[test]
fn evidence_cannot_cross_sessions_or_be_reissued_for_changed_terms() {
    let mut custody = fixture_custody();
    let mut case = Case::new();
    let original = custody.begin().unwrap();
    let receipt = proof(
        &case.candidate(),
        original,
        &custody.point,
        &custody.manifest,
    );

    let mut replacement = fixture_custody();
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

#[test]
fn unprovisioned_native_build_and_changed_current_point_fail_closed() {
    let mut custody = fixture_custody();
    if option_env!("CASTALIA_MAINNET_MARSH_MANIFEST_SHA256").is_none()
        && option_env!("CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY").is_none()
    {
        assert!(ContributionCustody::open(vector_wallet(), custody.point.clone()).is_err());
    }
    let case = Case::new();
    let review = prepare(&mut custody, &case);
    custody.approve(review).unwrap();
    let changed = Point {
        block_hash: [0x94; 32],
        ..custody.point.clone()
    };
    assert!(custody.witness(review, &case.body, &changed).is_err());
    assert!(custody.fixture_witness(review, &case.body).is_err());
}

#[test]
fn trusted_review_displays_only_authenticated_terms_and_exact_funding() {
    let mut custody = fixture_custody();
    let case = Case::new();
    let challenge = custody.begin().unwrap();
    let forged = Signature::from_bytes(&[0; 64]);
    assert!(
        custody
            .prepare(challenge, case.candidate(), &forged)
            .is_err()
    );
    let id = prepare(&mut custody, &case);
    let review: Value = serde_json::from_str(custody.review(id).unwrap()).unwrap();
    assert_eq!(
        review["schema"],
        "castalia.mainnet-marsh-contribution-review.v1"
    );
    assert_eq!(review["reviewId"], hex::encode(id.evidence_sha256));
    assert_eq!(
        review["anchors"],
        serde_json::from_str::<Value>(&case.anchors).unwrap()
    );
    assert_eq!(
        review["terms"],
        serde_json::from_str::<Value>(&case.terms).unwrap()
    );
    assert_eq!(review["network"], json!(CardanoFundingNetworkV1::mainnet()));
    assert_eq!(review["point"], json!(custody.point));
    assert_eq!(review["fundingLovelace"], 100);
    assert_eq!(
        review["changeAddress"],
        custody
            .wallet
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .unwrap()
            .address()
    );
    let old = id;
    let id = prepare(&mut custody, &case);
    assert!(custody.review(old).is_err());
    custody.approve(id).unwrap();
    assert!(custody.review(id).is_err());
    let id = prepare(&mut custody, &case);
    custody.cancel();
    assert!(custody.review(id).is_err());
}

#[test]
fn rejects_fixture_pins_independently() {
    let valid_manifest = "89".repeat(32);
    let valid_key = "cd".repeat(32);
    assert!(production_pins(&"ab".repeat(32), &valid_key).is_err());
    assert!(production_pins(&valid_manifest, TEST_AUTHORITY).is_err());
    assert!(production_pins(&valid_manifest, &TEST_AUTHORITY.to_uppercase()).is_err());
}

#[test]
fn host_binds_explicit_consent_and_independent_point_to_the_signed_envelope() {
    let case = Case::new();
    let unsigned = [&[0x84][..], &case.body, &[0xa0, 0xf5, 0xf6]].concat();
    let mut custody = fixture_custody();
    let id = prepare(&mut custody, &case);
    let consent = custody.review(id).unwrap().to_owned();
    let point = custody.point.clone();
    let signed = custody
        .complete_host_review(id, Some(&consent), &unsigned, || Ok(point.clone()))
        .unwrap();
    assert_eq!(signed.len(), unsigned.len() + 106);
    assert_eq!(
        &signed[..case.body.len() + 1],
        &unsigned[..case.body.len() + 1]
    );
    let envelope = cardano_cbor::parse(&signed).unwrap();
    let [body, witnesses, valid, auxiliary] = envelope.array().unwrap() else {
        panic!("unexpected envelope")
    };
    assert_eq!(&signed[body.start..body.end], &case.body);
    assert_eq!(valid.value, cardano_cbor::Value::Bool(true));
    assert_eq!(auxiliary.value, cardano_cbor::Value::Null);
    let set = witnesses.required(0).unwrap();
    assert_eq!(&signed[set.start..set.start + 4], &[0xd9, 0x01, 0x02, 0x81]);
    let [witness] = set.set().unwrap() else {
        panic!("expected one witness")
    };
    let [key, signature] = witness.array().unwrap() else {
        panic!("invalid witness")
    };
    let key: [u8; 32] = key.bytes().unwrap().try_into().unwrap();
    let signature: [u8; 64] = signature.bytes().unwrap().try_into().unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(
            &body_digest_bytes(&case.body),
            &Signature::from_bytes(&signature),
        )
        .unwrap();
    assert!(
        custody
            .complete_host_review(id, Some(&consent), &unsigned, || Ok(point))
            .is_err()
    );
}

#[test]
fn host_consumes_denial_changed_review_envelope_and_stale_inputs() {
    let case = Case::new();
    let unsigned = [&[0x84][..], &case.body, &[0xa0, 0xf5, 0xf6]].concat();
    let mut custody = fixture_custody();
    let point = custody.point.clone();
    for failure in 0..5 {
        let id = prepare(&mut custody, &case);
        let consent = custody.review(id).unwrap().to_owned();
        let mut proposed = consent.clone();
        let mut candidate = unsigned.clone();
        if failure == 1 {
            proposed.push(' ');
        }
        if failure == 2 {
            *candidate.last_mut().unwrap() = 0xf5;
        }
        let response = (failure != 0).then_some(proposed.as_str());
        let result = custody.complete_host_review(id, response, &candidate, || {
            if failure == 3 {
                return Err(CborError("source no longer unspent"));
            }
            let mut current = point.clone();
            if failure == 4 {
                current.slot += 1;
            }
            Ok(current)
        });
        assert!(result.is_err(), "case {failure}");
        assert!(custody.review(id).is_err());
        assert!(
            custody
                .complete_host_review(id, Some(&consent), &unsigned, || Ok(point.clone()))
                .is_err()
        );
    }
}
