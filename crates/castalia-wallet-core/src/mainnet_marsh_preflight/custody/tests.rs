use super::*;
use crate::mainnet_marsh_preflight::tests::{KEY, vector_wallet};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

fn with_fixture(operation: &str, check: impl FnOnce(&OpenedWallet, Candidate<'_>)) {
    let wallet = vector_wallet();
    let fixture = serde_json::from_str::<serde_json::Value>(include_str!("fixtures.json")).unwrap();
    let case = &fixture[operation];
    let body = hex::decode(case["bodyCbor"].as_str().unwrap()).unwrap();
    let source = hex::decode(case["sourceCbor"].as_str().unwrap()).unwrap();
    let source_body = hex::decode(case["sourceBodyCbor"].as_str().unwrap()).unwrap();
    let anchors = case["anchors"].to_string();
    let terms = case["terms"].to_string();
    assert_eq!(case["anchors"]["expectedSigner"], KEY);
    check(
        &wallet,
        Candidate {
            body: &body,
            source: &source,
            source_body: &source_body,
            anchors: &anchors,
            terms: &terms,
        },
    );
}

fn session(wallet: &OpenedWallet) -> MarshCustody {
    MarshCustody::fixture(
        wallet,
        Point {
            block_hash: [0x93; 32],
            slot: 99,
        },
    )
    .unwrap()
}

fn proof(session: &MarshCustody, challenge: Challenge, candidate: &Candidate<'_>) -> [u8; 64] {
    let key = SigningKey::from_bytes(
        &hex::decode(super::super::contribution_custody::TEST_ROOT)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    key.sign(&session.evidence_statement(challenge, candidate).unwrap())
        .to_bytes()
}

#[test]
fn exact_fixture_reviews_are_single_use() {
    for operation in ["create", "withdraw", "contribute"] {
        with_fixture(operation, |wallet, candidate| {
            let mut custody = session(wallet);
            let challenge = custody.begin().unwrap();
            let signature = proof(&custody, challenge, &candidate);
            let (id, review) = custody
                .prepare(wallet, challenge, candidate, &signature)
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&review).unwrap()["operation"],
                operation
            );
            custody.approve(id).unwrap();
            let point = custody.point.clone();
            let (key, bytes) = custody.witness(wallet, id, candidate.body, &point).unwrap();
            VerifyingKey::from_bytes(&key)
                .unwrap()
                .verify_strict(
                    &body_digest_bytes(candidate.body),
                    &Signature::from_bytes(&bytes),
                )
                .unwrap();
            assert!(custody.witness(wallet, id, candidate.body, &point).is_err());
            let mut restored = session(&vector_wallet());
            restored.begin().unwrap();
            assert!(
                restored
                    .prepare(wallet, challenge, candidate, &signature)
                    .is_err()
            );
        });
    }
}

#[test]
fn refuses_changed_terms_envelope_and_point() {
    with_fixture("withdraw", |wallet, candidate| {
        let mut custody = session(wallet);
        let mut terms = serde_json::from_str::<serde_json::Value>(candidate.terms).unwrap();
        terms["kettleLovelace"] = json!(1);
        let altered = terms.to_string();
        let wrong = Candidate {
            terms: &altered,
            ..candidate
        };
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &wrong);
        assert!(
            custody
                .prepare(wallet, challenge, wrong, &signature)
                .is_err()
        );
        let mut source = candidate.source.to_vec();
        *source.last_mut().unwrap() = 0xf5;
        let wrong = Candidate {
            source: &source,
            ..candidate
        };
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &wrong);
        assert!(
            custody
                .prepare(wallet, challenge, wrong, &signature)
                .is_err()
        );
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &candidate);
        let (id, _) = custody
            .prepare(wallet, challenge, candidate, &signature)
            .unwrap();
        custody.approve(id).unwrap();
        let mut point = custody.point.clone();
        point.slot += 1;
        assert!(custody.witness(wallet, id, candidate.body, &point).is_err());
        assert!(
            custody
                .witness(wallet, id, candidate.body, &custody.point.clone())
                .is_err()
        );
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &candidate);
        let (id, _) = custody
            .prepare(wallet, challenge, candidate, &signature)
            .unwrap();
        custody.cancel();
        assert!(custody.approve(id).is_err());
    });
}

#[test]
fn fixture_authority_cannot_override_ledger_checks() {
    with_fixture("withdraw", |wallet, candidate| {
        let mut custody = session(wallet);
        for (field, value) in [
            ("priorCarry", json!(1)),
            ("fee", json!(1)),
            ("purpose", json!("other")),
            ("beneficiarySupport", json!(1)),
            ("kettleSupport", json!(1)),
            ("protectedLovelace", json!(0)),
            ("markerHex", json!("00")),
            ("scriptDataHash", json!("00")),
            ("expirySlot", json!(100)),
        ] {
            let mut terms: serde_json::Value = serde_json::from_str(candidate.terms).unwrap();
            terms[field] = value;
            let raw = terms.to_string();
            let altered = Candidate {
                terms: &raw,
                ..candidate
            };
            let challenge = custody.begin().unwrap();
            let signature = proof(&custody, challenge, &altered);
            assert!(
                custody
                    .prepare(wallet, challenge, altered, &signature)
                    .is_err(),
                "{field}"
            );
        }
        for role in 0..4 {
            let mut terms: serde_json::Value = serde_json::from_str(candidate.terms).unwrap();
            terms["resolvedInputs"][role]["outputCbor"] = json!("a0");
            let raw = terms.to_string();
            let altered = Candidate {
                terms: &raw,
                ..candidate
            };
            let challenge = custody.begin().unwrap();
            let signature = proof(&custody, challenge, &altered);
            assert!(
                custody
                    .prepare(wallet, challenge, altered, &signature)
                    .is_err()
            );
        }
        let mut changed = candidate.body.to_vec();
        let network = cardano_cbor::parse(&changed)
            .unwrap()
            .required(15)
            .unwrap()
            .start;
        changed[network] = 0;
        let mut source = candidate.source.to_vec();
        source[network + 1] = 0;
        let mut anchors: serde_json::Value = serde_json::from_str(candidate.anchors).unwrap();
        anchors["bodyHash"] = json!(body_digest(&changed));
        let raw = anchors.to_string();
        let altered = Candidate {
            body: &changed,
            source: &source,
            anchors: &raw,
            ..candidate
        };
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &altered);
        assert!(
            custody
                .prepare(wallet, challenge, altered, &signature)
                .is_err()
        );
    });
}

#[test]
fn refuses_replay_recovery_and_invalid_consent() {
    with_fixture("create", |wallet, candidate| {
        let mut custody = session(wallet);
        let challenge = custody.begin().unwrap();
        let signature = proof(&custody, challenge, &candidate);
        let (id, _) = custody
            .prepare(wallet, challenge, candidate, &signature)
            .unwrap();
        let point = custody.point.clone();
        assert!(custody.witness(wallet, id, candidate.body, &point).is_err());
        assert!(custody.approve(id).is_err());
        let fresh = custody.begin().unwrap();
        assert!(
            custody
                .prepare(wallet, fresh, candidate, &signature)
                .is_err()
        );
        let fresh = custody.begin().unwrap();
        let signature = proof(&custody, fresh, &candidate);
        let (id, _) = custody
            .prepare(wallet, fresh, candidate, &signature)
            .unwrap();
        custody.approve(id).unwrap();
        let mut changed = candidate.body.to_vec();
        changed.push(0);
        assert!(custody.witness(wallet, id, &changed, &point).is_err());
        assert!(custody.witness(wallet, id, candidate.body, &point).is_err());
        custody.point.slot = 101;
        let fresh = custody.begin().unwrap();
        let signature = proof(&custody, fresh, &candidate);
        assert!(
            custody
                .prepare(wallet, fresh, candidate, &signature)
                .is_err()
        );
    });
}

#[test]
fn default_build_cannot_open_fixture_authority() {
    if option_env!("CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY") != Some(FIXTURE_AUTHORITY) {
        let wallet = vector_wallet();
        assert!(
            MarshCustody::open(
                &wallet,
                Point {
                    block_hash: [0x93; 32],
                    slot: 99
                }
            )
            .is_err()
        );
    }
}
