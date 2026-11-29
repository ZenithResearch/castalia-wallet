use castalia_wallet_core::{
    access_request::PreparedAccessRequest, create_wallet, read_access::IssuerPin,
};
use serde_json::{Value, json};
fn fixture() -> (castalia_wallet_core::OpenedWallet, IssuerPin, Value) {
    let (wallet, _) = create_wallet("disposable native request passphrase", 1).unwrap();
    let pin = IssuerPin {
        issuer: "test-issuer".into(),
        receiver: "https://graph.example.test".into(),
        key_id: "test-key".into(),
        public_key: "22".repeat(32),
        audience: "devgraph".into(),
    };
    let c = json!({"schema":"castalia.access-request-challenge.v1","challenge_id":"aa".repeat(16),"nonce":"A".repeat(43),"issuer":pin.issuer,"receiver":pin.receiver,"subject_public_key":wallet.public_key_hex(),"installation_id":"bb".repeat(16),"operation":"access.request","issued_at":100,"expires_at":220,"details":{"request":{"request_id":"cc".repeat(16),"intent":null}}});
    (wallet, pin, c)
}
#[test]
fn native_request_uses_the_shared_transcript_without_a_browser_caller() {
    let (wallet, pin, c) = fixture();
    let prepared = PreparedAccessRequest::prepare_native(
        &c.to_string(),
        &wallet.public_key_hex(),
        &"bb".repeat(16),
        &pin,
        100,
    )
    .unwrap();
    assert_eq!(prepared.summary()["details"], c["details"]);
    assert_eq!(prepared.approve(&wallet, 101).unwrap()["challenge"], c);
}
#[test]
fn native_request_rejects_operator_actions_and_changed_identity_origin_or_time() {
    let (wallet, pin, c) = fixture();
    for (field, value) in [
        ("operation", json!("access.decide")),
        ("operation", json!("access.inbox")),
        ("operation", json!("access.review")),
        ("receiver", json!("https://other.example.test")),
        ("issuer", json!("other")),
        ("subject_public_key", json!("33".repeat(32))),
        ("installation_id", json!("dd".repeat(16))),
        ("expires_at", json!(221)),
        ("details", json!({"n":1.5})),
    ] {
        let mut changed = c.clone();
        changed[field] = value;
        assert!(
            PreparedAccessRequest::prepare_native(
                &changed.to_string(),
                &wallet.public_key_hex(),
                &"bb".repeat(16),
                &pin,
                100
            )
            .is_err(),
            "{field}"
        );
    }
    let mut status = c.clone();
    status["operation"] = json!("access.status");
    let prepared = PreparedAccessRequest::prepare_native(
        &status.to_string(),
        &wallet.public_key_hex(),
        &"bb".repeat(16),
        &pin,
        100,
    )
    .unwrap();
    assert!(prepared.approve(&wallet, 220).is_err());
}

#[test]
fn operator_multi_root_consent_has_a_separate_bounded_budget() {
    use castalia_wallet_core::access_request::MAX_OPERATOR_CHALLENGE_BYTES;
    let (wallet, pin, mut challenge) = fixture();
    let paths: Vec<Value> = (0..16).map(|i| json!({
        "schema":"devgraph.resource-path.v1",
        "path":[format!("Arena/area-{i:02}"), format!("Initiative/initiative-{i:02}"), format!("Project/project-{i:02}")]
    })).collect();
    let grants: Vec<Value> = (0..12)
        .map(|i| json!({"operation":format!("test.operation.{i}"),"resource_paths":paths}))
        .collect();
    challenge["operation"] = json!("access.review");
    challenge["details"] = json!({"action":{"selection":{"grants":grants}}});
    let raw = challenge.to_string();
    assert!(raw.len() > 16_384);
    let prepared = PreparedAccessRequest::prepare_native_operator(
        &raw,
        &wallet.public_key_hex(),
        &"bb".repeat(16),
        &pin,
        100,
    )
    .unwrap();
    assert_eq!(
        prepared.approve(&wallet, 101).unwrap()["challenge"],
        challenge
    );
    // Member requests do not inherit the larger operator allowance.
    challenge["operation"] = json!("access.request");
    assert!(
        PreparedAccessRequest::prepare_native(
            &challenge.to_string(),
            &wallet.public_key_hex(),
            &"bb".repeat(16),
            &pin,
            100
        )
        .is_err()
    );
    challenge["operation"] = json!("access.review");
    challenge["details"] = json!({"payload":"x".repeat(MAX_OPERATOR_CHALLENGE_BYTES)});
    assert!(
        PreparedAccessRequest::prepare_native_operator(
            &challenge.to_string(),
            &wallet.public_key_hex(),
            &"bb".repeat(16),
            &pin,
            100
        )
        .is_err()
    );
}

#[test]
fn only_operator_original_result_recovery_gets_the_operator_budget() {
    use castalia_wallet_core::access_request::{
        MAX_MEMBER_CHALLENGE_BYTES, MAX_OPERATOR_CHALLENGE_BYTES,
    };
    let (wallet, pin, mut challenge) = fixture();
    let owner = wallet.public_key_hex();
    let installation = "bb".repeat(16);
    let original_id = "cc".repeat(16);
    challenge["operation"] = json!("access.status");
    challenge["details"] = json!({
        "action":{"action_id":"dd".repeat(16),"original_action_id":original_id},
        "original_action":{"action_id":original_id,"request":"a".repeat(MAX_MEMBER_CHALLENGE_BYTES)},
        "policy_revision":1,
        "policy_digest_sha256":"ee".repeat(32)
    });
    let raw = challenge.to_string();
    assert!(raw.len() > MAX_MEMBER_CHALLENGE_BYTES);
    assert!(PreparedAccessRequest::prepare_native(&raw, &owner, &installation, &pin, 100).is_err());

    let at_limit = format!(
        "{raw}{}",
        " ".repeat(MAX_OPERATOR_CHALLENGE_BYTES - raw.len())
    );
    let prepare = |raw: &str| {
        PreparedAccessRequest::prepare_native_operator(raw, &owner, &installation, &pin, 100)
    };
    assert_eq!(
        prepare(&raw).unwrap().approve(&wallet, 101).unwrap()["challenge"],
        challenge
    );
    assert!(prepare(&at_limit).is_ok());
    assert!(prepare(&(at_limit + " ")).is_err());
    let duplicate = raw.replacen(r#""details":{"#, r#""details":{"policy_revision":1,"#, 1);
    assert!(prepare(&duplicate).is_err());

    challenge["details"]["action"]["original_action_id"] = json!("ff".repeat(16));
    assert!(prepare(&challenge.to_string()).is_err());
    challenge["details"] = json!({"request":"x".repeat(MAX_MEMBER_CHALLENGE_BYTES)});
    assert!(prepare(&challenge.to_string()).is_err());
}
