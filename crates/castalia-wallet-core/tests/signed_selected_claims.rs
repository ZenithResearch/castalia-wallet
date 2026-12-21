use castalia_wallet_core::{create_wallet, portable, verify_signed_selected_claims};
use serde_json::{Value, json};

#[test]
fn signs_only_approved_selected_claims_and_rejects_changes() {
    let (wallet, _) = create_wallet("disposable selected claims passphrase", 1).unwrap();
    let mut identity =
        portable::empty_contents(&wallet, 1).unwrap()["sections"]["identity"].clone();
    identity["subject"]["roles"] = json!([
        {"role": "Human", "disclosure": "selected"},
        {"role": "Being", "disclosure": "private"}
    ]);
    let profile = wallet.seal_identity_section(&identity.to_string()).unwrap();
    let claims = json!({ "fields": {}, "roles": ["Human"], "affiliations": [], "journals": [] });
    let envelope = wallet
        .sign_selected_claims(profile.as_bytes(), &claims.to_string(), 2)
        .unwrap();
    let verified = verify_signed_selected_claims(&envelope).unwrap();
    assert_eq!(verified["claims"], claims);
    assert_eq!(verified["assurance"], "self-asserted");
    assert_eq!(verified["subject"]["memberKey"], wallet.public_key_hex());

    let mut expanded = claims;
    expanded["roles"] = json!(["Human", "Being"]);
    assert!(
        wallet
            .sign_selected_claims(profile.as_bytes(), &expanded.to_string(), 2)
            .is_err()
    );

    let signed: Value = serde_json::from_str(&envelope).unwrap();
    for (field, changed) in [("createdAt", json!(3)), ("claims", expanded)] {
        let mut tampered = signed.clone();
        tampered[field] = changed;
        assert!(verify_signed_selected_claims(&tampered.to_string()).is_err());
    }
    let mut wrong_key = signed.clone();
    wrong_key["subject"]["memberKey"] = json!("11".repeat(32));
    assert!(verify_signed_selected_claims(&wrong_key.to_string()).is_err());
    for field in ["ed25519", "mlDsa65"] {
        let mut missing = signed.clone();
        missing["signatures"].as_object_mut().unwrap().remove(field);
        assert!(verify_signed_selected_claims(&missing.to_string()).is_err());
    }
    assert!(
        verify_signed_selected_claims(&envelope.replacen(
            "\"version\":1",
            "\"version\":1,\"version\":1",
            1
        ))
        .is_err()
    );
}
