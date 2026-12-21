#![cfg(not(target_arch = "wasm32"))]

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use castalia_wallet_core::recovery_session::RecoverySession;
use ed25519_dalek::{Signature, VerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const CONTEXT: &str = "example/record/draft-1";
const OTHER: &str = "example/different-record/draft-1";

fn call(session: &mut RecoverySession, request: Value) -> Value {
    session.invoke(&request.to_string()).unwrap()
}

#[test]
fn only_the_eligible_owners_reviewed_application_bytes_are_signed() {
    let mut session = RecoverySession::new_with_hybrid_signing_draft(vec![CONTEXT.into()]).unwrap();
    let (wallet, file) = castalia_wallet_core::create_wallet("test password", 1).unwrap();
    let prepare = |transcript: &[u8]| {
        json!({
            "operation":"prepare_hybrid_signing_draft","context":CONTEXT,
            "owner_public_key":wallet.public_key_hex(),
            "owner_ml_dsa_commitment":wallet.ml_dsa_public_key_commitment_hex(),
            "transcript":STANDARD.encode(transcript),
            "expires_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+120,
        })
    };
    let bytes = [CONTEXT.as_bytes(), b"\0reviewed record"].concat();
    let preview = call(
        &mut session,
        json!({"operation":"prepare_existing","file":file.as_str(),
        "password":"test password","legacy_confirmed":false,"expected_revision":0}),
    );
    let commit = |session: &mut RecoverySession, review: Value| {
        let candidate = call(
            session,
            json!({"operation":"commit_candidate","token":review["token"],
            "expected_revision":review["expected_revision"]}),
        );
        call(
            session,
            json!({"operation":"confirm_commit","token":review["token"],"snapshot":candidate["snapshot"]}),
        );
    };
    commit(&mut session, preview);
    assert_eq!(
        session.invoke(&prepare(&bytes).to_string()),
        Err("backup_verification_required")
    );
    let backup = call(
        &mut session,
        json!({"operation":"verify_backup","file":file.as_str(),"password":"test password"}),
    );
    commit(&mut session, backup);
    for invalid in [
        vec![0; 32],
        [CONTEXT.as_bytes(), &vec![0; 32 - CONTEXT.len()]].concat(),
        [OTHER.as_bytes(), b"\0record"].concat(),
        [CONTEXT.as_bytes(), b"\0"].concat(),
        [CONTEXT.as_bytes(), b"record"].concat(),
        [bytes.as_slice(), &vec![0; 1_048_576]].concat(),
    ] {
        assert!(session.invoke(&prepare(&invalid).to_string()).is_err());
    }
    let mut unapproved = prepare(&[OTHER.as_bytes(), b"\0valid record"].concat());
    unapproved["context"] = json!(OTHER);
    assert!(session.invoke(&unapproved.to_string()).is_err());
    let review = call(&mut session, prepare(&bytes));
    let digest = hex::encode(Sha256::digest(&bytes));
    assert_eq!(review["reviewedSha256"], digest);
    assert!(review.get("ed25519Signature").is_none());
    assert!(review.get("mlDsa65Signature").is_none());
    let result = call(
        &mut session,
        json!({"operation":"approve_hybrid_signing_draft",
        "token":review["token"],"reviewed_sha256":digest}),
    );
    let decode = |key: &str| STANDARD.decode(result[key].as_str().unwrap()).unwrap();
    let ed = VerifyingKey::from_bytes(
        &hex::decode(wallet.public_key_hex())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let sig = Signature::from_slice(&decode("ed25519Signature")).unwrap();
    let ml = URL_SAFE_NO_PAD
        .decode(wallet.ml_dsa_public_key_base64url())
        .unwrap();
    assert_eq!(decode("mlDsa65PublicKey"), ml);
    let key = ml_dsa_65::PublicKey::try_from_bytes(ml.try_into().unwrap()).unwrap();
    let pq = decode("mlDsa65Signature").try_into().unwrap();
    assert!(ed.verify_strict(&bytes, &sig).is_ok());
    assert!(key.verify(&bytes, &pq, CONTEXT.as_bytes()));
    assert!(!key.verify(&bytes, &pq, b"dregg-hybrid-turn-v1"));
    let tampered = [bytes.as_slice(), b"!"].concat();
    assert!(ed.verify_strict(&tampered, &sig).is_err());
    assert!(!key.verify(&tampered, &pq, CONTEXT.as_bytes()));
}
