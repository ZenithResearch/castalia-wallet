//! Outer SignedTurn fixture, emberian/dregg@83908efd5970337cf33cb9bbc33970d1c408fad0.
//! Never submit this public identity. No action, enrollment or network is implied.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use castalia_wallet_core::{import_wallet, recovery_session::RecoverySession};
use ed25519_dalek::{Signature, VerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VECTOR: &str = include_str!("../../../docs/contracts/castalia-wallet-custody-v1.vector.json");
const CONTEXT: &[u8] = b"dregg-hybrid-turn-v1";

fn call(session: &mut RecoverySession, request: Value) -> Value {
    session.invoke(&request.to_string()).unwrap()
}

// Only this empty CallForest fixture. No serialized turn or caller-supplied hash.
fn empty_turn(ed: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(ed);
    material[32..].copy_from_slice(blake3::hash(b"default").as_bytes());
    let agent = blake3::derive_key("dregg-cell-id-v1", &material);
    assert_eq!(
        hex::encode(agent),
        "b7de6c535831199e343dd469b1533909968655ffe02b215fef81d22684bc69fd"
    );
    // turn/src/turn.rs::hash_with_forest, not the postcard envelope.
    let mut h = blake3::Hasher::new();
    h.update(b"dregg-turn-v3:");
    h.update(&agent);
    h.update(&nonce.to_le_bytes());
    h.update(&[0; 32]); // forest.rs::compute_hash on zero roots
    h.update(&0u64.to_le_bytes()); // fee
    h.update(&[0, 1]); // no memo, valid_until present
    h.update(&1800i64.to_le_bytes());
    h.update(&0u64.to_le_bytes()); // dependencies
    h.update(&[0; 4]); // no previous receipt, execution proof, cell or new commitment
    h.update(&0u64.to_le_bytes()); // sovereign witnesses
    h.update(&[0]); // no custom proofs. Empty binding extensions add no tag.
    *h.finalize().as_bytes()
}

#[test]
fn custody_v1_matches_pinned_dregg_turn_and_reopened_native_identity() {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let file = vector["container"].to_string();
    let password = vector["inputs"]["passphraseUnicode"].as_str().unwrap();
    let wallet = import_wallet(file.as_bytes(), password).unwrap();
    let mut session = RecoverySession::new();
    assert!(session.invoke(r#"{"operation":"identity"}"#).is_err());
    let review = call(
        &mut session,
        json!({"operation":"prepare_restore","file":file,
        "file_password":password,"password":"local test password","expected_revision":0}),
    );
    let candidate = call(
        &mut session,
        json!({"operation":"commit_candidate","token":review["token"],"expected_revision":0}),
    );
    call(
        &mut session,
        json!({"operation":"confirm_commit","token":review["token"],"snapshot":candidate["snapshot"]}),
    );
    let identity = call(&mut session, json!({"operation":"identity"}));
    assert_eq!(
        identity,
        json!({"ownerPublicKey":wallet.public_key_hex(),
        "mlDsa65PublicKey":wallet.ml_dsa_public_key_base64url(),
        "mlDsa65PublicKeyCommitment":wallet.ml_dsa_public_key_commitment_hex()})
    );
    call(&mut session, json!({"operation":"lock"}));
    call(
        &mut session,
        json!({"operation":"unlock","snapshot":candidate["snapshot"],"password":"local test password"}),
    );
    assert_eq!(
        call(&mut session, json!({"operation":"identity"})),
        identity
    );
    let ed: [u8; 32] = hex::decode(wallet.public_key_hex())
        .unwrap()
        .try_into()
        .unwrap();
    let ml = URL_SAFE_NO_PAD
        .decode(wallet.ml_dsa_public_key_base64url())
        .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&ml)),
        "6f0eeb592fcf46bbe03ff080ed9b7db54bc6c2aed9358323873a12bfda6c796a"
    );
    assert_eq!(
        wallet.ml_dsa_public_key_commitment_hex(),
        "fb7849e1a44db83bd340be038749f713e3880aafa8f54777ff721785b1931395"
    );
    assert_eq!(
        hex::encode(wallet.dregg_hybrid_id_commitment()),
        "ca88210f4df21b47d5160a594bc524feaa4c6a32c40e13dddee3885c8440819f"
    );
    let message = empty_turn(&ed, 0);
    assert_eq!(
        hex::encode(message),
        "1ae001b17146f511069d887a18492399c2d83754a68965b7c2f054b12f2b9e67"
    );
    let classical = wallet.sign(&message).unwrap();
    let pq = wallet.sign_dregg_pq(&message).unwrap();
    assert_eq!(
        hex::encode(classical),
        "8094408cb3bfe899321800384ab0a6db35a1a6942eaba2fb24b1cd0b83ca0bbc3c3654909c4c3c42914fc5515e2daf95f3e002c5ffe5a149fd8fa98127c4690c"
    );
    assert_eq!(
        hex::encode(Sha256::digest(&pq)),
        "a005fad065bde8f14e76ac1cda3f6433ef3eaa18c3b8605372f0526e6958e547"
    );
    let ed_key = VerifyingKey::from_bytes(&ed).unwrap();
    let ml_key = ml_dsa_65::PublicKey::try_from_bytes(ml.try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&classical);
    let pq: [u8; ml_dsa_65::SIG_LEN] = pq.try_into().unwrap();
    assert!(ed_key.verify_strict(&message, &sig).is_ok());
    assert!(ml_key.verify(&message, &pq, CONTEXT));
    assert!(!ml_key.verify(&message, &pq, b"dregg-hybrid-qc-v1"));
    for wrong in [
        empty_turn(&ed, 1).to_vec(),
        [CONTEXT, b"\0", &message].concat(),
        hex::encode(message).into_bytes(),
    ] {
        assert!(ed_key.verify_strict(&wrong, &sig).is_err());
        assert!(!ml_key.verify(&wrong, &pq, CONTEXT));
    }
}
