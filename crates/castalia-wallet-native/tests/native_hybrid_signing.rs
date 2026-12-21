#![cfg(not(target_arch = "wasm32"))]

use castalia_wallet_native::{
    castalia_hybrid_signing_draft_session_new, castalia_result_copy, castalia_result_free,
    castalia_result_length, castalia_session_free, castalia_session_invoke, castalia_session_new,
};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTEXT: &str = "example/application-record/draft-1";
const OTHER_CONTEXT: &str = "example/another-record/draft-1";
const PASSWORD: &str = "disposable native wallet password";
const TRANSCRIPT: &str = "ZXhhbXBsZS9hcHBsaWNhdGlvbi1yZWNvcmQvZHJhZnQtMQBib2R5";

struct Session(u64);

impl Drop for Session {
    fn drop(&mut self) {
        castalia_session_free(self.0);
    }
}

impl Session {
    fn with_contexts(contexts: Value) -> Self {
        let encoded = contexts.to_string();
        let handle =
            unsafe { castalia_hybrid_signing_draft_session_new(encoded.as_ptr(), encoded.len()) };
        Self(handle)
    }

    fn raw(&self, input: &str) -> Value {
        let result = unsafe { castalia_session_invoke(self.0, input.as_ptr(), input.len()) };
        assert_ne!(result, 0);
        let mut out = vec![0; castalia_result_length(result)];
        assert_eq!(
            unsafe { castalia_result_copy(result, out.as_mut_ptr(), out.len()) },
            out.len()
        );
        castalia_result_free(result);
        serde_json::from_slice(&out).unwrap()
    }

    fn call(&self, input: Value) -> Value {
        self.raw(&input.to_string())
    }

    fn ok(&self, input: Value) -> Value {
        let reply = self.call(input);
        assert_eq!(
            reply["ok"], true,
            "unexpected Wallet error: {}",
            reply["error"]
        );
        reply["value"].clone()
    }

    fn restore(&self, file: &str, password: &str) -> Value {
        let preview = self.ok(json!({
            "operation": "prepare_restore", "file":file, "file_password":password,
            "password":PASSWORD, "expected_revision":0,
        }));
        let candidate = self.ok(json!({
            "operation":"commit_candidate", "token":preview["token"], "expected_revision":0
        }));
        let checked = self.ok(json!({
            "operation":"confirm_commit", "token":preview["token"], "snapshot":candidate["snapshot"]
        }));
        assert_eq!(checked["backup_eligible"], true);
        self.ok(json!({"operation":"identity"}))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn prepared(owner: &Value, expires_at: u64) -> Value {
    json!({
        "operation":"prepare_hybrid_signing_draft", "context":CONTEXT, "transcript":TRANSCRIPT,
        "owner_public_key":owner["ownerPublicKey"],
        "owner_ml_dsa_commitment":owner["mlDsa65PublicKeyCommitment"],
        "expires_at":expires_at,
    })
}

fn approval(review: &Value) -> Value {
    json!({"operation":"approve_hybrid_signing_draft","token":review["token"],
           "reviewed_sha256":review["reviewedSha256"]})
}

#[test]
fn draft_constructor_accepts_only_a_valid_trusted_context_list() {
    for policy in [
        json!([]),
        json!([CONTEXT, CONTEXT]),
        json!([42]),
        json!(["dregg-hybrid-turn-v1"]),
        json!(["castalia/zenith-membership-join/v3"]),
        json!(["castalia/access-request-approval/v1"]),
        json!(["example//draft-1"]),
        json!(["Example/record/draft-1"]),
        json!(["example/record/draft-1\0"]),
        json!(["example/draft-1"]),
        json!([format!("example/{}/draft-1", "a".repeat(245))]),
        json!(
            (0..17)
                .map(|i| format!("example/record-{i}/draft-1"))
                .collect::<Vec<_>>()
        ),
    ] {
        assert_eq!(Session::with_contexts(policy).0, 0);
    }
    assert_ne!(Session::with_contexts(json!([CONTEXT, OTHER_CONTEXT])).0, 0);
}

#[test]
fn native_session_binds_approval_to_context_owner_and_lifecycle() {
    let session = Session::with_contexts(json!([CONTEXT]));
    let other_session = Session::with_contexts(json!([CONTEXT]));
    let (_, recovery) = castalia_wallet_core::create_wallet(PASSWORD, 1).unwrap();
    let owner = session.restore(&recovery, PASSWORD);
    let other_owner = other_session.restore(&recovery, PASSWORD);
    assert_eq!(owner, other_owner);
    let request = prepared(&owner, now() + 120);
    let regular = Session(castalia_session_new());
    assert_eq!(regular.restore(&recovery, PASSWORD), owner);
    assert_eq!(
        regular.call(request.clone())["error"],
        "hybrid_signing_unavailable"
    );
    let mut injected = request.clone();
    injected["contexts"] = json!([CONTEXT]);
    assert_eq!(session.call(injected)["ok"], false);
    for field in ["owner_public_key", "owner_ml_dsa_commitment"] {
        let mut changed = request.clone();
        changed[field] = json!("0".repeat(64));
        assert_eq!(session.call(changed)["ok"], false);
    }
    for expiry in [now(), now() + 600] {
        assert_eq!(session.call(prepared(&owner, expiry))["ok"], false);
    }
    let mut unapproved = request.clone();
    unapproved["context"] = json!(OTHER_CONTEXT);
    assert_eq!(session.call(unapproved)["ok"], false);
    let mut wrong_owner = request.clone();
    wrong_owner["owner_ml_dsa_commitment"] = json!("0".repeat(64));

    let old = session.ok(request.clone());
    let active = session.ok(request.clone());
    assert_eq!(active["ownerPublicKey"], owner["ownerPublicKey"]);
    assert_eq!(active["context"], CONTEXT);
    let old_cancel =
        session.ok(json!({"operation":"cancel_hybrid_signing_draft","token":old["token"]}));
    assert_eq!(old_cancel["cancelled"], false);
    assert_eq!(session.call(approval(&old))["ok"], false);
    assert_eq!(other_session.call(approval(&active))["ok"], false);
    session.ok(json!({"operation":"identity"}));
    let proof = session.ok(approval(&active));
    assert_eq!(proof["ed25519Signature"].as_str().unwrap().len(), 88);
    assert_eq!(proof["mlDsa65Signature"].as_str().unwrap().len(), 4412);
    assert_eq!(proof["mlDsa65PublicKey"].as_str().unwrap().len(), 2604);
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    let mut replacement = approval(&active);
    replacement["transcript"] = json!(TRANSCRIPT);
    assert_eq!(session.call(replacement)["ok"], false);
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    let mut changed = approval(&active);
    changed["reviewed_sha256"] = json!("0".repeat(64));
    assert_eq!(session.call(changed)["ok"], false);
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    assert_eq!(
        session.ok(json!({"operation":"cancel_hybrid_signing_draft","token":active["token"]}))["cancelled"],
        true
    );
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    assert_eq!(session.call(wrong_owner)["ok"], false);
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    assert_eq!(session.raw("{bad")["ok"], false);
    assert_eq!(session.call(approval(&active))["ok"], false);

    let active = session.ok(request.clone());
    let invalid = [0xffu8];
    assert_eq!(
        unsafe { castalia_session_invoke(session.0, invalid.as_ptr(), invalid.len()) },
        0
    );
    assert_eq!(session.call(approval(&active))["ok"], false);

    // Two callers racing on the same review may receive only one approval.
    let raced = session.ok(request.clone());
    let gate = std::sync::Barrier::new(2);
    let winners = std::thread::scope(|scope| {
        let attempt = || {
            gate.wait();
            session.call(approval(&raced))["ok"] == true
        };
        let a = scope.spawn(attempt);
        let b = scope.spawn(attempt);
        usize::from(a.join().unwrap()) + usize::from(b.join().unwrap())
    });
    assert_eq!(winners, 1);
    assert_eq!(session.call(approval(&raced))["ok"], false);

    let expires_at = now() + 2;
    let expired = session.ok(prepared(&owner, expires_at));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(session.call(approval(&expired))["ok"], false);

    let active = session.ok(request.clone());
    session.ok(json!({"operation":"lock"}));
    assert_eq!(session.call(approval(&active))["ok"], false);
    assert_eq!(session.call(request)["ok"], false);
}

#[test]
#[ignore = "requires Node and the WASM generated by npm test"]
fn native_and_wasm_share_the_published_identity_and_castaway_files() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let vector: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/castalia-wallet-custody-v1.vector.json"
    ))
    .unwrap();
    let session = Session::with_contexts(json!([CONTEXT]));
    let identity = session.restore(
        &vector["container"].to_string(),
        vector["inputs"]["passphraseUnicode"].as_str().unwrap(),
    );
    let export = session.ok(json!({"operation":"export_wallet_data","exported_at":2}));
    let mut child = Command::new("node")
        .arg("tests/wasm-roundtrip.mjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            json!({"identity":identity,"file":export["file"]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let web: Value = serde_json::from_slice(&output.stdout).unwrap();
    for request in [
        json!({"operation":"prepare_data","file":web["current"]}),
        json!({"operation":"prepare_data","file":web["legacy"],"password":"test data password"}),
    ] {
        let preview = session.ok(request);
        assert_eq!(
            preview["profile"]["subject"]["fields"]["displayName"]["value"],
            "WASM fixture"
        );
        let candidate=session.ok(json!({"operation":"commit_candidate","token":preview["token"],"expected_revision":preview["expected_revision"]}));
        session.ok(json!({"operation":"confirm_commit","token":preview["token"],"snapshot":candidate["snapshot"]}));
        assert_eq!(session.ok(json!({"operation":"identity"})), identity);
    }
}
