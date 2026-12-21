//! Independent offline transcript checks against two actual wasm-bindgen builds.
//! No keys leave the WASM custody instances. Only public test requests cross stdout.
use ed25519_dalek::{Signature, VerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{env, fs, process::Command};

fn bytes<const N: usize>(s: &Value) -> [u8; N] {
    hex::decode(s.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn derive(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    blake3::derive_key(domain, &parts.concat())
}

fn pair(ed: &[u8; 32], pq: &[u8; 1952]) -> [u8; 32] {
    derive("dregg-hybrid-id-v1", &[ed, &1952u32.to_le_bytes(), pq])
}

struct Owner(VerifyingKey, ml_dsa_65::PublicKey);
impl Owner {
    fn verify(&self, approval: &Value, msg: &[u8], ctx: &[u8], other: &[u8], changed: &[u8]) {
        let ed = Signature::from_bytes(&bytes(&approval["ed"]));
        let pq = bytes(&approval["pq"]);
        assert!(self.0.verify_strict(msg, &ed).is_ok());
        assert!(self.1.verify(msg, &pq, ctx));
        assert!(!self.1.verify(msg, &pq, other));
        let wrong_domain = [other, &msg[ctx.len()..]].concat();
        for invalid in [changed, wrong_domain.as_slice()] {
            assert!(self.0.verify_strict(invalid, &ed).is_err());
            assert!(!self.1.verify(invalid, &pq, ctx));
        }
    }
}

fn check_join(v: &Value, pins: &Value) -> Owner {
    let durable = v["durable"].as_bool().unwrap();
    let n = v["nonce"].as_u64().unwrap();
    let trial = b"castalia/direct-join-test/trial-2".as_slice();
    let new = b"castalia/direct-join/durable-1".as_slice();
    let (ctx, other, version, domain) = if durable {
        (new, trial, "m1", "castalia-direct-approval-durable-v1")
    } else {
        (trial, new, "t2", "castalia-direct-approval-test-v2")
    };
    let j = &v["request"];
    let ed = bytes(&j["owner"]["ed"]);
    let pq = bytes(&j["owner"]["pq"]);
    let owner_pair = pair(&ed, &pq);
    let member = blake3::derive_key("castalia-membership-id-v1", &owner_pair);
    let token = blake3::derive_key("castalia-membership-token-v0", &member);
    let cell = derive("dregg-cell-id-v1", &[&ed, &token]);
    assert_eq!(j["member"], hex::encode(member));
    assert_eq!(j["cell"], hex::encode(cell));
    assert_eq!(j["owner"]["pair"], hex::encode(owner_pair));
    let owner = Owner(
        VerifyingKey::from_bytes(&ed).unwrap(),
        ml_dsa_65::PublicKey::try_from_bytes(pq).unwrap(),
    );
    let proof = bytes(&j["possession"]);
    let creation = derive(
        "dregg-cell-pq-creation-v1",
        &[&cell, &ed, &token, &1952u32.to_le_bytes(), &pq],
    );
    assert!(owner.1.verify(&creation, &proof, b"dregg-hybrid-turn-v1"));
    let payer = &pins["kalpis"];
    let payer_pair = pair(
        &bytes(&payer["public_key"]),
        &bytes(&payer["ml_dsa_public_key"]),
    );
    let mut msg = [ctx, b"\0CreateHybridCell\0"].concat();
    for field in [
        bytes(&pins["federation"]),
        bytes(&pins["genesis"]),
        bytes(&payer["id"]),
        payer_pair,
        bytes(&payer["token_id"]),
        owner_pair,
        member,
        token,
        cell,
        ed,
    ] {
        msg.extend(field);
    }
    msg.extend(pq);
    msg.extend(proof);
    let expiry = if durable { n + 1800 } else { 1800 };
    for value in [0, 0, 7383, n, expiry] {
        msg.extend(value.to_le_bytes());
    }
    msg.extend([0, u8::from(n > 0)]);
    msg.extend(if n == 0 { [0; 32] } else { [0x12; 32] });
    assert_eq!(msg.len(), if durable { 5703 } else { 5706 });
    assert_eq!(v["summary"]["context"], std::str::from_utf8(ctx).unwrap());
    assert_eq!(v["summary"]["last_valid_height"], expiry);
    assert_eq!(j["review_sha256"], hex::encode(Sha256::digest(&msg)));
    assert_eq!(j["review_sha256"], v["summary"]["review_sha256"]);
    let approval = &j["approval"];
    let mut changed = msg.clone();
    changed[msg.len() - 50] ^= 1; // first byte of nonce
    owner.verify(approval, &msg, ctx, other, &changed);
    let memo = derive(
        domain,
        &[
            &msg,
            &bytes::<64>(&approval["ed"]),
            &bytes::<3309>(&approval["pq"]),
        ],
    );
    assert_eq!(
        j["memo"],
        format!("castalia/join/{version}/{}", hex::encode(memo))
    );
    owner
}

fn check_publication(v: &Value, owner: &Owner) {
    // Reconstruct the ordered header independently of Wallet's Rust Header type.
    const ORDER: [&str; 20] = [
        "schema",
        "kind",
        "object",
        "genesis",
        "federation",
        "member",
        "cell",
        "pair",
        "receipt",
        "epoch",
        "audience",
        "operation",
        "revision",
        "predecessor",
        "body",
        "created",
        "payer",
        "nonce",
        "previous",
        "fee",
    ];
    let trial = "castalia.directory-object.v2";
    let new = "castalia.directory-object.v3";
    let (ctx, other) = if v["durable"] == true {
        (new, trial)
    } else {
        (trial, new)
    };
    let signed = &v["intent"]["publication"];
    let h = &signed["header"];
    assert_eq!(h.as_object().unwrap().len(), ORDER.len());
    assert_eq!(h["schema"], ctx);
    assert_eq!(h["audience"], "halifax-invited");
    assert_eq!(h["member"], v["request"]["member"]);
    assert_eq!(h["cell"], v["request"]["cell"]);
    assert_eq!(h["nonce"], v["nonce"]);
    assert_eq!(h["previous"], "12".repeat(32));
    assert_eq!(h["fee"], 3606);
    let input = serde_json::to_vec(&("castalia.object.v1", &h["genesis"], &h["member"], "project"))
        .unwrap();
    assert_eq!(h["object"], blake3::hash(&input).to_hex().as_str());
    let encode = |h: &Value| {
        let fields = ORDER.map(|key| format!("\"{key}\":{}", h.get(key).unwrap()));
        format!("{ctx}\0{{{}}}", fields.join(",")).into_bytes()
    };
    let msg = encode(h);
    assert_eq!(v["digest"], hex::encode(Sha256::digest(&msg)));
    let mut changed = h.clone();
    changed["nonce"] = (h["nonce"].as_u64().unwrap() ^ 1).into();
    owner.verify(
        signed,
        &msg,
        ctx.as_bytes(),
        other.as_bytes(),
        &encode(&changed),
    );
}

#[test]
#[ignore = "requires local trial and durable WASM builds and public Model B fixture"]
fn directory_wasm_profiles() {
    let file = env::var("WALLET_TEST_PINS").unwrap();
    let pins = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let output = Command::new("node")
        .arg("tests/web_directory_profiles.mjs")
        .arg(env::var("WALLET_PROFILE_DIR").unwrap())
        .arg(file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cases: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cases.len(), 11);
    for v in &cases {
        let owner = check_join(v, &pins);
        if v["nonce"] != 0 {
            check_publication(v, &owner);
        }
    }
}
