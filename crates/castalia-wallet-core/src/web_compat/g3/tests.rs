use super::*;
use ed25519_dalek::Signature;
fn vector(mode: &str) -> Value {
    serde_json::from_str(match mode {
        "new" => include_str!("../../../tests/g3/new.json"),
        "existing" => include_str!("../../../tests/g3/existing.json"),
        _ => unreachable!(),
    })
    .unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}
fn auditor(owner: &Public, msg: &Id, sig: &Value, ctx: &str) {
    let ed = Signature::from_slice(&bytes(&sig["ed"])).unwrap();
    let pq = bytes(&sig["pq"]).try_into().unwrap();
    let pk = ml_dsa_65::PublicKey::try_from_bytes(*owner.pq).unwrap();
    VerifyingKey::from_bytes(&owner.ed)
        .unwrap()
        .verify_strict(msg, &ed)
        .unwrap();
    assert!(pk.verify(msg, &pq, ctx.as_bytes()));
    assert!(!pk.verify(msg, &pq, b"dregg-hybrid-turn-v1"));
}
fn terms(v: &Value, owner: &Public) -> Result<Terms> {
    let p = v["policy"].to_string();
    Terms::read(
        owner,
        &p,
        &v["state"].to_string(),
        &v["intent"].to_string(),
        &hex::encode(hash(&p)),
    )
}
#[test]
fn settlement_vectors_reproduce_member_digest_and_predispatch_id() {
    for mode in ["new", "existing"] {
        let v = vector(mode);
        let a = &v["approval"];
        let owner = Public::decode(&serde_json::from_value(a["member"].clone()).unwrap()).unwrap();
        let t = terms(&v, &owner).unwrap();
        let first = a["account_proof"].as_str().map(|s| hex::decode(s).unwrap());
        let second = bytes(&a["membership_proof"]);
        let msg = t.consent(&owner, first.as_deref(), &second).unwrap();
        let sig = &a["member_signature"];
        auditor(&owner, &msg, sig, MEMBER);
        let did = decision(&msg, &bytes(&sig["ed"]), &bytes(&sig["pq"]));
        auditor(
            &Public::decode(&t.policy.authority).unwrap(),
            &did,
            &a["admission_signature"],
            ADMISSION,
        );
        assert_eq!(hex::encode(msg), v["expected"]["consent"]);
        assert_eq!(hex::encode(did), v["expected"]["request_id"]);
        assert_eq!(hex::encode(t.ids.member), v["expected"]["member"]);
        assert_eq!(hex::encode(t.ids.account), v["expected"]["account"]);
        assert_eq!(hex::encode(t.ids.cell), v["expected"]["cell"]);
        assert!(t.consent(&owner, Some(&second), &second).is_err());
        if let Some(sig) = first.as_deref() {
            assert!(t.consent(&owner, Some(&second), sig).is_err());
            assert!(t.consent(&owner, None, &second).is_err());
        }
        let mut bad = second;
        bad[0] ^= 1;
        assert!(t.consent(&owner, first.as_deref(), &bad).is_err());
    }
}
#[test]
fn rejects_aliasing_even_with_a_matching_policy_pin() {
    let v = vector("new");
    let k = &v["approval"]["member"];
    let owner = Public::decode(&serde_json::from_value(k.clone()).unwrap()).unwrap();
    for half in ["ed", "pq"] {
        for role in ["authority", "validator", "sponsor"] {
            let mut forged = v.clone();
            forged["policy"][role][half] = k[half].clone();
            assert!(terms(&forged, &owner).is_err());
        }
        let mut bad = v.clone();
        bad["policy"]["sponsor"][half] = v["policy"]["authority"][half].clone();
        assert!(terms(&bad, &owner).is_err());
    }
}
fn test_owner() -> OpenedWallet {
    let v: Value = serde_json::from_str(include_str!(
        "../../../../../docs/contracts/castalia-wallet-custody-v1.vector.json"
    ))
    .unwrap();
    crate::import_wallet(
        v["container"].to_string().as_bytes(),
        v["inputs"]["passphraseUnicode"].as_str().unwrap(),
    )
    .unwrap()
}
#[test]
fn same_root_review_retains_both_proofs_consumes_once_and_expires() {
    let w = test_owner();
    let k = Public::owner(&w);
    let mut v = vector("new");
    v["state"]["member_pair"] = json!(hex::encode(k.pair()));
    let data = [
        v["policy"].to_string(),
        v["state"].to_string(),
        v["intent"].to_string(),
    ];
    let pin = hex::encode(hash(&data[0]));
    let input = data.each_ref().map(|s| s.as_str());
    let now = Clock {
        wall: 200000.,
        elapsed: 1000.,
    };
    let mut session = Session::default();
    for change in ["expired", "rollback", "cancel", "other", "approve"] {
        let r: Value =
            serde_json::from_str(&session.prepare(&w, input, &pin, now).unwrap()).unwrap();
        let token = r["token"].as_str().unwrap();
        let digest = r["summary"]["consent"].as_str().unwrap();
        let held = session.pending.as_ref().unwrap();
        let before = (
            hex::encode(held.account.as_ref().unwrap()),
            hex::encode(&held.membership),
        );
        assert!(!r.to_string().contains(&before.0) && !r.to_string().contains(&before.1));
        match change {
            "expired" => assert!(
                session
                    .approve(
                        &w,
                        token,
                        digest,
                        input,
                        Clock {
                            elapsed: now.elapsed + LIFETIME,
                            ..now
                        }
                    )
                    .is_err()
            ),
            "rollback" => assert!(
                session
                    .approve(
                        &w,
                        token,
                        digest,
                        input,
                        Clock {
                            wall: now.wall - 1.,
                            ..now
                        }
                    )
                    .is_err()
            ),
            "other" => {
                let other =
                    OpenedWallet::from_signing_key(crate::SigningKey::from_bytes(&[9; 32]), 1);
                assert!(session.approve(&other, token, digest, input, now).is_err());
            }
            "cancel" => session.pending = None,
            "approve" => {
                let reply: Value =
                    serde_json::from_str(&session.approve(&w, token, digest, input, now).unwrap())
                        .unwrap();
                let a = &reply["approval"];
                assert_eq!(a["account_proof"], before.0);
                assert_eq!(a["membership_proof"], before.1);
                auditor(&k, &id(digest).unwrap(), &a["member_signature"], MEMBER);
            }
            _ => unreachable!(),
        }
        assert!(session.approve(&w, token, digest, input, now).is_err());
    }
    assert!(session.prepare(&w, input, &pin, now).is_err());
}
#[test]
fn fixed_public_d0_account_setup() {
    let w = test_owner();
    let key = Public::owner(&w);
    let ids = Identity::new(&key);
    let signed = w.sign_dregg_pq(&key.creation(&ids.asset)).unwrap();
    key.commitment(&ids.asset, &signed).unwrap();
    let fixed: Value =
        serde_json::from_str(include_str!("../../../tests/g3/d0-account.json")).unwrap();
    assert!(fixed["identity"] == ids.descriptor(&key));
    assert!(fixed["account_proof"] == hex::encode(signed));
}

#[test]
fn deadline_uses_the_verified_tip_for_both_account_modes() {
    for mode in ["new", "existing"] {
        let mut v = vector(mode);
        let owner =
            Public::decode(&serde_json::from_value(v["approval"]["member"].clone()).unwrap())
                .unwrap();
        v["state"]["receipt"] = json!("ab".repeat(32));
        for (nonce, previous) in [(0, Value::Null), (2, json!("cd".repeat(32)))] {
            v["state"]["nonce"] = json!(nonce);
            v["state"]["previous"] = previous;
            // A replacement payer can start from zero far into the ledger.
            for h in [
                5000,
                (1u64 << 40) + 7,
                MAX_SAFE - 1800,
                MAX_SAFE - 1,
                MAX_SAFE,
                u64::MAX,
            ] {
                v["state"]["height"] = json!(h);
                for delta in [-1_i64, 0, 1, 107, 1799, 1800, 1801] {
                    let Some(end) = h.checked_add_signed(delta) else {
                        continue;
                    };
                    v["intent"]["expires"] = json!(end);
                    let valid = (1..=1800).contains(&delta) && end <= MAX_SAFE;
                    assert_eq!(
                        terms(&v, &owner).is_ok(),
                        valid,
                        "{mode} H={h} nonce={nonce} end={end}"
                    );
                }
                v["intent"].as_object_mut().unwrap().remove("expires");
                let defaulted = terms(&v, &owner);
                if cfg!(feature = "g3-web") && mode == "new" && h <= MAX_SAFE - 1800 {
                    assert_eq!(defaulted.unwrap().summary(&[1; 32])["expires"], h + 1800);
                } else {
                    assert!(defaulted.is_err());
                }
            }
        }
        v["state"]["height"] = json!(10);
        for bad in [
            Value::Null,
            json!(11.5),
            json!("11"),
            json!(-1),
            json!(u64::MAX),
        ] {
            v["intent"]["expires"] = bad;
            assert!(terms(&v, &owner).is_err());
        }
    }
}
