//! Public Directory publication custody (profile v4) beside the production G3 session.
//! The host supplies the verified-state context from the verification-core reader.
//! Member, cell and pair are re-derived from the unlocked keys, and the one published
//! value must equal the saved encrypted profile. This custody has its own token store
//! and its own consent: it never signs or reads the selected-claims file.
use super::g3::{Clock, Identity, Public};
use super::publication::{AUDIENCE, Body, DOMAIN, FEE, Fields, Header, Signed, hex32, object_id};
use super::{exact, object};
use crate::OpenedWallet;
use fips204::traits::Signer as _;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

type Result<T> = std::result::Result<T, ()>;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const MAX_CONTEXT: usize = 4096;
const MAX_FIELDS: usize = 1024;
// Only single-text kinds that the saved Person profile holds. Project and
// relationship objects are not profile fields and need their own review.
const KINDS: [&str; 3] = ["displayName", "headline", "givenName"];
// Exactly the verified-state context of the verification-core reader.
const CONTEXT: [&str; 17] = [
    "genesis",
    "federation",
    "payer",
    "nonce",
    "previous",
    "fee",
    "epoch",
    "member",
    "cell",
    "pair",
    "receipt",
    "kind",
    "object",
    "operation",
    "revision",
    "predecessor",
    "height",
];

fn ensure(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(())
}
fn id(s: &str) -> bool {
    hex32(s) && s != "0".repeat(64)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    genesis: String,
    federation: String,
    payer: String,
    nonce: u64,
    previous: String,
    fee: u64,
    epoch: u64,
    member: String,
    cell: String,
    pair: String,
    receipt: String,
    kind: String,
    object: String,
    operation: String,
    revision: u64,
    predecessor: Option<String>,
    height: u64,
}
impl Context {
    fn read(raw: &str) -> Result<Self> {
        ensure(raw.len() <= MAX_CONTEXT)?;
        let value = object(raw).map_err(|_| ())?;
        // Every key is required, including a null predecessor.
        exact(&value, &CONTEXT).map_err(|_| ())?;
        serde_json::from_value(value).map_err(|_| ())
    }
}

struct Review {
    token: String,
    started: Clock,
    header: Header,
}

/// One pending public publication at a time. A new prepare, an approval
/// attempt, a matching cancel or any lock, unlock, create or restore discards it.
#[derive(Default)]
pub(crate) struct Session {
    pending: Option<Review>,
}

impl Session {
    pub(crate) fn clear(&mut self) {
        self.pending = None;
    }

    /// Discard the pending review if `token` names it.
    pub(crate) fn cancel(&mut self, token: &str) -> bool {
        let named = self
            .pending
            .as_ref()
            .is_some_and(|r| bool::from(r.token.as_bytes().ct_eq(token.as_bytes())));
        if named {
            self.pending = None;
        }
        named
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare(
        &mut self,
        w: &OpenedWallet,
        context: &str,
        kind: &str,
        fields: &str,
        profile: &str,
        created: u64,
        now: Clock,
    ) -> Result<String> {
        self.pending = None;
        let c = Context::read(context)?;
        let ids = Identity::new(&Public::owner(w));
        ensure(
            c.member == hex::encode(ids.member)
                && c.cell == hex::encode(ids.cell)
                && c.pair == hex::encode(ids.pair)
                && ids.pair == w.dregg_hybrid_id_commitment(),
        )?;
        ensure(c.kind == kind && KINDS.contains(&kind))?;
        ensure(
            c.object == object_id(&c.genesis, &c.member, kind)
                && c.epoch == 0
                && c.fee == FEE
                && c.height <= MAX_SAFE
                && (1..=MAX_SAFE).contains(&created)
                && [&c.genesis, &c.federation, &c.payer, &c.previous, &c.receipt]
                    .iter()
                    .all(|s| id(s))
                && c.predecessor.as_deref().is_none_or(id),
        )?;
        ensure(fields.len() <= MAX_FIELDS)?;
        let requested = crate::portable::parse_unique(fields).map_err(|_| ())?;
        let (body, value) = match c.operation.as_str() {
            "withdraw" => {
                ensure(requested.is_null())?;
                (None, Value::Null)
            }
            "publish" | "replace" => {
                let f: Fields = serde_json::from_value(requested.clone()).map_err(|_| ())?;
                ensure(json!(f) == requested && f.kind() == Some(kind))?;
                let value = requested[kind].as_str().ok_or(())?;
                // The saved encrypted profile is the only source of the value.
                let opened = w
                    .open_identity_section(profile.as_bytes())
                    .map_err(|_| ())?;
                let saved = crate::portable::parse_unique(&opened).map_err(|_| ())?;
                crate::portable::identity(&saved, &w.public_key_hex()).map_err(|_| ())?;
                ensure(saved["subject"]["fields"][kind]["value"].as_str() == Some(value))?;
                let mut salt = [0; 32];
                OsRng.try_fill_bytes(&mut salt).map_err(|_| ())?;
                ensure(salt != [0; 32])?;
                let b = Body {
                    salt: hex::encode(salt),
                    fields: f,
                };
                ensure(b.valid())?;
                (Some(b), json!(value))
            }
            _ => return Err(()),
        };
        let header = Header {
            schema: String::from_utf8(DOMAIN.to_vec()).map_err(|_| ())?,
            kind: kind.into(),
            object: c.object,
            genesis: c.genesis,
            federation: c.federation,
            member: c.member,
            cell: c.cell,
            pair: c.pair,
            receipt: c.receipt,
            epoch: 0,
            audience: AUDIENCE.into(),
            operation: c.operation,
            revision: c.revision,
            predecessor: c.predecessor,
            body: body.as_ref().map(Body::digest),
            created,
            payer: c.payer,
            nonce: c.nonce,
            previous: c.previous,
            fee: FEE,
        };
        ensure(header.valid())?;
        let mut random = [0; 32];
        OsRng.try_fill_bytes(&mut random).map_err(|_| ())?;
        let token = hex::encode(random);
        let review = json!({
            "token": token,
            "header": header,
            "body": body,
            "display": {"field": kind, "value": value, "member": header.member, "audience": AUDIENCE},
        })
        .to_string();
        self.pending = Some(Review {
            token,
            started: now,
            header,
        });
        Ok(review)
    }

    /// Consumes the pending review whatever the outcome.
    pub(crate) fn approve(&mut self, w: &OpenedWallet, token: &str, now: Clock) -> Result<String> {
        let r = self.pending.take().ok_or(())?;
        let ids = Identity::new(&Public::owner(w));
        ensure(
            bool::from(r.token.as_bytes().ct_eq(token.as_bytes()))
                && r.header.pair == hex::encode(ids.pair)
                && r.header.member == hex::encode(ids.member)
                && r.header.cell == hex::encode(ids.cell)
                && r.header.valid(),
        )?;
        r.started.live(now)?;
        let msg = r.header.transcript();
        let ed = hex::encode(w.sign(&msg).map_err(|_| ())?);
        let pq = hex::encode(
            w.ml_dsa_signing_key
                .try_sign_with_rng(&mut OsRng, &msg, DOMAIN)
                .map_err(|_| ())?,
        );
        serde_json::to_string(&Signed {
            header: r.header,
            ed,
            pq,
        })
        .map_err(|_| ())
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::super::g3::host::clock;
    use crate::WebWalletCustody;
    use wasm_bindgen::prelude::*;

    const REFUSED: &str = "public_publication_refused";

    // Separate from signSelectedClaims: its own pending review and its own consent.
    #[wasm_bindgen]
    impl WebWalletCustody {
        /// Review one public Directory object built from the verified context.
        /// `fields` is null for a withdrawal; `profile` is the sealed identity section.
        #[wasm_bindgen(js_name=preparePublicPublication)]
        pub fn prepare_public_publication(
            &mut self,
            context: &str,
            kind: &str,
            fields: &str,
            profile: &str,
            created: u64,
        ) -> core::result::Result<String, JsValue> {
            self.public.clear();
            let mut run = || -> super::Result<String> {
                let now = clock()?;
                let review = self.public.prepare(
                    self.inner.as_ref().ok_or(())?,
                    context,
                    kind,
                    fields,
                    profile,
                    created,
                    now,
                )?;
                now.live(clock()?)?;
                Ok(review)
            };
            let result = run();
            if result.is_err() {
                self.public.clear();
            }
            result.map_err(|_| REFUSED.into())
        }

        /// Sign the reviewed header once. Consumes the review even on refusal.
        #[wasm_bindgen(js_name=approvePublicPublication)]
        pub fn approve_public_publication(
            &mut self,
            token: &str,
        ) -> core::result::Result<String, JsValue> {
            let mut run = || -> super::Result<String> {
                let now = clock()?;
                self.public
                    .approve(self.inner.as_ref().ok_or(())?, token, now)
            };
            let result = run();
            self.public.clear();
            result.map_err(|_| REFUSED.into())
        }

        #[wasm_bindgen(js_name=cancelPublicPublication)]
        pub fn cancel_public_publication(&mut self, token: &str) -> bool {
            self.public.cancel(token)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
    use fips204::{
        ml_dsa_65,
        traits::{SerDes as _, Verifier as _},
    };

    const GIVEN: &str = "Synthetic Given";
    const OTHER_FIELDS: [&str; 5] = [
        "Synthetic Family",
        "Synthetic biography that stays private",
        "https://synthetic.example",
        "0000-0002-1825-0097",
        "Synthetic Role",
    ];

    fn wallet(seed: u8) -> OpenedWallet {
        OpenedWallet::from_signing_key(SigningKey::from_bytes(&[seed; 32]), 1)
    }
    fn now(wall: f64) -> Clock {
        Clock {
            wall,
            elapsed: wall,
        }
    }
    fn profile(w: &OpenedWallet, given: &str) -> String {
        let claim = |value: &str| json!({"value": value, "disclosure": "private"});
        let identity = json!({
            "schema": "zenith.identity-section.v1", "version": 1, "updatedAt": 1,
            "subject": {
                "type": "Person", "memberKey": w.public_key_hex(),
                "fields": {
                    "displayName": claim("Synthetic Display"),
                    "givenName": {"value": given, "disclosure": "selected"},
                    "familyName": claim(OTHER_FIELDS[0]),
                    "headline": claim("Synthetic headline"),
                    "biography": claim(OTHER_FIELDS[1]),
                    "website": claim(OTHER_FIELDS[2]),
                    "orcid": claim(OTHER_FIELDS[3]),
                },
                "roles": [{"role": OTHER_FIELDS[4], "disclosure": "selected"}],
                "affiliations": [],
                "journals": [],
            },
        });
        w.seal_identity_section(&identity.to_string())
            .unwrap()
            .to_string()
    }
    // Independent of the G3 module: the published derivations.
    fn derived(w: &OpenedWallet) -> (String, String, String) {
        let ed = w.signing_key.verifying_key().to_bytes();
        let pq = w.ml_dsa_public_key;
        let pair = blake3::derive_key(
            "dregg-hybrid-id-v1",
            &[&ed[..], &1952u32.to_le_bytes(), &pq].concat(),
        );
        let member = blake3::derive_key("castalia-membership-id-v1", &pair);
        let token = blake3::derive_key("castalia-membership-token-v0", &member);
        let cell = blake3::derive_key("dregg-cell-id-v1", &[ed, token].concat());
        (hex::encode(member), hex::encode(cell), hex::encode(pair))
    }
    fn context(w: &OpenedWallet, kind: &str, operation: &str, revision: u64) -> Value {
        let (member, cell, pair) = derived(w);
        let genesis = "1e".repeat(32);
        json!({
            "genesis": genesis, "federation": "22".repeat(32), "payer": "33".repeat(32),
            "nonce": 7, "previous": "44".repeat(32), "fee": 3606, "epoch": 0,
            "object": object_id(&genesis, &member, kind),
            "member": member, "cell": cell, "pair": pair, "receipt": "55".repeat(32),
            "kind": kind, "operation": operation, "revision": revision,
            "predecessor": if revision == 1 { Value::Null } else { json!("66".repeat(32)) },
            "height": 42,
        })
    }
    fn given() -> String {
        json!({ "givenName": GIVEN }).to_string()
    }
    fn prepare(s: &mut Session, w: &OpenedWallet, c: &Value, kind: &str, f: &str) -> Result<Value> {
        s.prepare(
            w,
            &c.to_string(),
            kind,
            f,
            &profile(w, GIVEN),
            1_767_225_600_000,
            now(10.0),
        )
        .map(|r| serde_json::from_str(&r).unwrap())
    }
    // The verification-core rules for the signatures and body (mixed.rs check_intent).
    fn verify(w: &OpenedWallet, signed: &str, body: &Value) -> Header {
        let s: Signed = serde_json::from_str(signed).unwrap();
        let h = &s.header;
        let (member, cell, pair) = derived(w);
        assert!(h.valid());
        assert_eq!((&h.member, &h.cell, &h.pair), (&member, &cell, &pair));
        assert_eq!(h.schema, "castalia.directory-object.v4");
        assert_eq!(h.audience, "public");
        let msg = h.transcript();
        assert!(msg.starts_with(b"castalia.directory-object.v4\0"));
        let ed: [u8; 64] = hex::decode(&s.ed).unwrap().try_into().unwrap();
        let pq: [u8; 3309] = hex::decode(&s.pq).unwrap().try_into().unwrap();
        let ed_key = VerifyingKey::from_bytes(&w.signing_key.verifying_key().to_bytes()).unwrap();
        let pq_key = ml_dsa_65::PublicKey::try_from_bytes(w.ml_dsa_public_key).unwrap();
        assert!(
            ed_key
                .verify_strict(&msg, &Signature::from_bytes(&ed))
                .is_ok()
        );
        assert!(pq_key.verify(&msg, &pq, DOMAIN));
        assert!(!pq_key.verify(&msg, &pq, b"castalia.directory-object.v3"));
        assert!(!pq_key.verify(&msg, &pq, b"castalia-signed-selected-claims-v1"));
        let mut changed = h.clone();
        changed.nonce += 1;
        let changed = changed.transcript();
        assert!(
            ed_key
                .verify_strict(&changed, &Signature::from_bytes(&ed))
                .is_err()
        );
        assert!(!pq_key.verify(&changed, &pq, DOMAIN));
        match serde_json::from_value::<Option<Body>>(body.clone()).unwrap() {
            Some(b) => {
                assert!(b.valid() && Some(b.digest()) == h.body);
                assert_eq!(b.fields.kind(), Some(h.kind.as_str()));
            }
            None => assert!(h.body.is_none()),
        }
        s.header
    }

    #[test]
    fn given_name_round_trip_verifies_under_the_v4_rules() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "publish", 1);
        let review = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        assert_eq!(
            review.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["body", "display", "header", "token"]
        );
        assert_eq!(
            review["display"],
            json!({"field":"givenName","value":GIVEN,"member":c["member"],"audience":"public"})
        );
        assert_eq!(review["body"]["fields"], json!({ "givenName": GIVEN }));
        assert_eq!(review["header"]["created"], 1_767_225_600_000u64);
        assert_eq!(review["header"]["object"], c["object"]);
        let token = review["token"].as_str().unwrap();
        let signed = s.approve(&w, token, now(20.0)).unwrap();
        let h = verify(&w, &signed, &review["body"]);
        assert_eq!(json!(h), review["header"]);
        assert_eq!(
            serde_json::from_str::<Value>(&signed)
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["ed", "header", "pq"]
        );
        // Replace and the earlier display kinds use the same path.
        for (kind, value) in [
            ("displayName", "Synthetic Display"),
            ("headline", "Synthetic headline"),
        ] {
            let c = context(&w, kind, "replace", 2);
            let f = json!({ kind: value }).to_string();
            let review = prepare(&mut s, &w, &c, kind, &f).unwrap();
            let signed = s
                .approve(&w, review["token"].as_str().unwrap(), now(30.0))
                .unwrap();
            verify(&w, &signed, &review["body"]);
        }
    }

    #[test]
    fn refuses_a_value_that_differs_from_the_saved_profile() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "publish", 1);
        for f in [
            json!({"givenName": "Synthetic Other"}),
            json!({"givenName": "synthetic given"}),
            json!({"givenName": "Synthetic Given "}),
            json!({"givenName": ""}),
            json!({"givenName": null}),
            json!({"givenName": GIVEN, "displayName": "Synthetic Display"}),
            json!({"displayName": "Synthetic Display"}),
            json!({"familyName": "Synthetic Family"}),
            json!(null),
        ] {
            assert!(
                prepare(&mut s, &w, &c, "givenName", &f.to_string()).is_err(),
                "{f}"
            );
        }
        // A profile sealed by another Wallet, or holding another value, is refused.
        let other = wallet(8);
        let foreign = profile(&other, GIVEN);
        let changed = profile(&w, "Synthetic Changed");
        for p in [foreign.as_str(), changed.as_str(), "", "{}"] {
            assert!(
                s.prepare(&w, &c.to_string(), "givenName", &given(), p, 1, now(1.0))
                    .is_err()
            );
        }
        // Project and relationship objects are not profile fields.
        for kind in ["project", "relationship", "familyName", "biography"] {
            let c = context(&w, kind, "publish", 1);
            assert!(prepare(&mut s, &w, &c, kind, &given()).is_err());
        }
        assert!(s.pending.is_none());
    }

    #[test]
    fn refuses_a_foreign_or_altered_context() {
        let w = wallet(7);
        let other = wallet(8);
        let mut s = Session::default();
        let foreign = context(&other, "givenName", "publish", 1);
        assert!(prepare(&mut s, &w, &foreign, "givenName", &given()).is_err());
        let mine = context(&w, "givenName", "publish", 1);
        for key in ["member", "pair", "cell"] {
            let mut c = mine.clone();
            c[key] = foreign[key].clone();
            assert!(
                prepare(&mut s, &w, &c, "givenName", &given()).is_err(),
                "{key}"
            );
        }
        let mut bad = Vec::new();
        for (key, value) in [
            ("fee", json!(3605)),
            ("epoch", json!(1)),
            ("nonce", json!(0)),
            ("nonce", json!(4_294_967_296u64)),
            ("revision", json!(2)),
            ("predecessor", json!("66".repeat(32))),
            ("object", json!("77".repeat(32))),
            ("kind", json!("headline")),
            ("operation", json!("withdraw")),
            ("operation", json!("erase")),
            ("previous", json!("00".repeat(32))),
            ("receipt", json!("AA".repeat(32))),
            ("genesis", json!("11".repeat(31))),
            ("height", json!(9_007_199_254_740_992u64)),
        ] {
            let mut c = mine.clone();
            c[key] = value;
            bad.push(c);
        }
        for extra in ["audience", "schema"] {
            let mut c = mine.clone();
            c[extra] = json!("public");
            bad.push(c);
        }
        let mut missing = mine.clone();
        missing.as_object_mut().unwrap().remove("predecessor");
        bad.push(missing);
        for c in bad {
            assert!(
                prepare(&mut s, &w, &c, "givenName", &given()).is_err(),
                "{c}"
            );
        }
        for created in [0, 9_007_199_254_740_992] {
            let r = s.prepare(
                &w,
                &mine.to_string(),
                "givenName",
                &given(),
                &profile(&w, GIVEN),
                created,
                now(1.0),
            );
            assert!(r.is_err());
        }
        // A review prepared for one Wallet is never signed by another.
        let review = prepare(&mut s, &w, &mine, "givenName", &given()).unwrap();
        assert!(
            s.approve(&other, review["token"].as_str().unwrap(), now(11.0))
                .is_err()
        );
        assert!(s.pending.is_none());
    }

    #[test]
    fn token_is_one_use_cancel_works_and_prepare_replaces() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "publish", 1);
        let first = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let t1 = first["token"].as_str().unwrap().to_owned();
        let second = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let t2 = second["token"].as_str().unwrap().to_owned();
        assert_ne!(t1, t2);
        // The earlier review is gone; a wrong token consumes the current one.
        assert!(s.approve(&w, &t1, now(11.0)).is_err());
        assert!(s.approve(&w, &t2, now(11.0)).is_err());
        let third = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let t3 = third["token"].as_str().unwrap();
        assert!(s.approve(&w, t3, now(11.0)).is_ok());
        assert!(s.approve(&w, t3, now(11.0)).is_err());
        // Cancel needs the current token.
        let fourth = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let t4 = fourth["token"].as_str().unwrap();
        assert!(!s.cancel(t3));
        assert!(s.cancel(t4));
        assert!(!s.cancel(t4));
        assert!(s.approve(&w, t4, now(11.0)).is_err());
        // A refused prepare leaves nothing pending.
        let fifth = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        assert!(prepare(&mut s, &w, &c, "givenName", r#"{"givenName":"Nope"}"#).is_err());
        assert!(
            s.approve(&w, fifth["token"].as_str().unwrap(), now(11.0))
                .is_err()
        );
        // The review expires with the G3 session lifetime.
        let sixth = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        assert!(
            s.approve(&w, sixth["token"].as_str().unwrap(), now(120_010.0))
                .is_err()
        );
        let seventh = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let t7 = seventh["token"].as_str().unwrap();
        assert!(s.approve(&w, t7, now(9.0)).is_err());
        // Lock, unlock, create and restore clear the pending review.
        let eighth = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        s.clear();
        let t8 = eighth["token"].as_str().unwrap();
        assert!(s.approve(&w, t8, now(11.0)).is_err());
    }

    #[test]
    fn a_withdrawal_has_no_body() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "withdraw", 2);
        // The withdrawal never opens the profile.
        let review = s
            .prepare(&w, &c.to_string(), "givenName", "null", "", 5, now(1.0))
            .unwrap();
        let review: Value = serde_json::from_str(&review).unwrap();
        assert!(review["body"].is_null() && review["header"]["body"].is_null());
        assert!(review["display"]["value"].is_null());
        let signed = s
            .approve(&w, review["token"].as_str().unwrap(), now(2.0))
            .unwrap();
        let h = verify(&w, &signed, &Value::Null);
        assert_eq!((h.operation.as_str(), h.revision), ("withdraw", 2));
        assert!(prepare(&mut s, &w, &c, "givenName", &given()).is_err());
        let first = context(&w, "givenName", "withdraw", 1);
        assert!(prepare(&mut s, &w, &first, "givenName", "null").is_err());
    }

    #[test]
    fn salt_is_fresh_for_every_prepare() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "publish", 1);
        let mut salts = std::collections::BTreeSet::new();
        let mut digests = std::collections::BTreeSet::new();
        for _ in 0..8 {
            let r = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
            let salt = r["body"]["salt"].as_str().unwrap().to_owned();
            assert!(id(&salt));
            salts.insert(salt);
            digests.insert(r["header"]["body"].as_str().unwrap().to_owned());
        }
        assert_eq!((salts.len(), digests.len()), (8, 8));
    }

    #[test]
    fn the_body_never_carries_another_profile_field() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = context(&w, "givenName", "publish", 1);
        let review = prepare(&mut s, &w, &c, "givenName", &given()).unwrap();
        let body = review["body"].as_object().unwrap();
        assert_eq!(body.keys().collect::<Vec<_>>(), ["fields", "salt"]);
        assert_eq!(review["body"]["fields"].as_object().unwrap().len(), 1);
        let signed = s
            .approve(&w, review["token"].as_str().unwrap(), now(12.0))
            .unwrap();
        let everything = format!("{review}{signed}");
        for secret in OTHER_FIELDS
            .iter()
            .chain(&["Synthetic Display", "Synthetic headline"])
            .chain(&["familyName", "biography", "orcid", "website", "roles"])
            .chain(&["signed-selected-claims", "memberKey", "disclosure"])
        {
            assert!(!everything.contains(secret), "{secret}");
        }
        assert!(!everything.contains(&w.public_key_hex()));
    }

    #[test]
    fn derivations_match_the_g3_session() {
        for seed in [1, 7, 200] {
            let w = wallet(seed);
            let ids = Identity::new(&Public::owner(&w));
            assert_eq!(
                derived(&w),
                (
                    hex::encode(ids.member),
                    hex::encode(ids.cell),
                    hex::encode(ids.pair)
                )
            );
        }
    }
}
