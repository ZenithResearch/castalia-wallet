//! Public Directory publication custody (profile v4) beside the production G3 session.
//! The host supplies the verified-state context from the verification-core reader.
//! Member, cell and pair are re-derived from the unlocked keys, and the one published
//! value must equal the saved encrypted profile. This custody has its own token store
//! and its own consent: it never signs or reads the selected-claims file.
//!
//! Every profile category is a kind. The seven text fields have one object each.
//! Each published role, affiliation or journal is its own object named by a random
//! item id that this custody draws for a new item. Replace, withdraw and republish
//! name an existing item that the reader found on the verified history; this
//! custody never infers which public item a saved entry belongs to.
use super::g3::{Clock, Identity, Public};
use super::publication::{
    AUDIENCE, Body, DOMAIN, FEE, Fields, Header, Signed, TEXT_KINDS, fee_for, hex32, item_cap,
    item_object_id, object_id,
};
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
// The largest canonical field object: a 4000-unit biography of escaped or
// three-byte characters.
const MAX_FIELDS: usize = 16384;
// Project and relationship objects are not profile fields and need their own review.
// Each item kind reads one list of the saved Person profile.
const LISTS: [(&str, &str); 3] = [
    ("role", "roles"),
    ("affiliation", "affiliations"),
    ("journal", "journals"),
];
// Exactly the verified-state context of the verification-core reader.
const CONTEXT: [&str; 18] = [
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
    "item",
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
    item: Option<String>,
    object: Option<String>,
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
        ensure(c.kind == kind && (TEXT_KINDS.contains(&kind) || item_cap(kind).is_some()))?;
        // The object: one per text kind; for an item, the named existing item
        // or, for a new item only, a fresh random id drawn here.
        let (item, object) = match (item_cap(kind), c.item) {
            (None, None) => {
                let o = object_id(&c.genesis, &c.member, kind);
                ensure(c.object.as_deref() == Some(o.as_str()))?;
                (None, o)
            }
            (Some(_), Some(x)) => {
                let o = item_object_id(&c.genesis, &c.member, kind, &x);
                ensure(id(&x) && c.object.as_deref() == Some(o.as_str()))?;
                (Some(x), o)
            }
            (Some(_), None) => {
                ensure(c.object.is_none() && c.operation == "publish" && c.revision == 1)?;
                let mut x = [0; 32];
                OsRng.try_fill_bytes(&mut x).map_err(|_| ())?;
                let x = hex::encode(x);
                ensure(id(&x))?;
                let o = item_object_id(&c.genesis, &c.member, kind, &x);
                (Some(x), o)
            }
            (None, Some(_)) => return Err(()),
        };
        ensure(
            c.epoch == 0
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
                let value = requested[kind].clone();
                // The saved encrypted profile is the only source of the value.
                let opened = w
                    .open_identity_section(profile.as_bytes())
                    .map_err(|_| ())?;
                let saved = crate::portable::parse_unique(&opened).map_err(|_| ())?;
                crate::portable::identity(&saved, &w.public_key_hex()).map_err(|_| ())?;
                ensure(saved_has(&saved["subject"], kind, &value))?;
                let mut salt = [0; 32];
                OsRng.try_fill_bytes(&mut salt).map_err(|_| ())?;
                ensure(salt != [0; 32])?;
                let b = Body {
                    salt: hex::encode(salt),
                    fields: f,
                };
                ensure(b.valid())?;
                (Some(b), value)
            }
            _ => return Err(()),
        };
        let header = Header {
            schema: String::from_utf8(DOMAIN.to_vec()).map_err(|_| ())?,
            kind: kind.into(),
            object,
            item: item.clone(),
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
            // fee(N) for this exact body: 3606 for every claim of up to 24 writes.
            fee: fee_for(body.as_ref()),
        };
        ensure(header.valid())?;
        let mut random = [0; 32];
        OsRng.try_fill_bytes(&mut random).map_err(|_| ())?;
        let token = hex::encode(random);
        let review = json!({
            "token": token,
            "header": header,
            "body": body,
            "display": {
                "field": kind, "item": item, "value": value, "member": header.member,
                "audience": AUDIENCE, "fee": header.fee,
            },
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

/// The saved profile holds exactly this value for this kind: the text
/// field, or one list entry equal to it apart from its disclosure.
fn saved_has(subject: &Value, kind: &str, value: &Value) -> bool {
    if TEXT_KINDS.contains(&kind) {
        return value.is_string() && subject["fields"][kind]["value"] == *value;
    }
    let Some((_, list)) = LISTS.iter().find(|(k, _)| *k == kind) else {
        return false;
    };
    subject[*list].as_array().is_some_and(|entries| {
        entries.iter().any(|e| {
            let mut e = e.clone();
            e.as_object_mut()
                .is_some_and(|o| o.remove("disclosure").is_some())
                && e == *value
        })
    })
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
    const ROLE: &str = "Éditrice «synthétique»";
    fn affiliation(disclosure: &str) -> Value {
        // Two identical saved entries: publication never merges or dedupes them.
        json!({"type": "AcademicInstitution", "name": "Université Synthétique", "department": "",
            "position": "Professeure", "identifier": "", "website": "https://example.edu", "disclosure": disclosure})
    }
    fn journal() -> Value {
        json!({"type": "Journal", "name": "Synthetic \"Letters\"", "relationship": "Reviewer",
            "identifier": "0000-0000", "website": "", "disclosure": "private"})
    }
    fn without_disclosure(mut v: Value) -> Value {
        v.as_object_mut().unwrap().remove("disclosure");
        v
    }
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
                "roles": [{"role": OTHER_FIELDS[4], "disclosure": "selected"}, {"role": ROLE, "disclosure": "private"}],
                "affiliations": [affiliation("selected"), affiliation("private")],
                "journals": [journal()],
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
        item_context(w, kind, None, operation, revision)
    }
    /// The reader's context. A new item has neither item nor object.
    fn item_context(
        w: &OpenedWallet,
        kind: &str,
        item: Option<&str>,
        operation: &str,
        revision: u64,
    ) -> Value {
        let (member, cell, pair) = derived(w);
        let genesis = "1e".repeat(32);
        let object = match (item_cap(kind), item) {
            (None, _) => json!(object_id(&genesis, &member, kind)),
            (Some(_), Some(x)) => json!(item_object_id(&genesis, &member, kind, x)),
            (Some(_), None) => Value::Null,
        };
        json!({
            "genesis": genesis, "federation": "22".repeat(32), "payer": "33".repeat(32),
            "nonce": 7, "previous": "44".repeat(32), "fee": 3606, "epoch": 0,
            "item": item, "object": object,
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
            json!({"field":"givenName","item":null,"value":GIVEN,"member":c["member"],"audience":"public","fee":3606})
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
        // Project and relationship objects are not profile fields, and a
        // field object must be of the context's kind.
        for kind in ["project", "relationship", "familyName", "biography", "role"] {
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

    #[test]
    fn every_text_field_publishes_exactly_the_saved_value() {
        let w = wallet(7);
        let mut s = Session::default();
        let values = [
            ("displayName", "Synthetic Display"),
            ("givenName", GIVEN),
            ("familyName", OTHER_FIELDS[0]),
            ("headline", "Synthetic headline"),
            ("biography", OTHER_FIELDS[1]),
            ("website", OTHER_FIELDS[2]),
            ("orcid", OTHER_FIELDS[3]),
        ];
        assert_eq!(values.map(|(k, _)| k), TEXT_KINDS);
        for (kind, value) in values {
            let c = context(&w, kind, "publish", 1);
            let review =
                prepare(&mut s, &w, &c, kind, &json!({ kind: value }).to_string()).unwrap();
            assert_eq!(review["display"]["value"], value);
            assert_eq!(review["header"]["fee"], 3606);
            assert!(
                review["header"].get("item").is_none(),
                "text headers keep their bytes"
            );
            let signed = s
                .approve(&w, review["token"].as_str().unwrap(), now(20.0))
                .unwrap();
            verify(&w, &signed, &review["body"]);
            // Another value, or an item for a text kind, is refused.
            let f = json!({ kind: format!("{value}x") }).to_string();
            assert!(prepare(&mut s, &w, &c, kind, &f).is_err(), "{kind}");
            let mut c = c.clone();
            c["item"] = json!("99".repeat(32));
            let f = json!({ kind: value }).to_string();
            assert!(prepare(&mut s, &w, &c, kind, &f).is_err(), "{kind} item");
        }
    }

    #[test]
    fn a_new_item_draws_a_fresh_random_id_and_names_its_own_object() {
        let w = wallet(7);
        let mut s = Session::default();
        let cases = [
            ("role", json!({ "role": ROLE })),
            ("affiliation", without_disclosure(affiliation("private"))),
            ("journal", without_disclosure(journal())),
        ];
        for (kind, value) in cases {
            let c = item_context(&w, kind, None, "publish", 1);
            let mut ids = std::collections::BTreeSet::new();
            for _ in 0..4 {
                let f = json!({ kind: value.clone() }).to_string();
                let review = prepare(&mut s, &w, &c, kind, &f).unwrap();
                let item = review["header"]["item"].as_str().unwrap().to_owned();
                assert!(id(&item));
                assert_eq!(review["display"]["item"], item);
                assert_eq!(review["display"]["value"], value);
                assert_eq!(
                    review["header"]["object"],
                    item_object_id(
                        c["genesis"].as_str().unwrap(),
                        c["member"].as_str().unwrap(),
                        kind,
                        &item
                    )
                );
                let signed = s
                    .approve(&w, review["token"].as_str().unwrap(), now(20.0))
                    .unwrap();
                let h = verify(&w, &signed, &review["body"]);
                assert_eq!(h.item.as_deref(), Some(item.as_str()));
                ids.insert(item);
            }
            assert_eq!(
                ids.len(),
                4,
                "{kind}: independent ids for the same saved value"
            );
        }
    }

    #[test]
    fn an_existing_item_is_named_by_the_reader_never_inferred() {
        let w = wallet(7);
        let mut s = Session::default();
        let item = "ab".repeat(32);
        let role = json!({ "role": { "role": ROLE } }).to_string();
        for (op, revision, f) in [
            ("replace", 2, role.as_str()),
            ("withdraw", 2, "null"),
            ("publish", 3, role.as_str()),
        ] {
            let c = item_context(&w, "role", Some(&item), op, revision);
            let p = if op == "withdraw" {
                String::new()
            } else {
                profile(&w, GIVEN)
            };
            let review: Value = serde_json::from_str(
                &s.prepare(&w, &c.to_string(), "role", f, &p, 5, now(1.0))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(review["header"]["item"], item, "{op}");
            assert_eq!(review["header"]["object"], c["object"]);
            let signed = s
                .approve(&w, review["token"].as_str().unwrap(), now(2.0))
                .unwrap();
            verify(&w, &signed, &review["body"]);
        }
        // Replace or withdraw without a named item, an object that is not the
        // named item's, or a new item that claims a later revision: refused.
        let mut bad = vec![
            item_context(&w, "role", None, "replace", 2),
            item_context(&w, "role", None, "withdraw", 2),
            item_context(&w, "role", None, "publish", 2),
            item_context(&w, "role", Some(&"00".repeat(32)), "replace", 2),
        ];
        let mut swapped = item_context(&w, "role", Some(&item), "replace", 2);
        swapped["object"] =
            item_context(&w, "role", Some(&"cd".repeat(32)), "replace", 2)["object"].clone();
        bad.push(swapped);
        let mut text_object = item_context(&w, "role", None, "publish", 1);
        text_object["object"] = json!(object_id(
            text_object["genesis"].as_str().unwrap(),
            text_object["member"].as_str().unwrap(),
            "role"
        ));
        bad.push(text_object);
        for c in bad {
            let f = if c["operation"] == "withdraw" {
                "null"
            } else {
                role.as_str()
            };
            assert!(
                s.prepare(
                    &w,
                    &c.to_string(),
                    "role",
                    f,
                    &profile(&w, GIVEN),
                    5,
                    now(1.0)
                )
                .is_err(),
                "{c}"
            );
        }
        assert!(s.pending.is_none());
    }

    #[test]
    fn item_values_must_equal_one_saved_entry_exactly() {
        let w = wallet(7);
        let mut s = Session::default();
        let c = item_context(&w, "affiliation", None, "publish", 1);
        let saved = without_disclosure(affiliation("private"));
        let mut refused = Vec::new();
        for (key, value) in [
            ("name", "Universite Synthetique"),
            ("position", "Professeure "),
            ("website", ""),
        ] {
            let mut v = saved.clone();
            v[key] = json!(value);
            refused.push(json!({ "affiliation": v }));
        }
        refused.push(json!({ "affiliation": affiliation("private") }));
        refused.push(json!({ "affiliation": saved.clone(), "role": {"role": ROLE} }));
        refused.push(json!({ "role": {"role": ROLE} }));
        for f in refused {
            assert!(
                prepare(&mut s, &w, &c, "affiliation", &f.to_string()).is_err(),
                "{f}"
            );
        }
        let c = item_context(&w, "role", None, "publish", 1);
        for r in ["éditrice «synthétique»", "Unsaved Role", ""] {
            let f = json!({ "role": { "role": r } }).to_string();
            assert!(prepare(&mut s, &w, &c, "role", &f).is_err(), "{r}");
        }
    }

    #[test]
    fn a_long_biography_carries_its_exact_fee_and_is_never_cut() {
        let w = wallet(7);
        let mut s = Session::default();
        let bio = "語".repeat(4000);
        let sealed = |bio: &str| {
            let mut v: Value = serde_json::from_str(
                &w.open_identity_section(profile(&w, GIVEN).as_bytes())
                    .unwrap(),
            )
            .unwrap();
            v["subject"]["fields"]["biography"]["value"] = json!(bio);
            w.seal_identity_section(&v.to_string())
                .ok()
                .map(|x| x.to_string())
        };
        let c = context(&w, "biography", "publish", 1).to_string();
        let f = json!({ "biography": bio }).to_string();
        let review: Value = serde_json::from_str(
            &s.prepare(&w, &c, "biography", &f, &sealed(&bio).unwrap(), 5, now(1.0))
                .unwrap(),
        )
        .unwrap();
        let body: Body = serde_json::from_value(review["body"].clone()).unwrap();
        let expected = fee_for(Some(&body));
        assert!(expected > FEE);
        assert_eq!(review["header"]["fee"], expected);
        assert_eq!(review["display"]["fee"], expected);
        assert_eq!(review["body"]["fields"]["biography"], bio);
        let signed = s
            .approve(&w, review["token"].as_str().unwrap(), now(2.0))
            .unwrap();
        verify(&w, &signed, &review["body"]);
        // A saved biography over the profile limit is refused, not shortened.
        let over = "語".repeat(4001);
        let f = json!({ "biography": over }).to_string();
        if let Some(p) = sealed(&over) {
            assert!(s.prepare(&w, &c, "biography", &f, &p, 5, now(1.0)).is_err());
        }
    }
}
