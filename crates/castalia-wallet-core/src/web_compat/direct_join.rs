//! Build-selected Web signing profile. No externally supplied transcript, key, context or fee.
//! Network authentication, verified live tip and owner UI belong to the trusted host.
use super::{invalid, object};
use crate::{Result, closed, decode_hex_32};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// Only Cargo features select the wire format. The request cannot supply any of these.
const DURABLE: bool = cfg!(feature = "web-directory-durable");
const TRIAL: bool = cfg!(feature = "web-directory-trial");
const CONTEXT: &str = if DURABLE {
    "castalia/direct-join/durable-1"
} else if TRIAL {
    "castalia/direct-join-test/trial-2"
} else {
    "castalia/direct-join-test/draft-1"
};
const MAX_NONCE: u64 = if DURABLE {
    u32::MAX as u64
} else if TRIAL {
    15
} else {
    1
};
const TRANSCRIPT_LEN: usize = if DURABLE { 5703 } else { 5706 };
const FEE: u64 = 7383;
const HEIGHT_LIMIT: u64 = 1800;
const PQ_LEN: [u8; 4] = 1952u32.to_le_bytes();
type Id = [u8; 32];

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}

fn derive(domain: &str, fields: &[&[u8]]) -> Id {
    let mut h = blake3::Hasher::new_derive_key(domain);
    for field in fields {
        h.update(field);
    }
    *h.finalize().as_bytes()
}

fn id(field: &Value) -> Result<Id> {
    decode_hex_32(field.as_str().ok_or_else(invalid)?)
}

fn pair(ed: &Id, pq: &[u8; 1952]) -> Id {
    derive("dregg-hybrid-id-v1", &[ed, &PQ_LEN, pq])
}

struct Terms {
    federation: Id,
    genesis: Id,
    payer: Id,
    payer_pair: Id,
    asset: Id,
    nonce: u64,
    previous: Option<Id>,
}

impl Terms {
    fn last_valid_height(&self) -> u64 {
        // Durable nonces are bounded by u32::MAX before the u64 addition.
        if DURABLE {
            self.nonce + HEIGHT_LIMIT
        } else {
            HEIGHT_LIMIT
        }
    }

    fn read(pins: &[u8], expected: &str, nonce: u64, previous: &Value) -> Result<Self> {
        require(pins.len() <= 16384 && hex::encode(Sha256::digest(pins)) == expected)?;
        let p = object(std::str::from_utf8(pins).map_err(closed)?)?;
        let k = &p["kalpis"];
        let ed = id(&k["public_key"])?;
        let mut pq = [0; 1952];
        let encoded = k["ml_dsa_public_key"].as_str().ok_or_else(invalid)?;
        hex::decode_to_slice(encoded, &mut pq).map_err(closed)?;
        require(hex::encode(pq) == encoded)?;
        let asset = *blake3::hash(b"default").as_bytes();
        let payer = derive("dregg-cell-id-v1", &[&ed, &asset]);
        require(id(&k["token_id"])? == asset && id(&k["id"])? == payer && k["balance"] == FEE)?;
        // The opening alone has no previous receipt.
        let previous = match nonce {
            0 if previous.is_null() => None,
            1..=MAX_NONCE => {
                let prior = id(previous)?;
                require(prior != [0; 32])?;
                Some(prior)
            }
            _ => return Err(invalid()),
        };
        Ok(Self {
            federation: id(&p["federation"])?,
            genesis: id(&p["genesis"])?,
            payer,
            payer_pair: pair(&ed, &pq),
            asset,
            nonce,
            previous,
        })
    }
}

struct Founding {
    pair: Id,
    member: Id,
    token: Id,
    cell: Id,
}

impl Founding {
    fn new(ed: &Id, pq: &[u8; 1952]) -> Self {
        let pair = pair(ed, pq);
        let member = derive("castalia-membership-id-v1", &[&pair]);
        let token = derive("castalia-membership-token-v0", &[&member]);
        let cell = derive("dregg-cell-id-v1", &[ed, &token]);
        Self {
            pair,
            member,
            token,
            cell,
        }
    }

    fn creation(&self, ed: &Id, pq: &[u8; 1952]) -> Id {
        derive(
            "dregg-cell-pq-creation-v1",
            &[&self.cell, ed, &self.token, &PQ_LEN, pq],
        )
    }

    fn encode(&self, t: &Terms, ed: &Id, pq: &[u8; 1952], possession: &[u8; 3309]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(TRANSCRIPT_LEN);
        bytes.extend_from_slice(CONTEXT.as_bytes());
        bytes.extend_from_slice(b"\0CreateHybridCell\0");
        for field in [
            t.federation,
            t.genesis,
            t.payer,
            t.payer_pair,
            t.asset,
            self.pair,
            self.member,
            self.token,
            self.cell,
            *ed,
        ] {
            bytes.extend_from_slice(&field);
        }
        bytes.extend_from_slice(pq);
        bytes.extend_from_slice(possession);
        for n in [0, 0, FEE, t.nonce, t.last_valid_height()] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        bytes.extend([0, u8::from(t.previous.is_some())]);
        bytes.extend(t.previous.unwrap_or_default());
        bytes
    }

    fn summary(&self, t: &Terms, digest: &str) -> Value {
        json!({
            "context":CONTEXT, "operation":"CreateHybridCell",
            "member":hex::encode(self.member), "cell":hex::encode(self.cell),
            "owner_pair":hex::encode(self.pair), "payer":hex::encode(t.payer),
            "federation":hex::encode(t.federation), "genesis":hex::encode(t.genesis),
            "fee":FEE, "member_cost":0, "balance":0, "controller_epoch":0,
            "last_valid_height":t.last_valid_height(), "nonce":t.nonce,
            "previous_receipt":t.previous.map(hex::encode), "recovery":"none",
            "review_sha256":digest
        })
    }
}

fn memo(bytes: &[u8], ed: &[u8; 64], pq: &[u8; 3309]) -> String {
    let (domain, version) = if DURABLE {
        ("castalia-direct-approval-durable-v1", "m1")
    } else if TRIAL {
        ("castalia-direct-approval-test-v2", "t2")
    } else {
        ("castalia-direct-approval-test-v1", "d1")
    };
    let digest = derive(domain, &[bytes, ed, pq]);
    format!("castalia/join/{version}/{}", hex::encode(digest))
}

// The feature never adds a native API, even if enabled by a workspace-wide build.
#[cfg(all(
    any(feature = "web-directory-trial", feature = "web-directory-durable"),
    target_arch = "wasm32"
))]
pub(crate) use wasm::Disclosure;
#[cfg(target_arch = "wasm32")]
pub(crate) use wasm::Pending;

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::super::exact;
    use super::*;
    use crate::{OpenedWallet, WebWalletCustody};
    use fips204::traits::Signer as _;
    use rand_core::{OsRng, RngCore};
    use wasm_bindgen::prelude::*;

    const LIFETIME_MS: f64 = 120_000.;
    const REFUSED: &str = "direct_join_refused";

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(catch, js_namespace = performance, js_name = now)]
        fn monotonic() -> core::result::Result<f64, JsValue>;
    }

    struct Clock {
        wall: f64,
        elapsed: f64,
    }

    impl Clock {
        fn read() -> Result<Self> {
            // The origin is the host of the trusted Wallet worker, not the API origin.
            let expected = option_env!("CASTALIA_DIRECT_JOIN_ORIGIN").ok_or_else(invalid)?;
            #[cfg(feature = "chrome-membership-v2")]
            require(
                expected
                    .strip_prefix("chrome-extension://")
                    .is_some_and(|id| {
                        id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
                    }),
            )?;
            #[cfg(not(feature = "chrome-membership-v2"))]
            {
                let origin = url::Url::parse(expected).map_err(closed)?;
                require(
                    origin.origin().ascii_serialization() == expected
                        && (origin.scheme() == "https"
                            || (origin.scheme() == "http"
                                && origin.host_str() == Some("127.0.0.1"))),
                )?;
            }
            let location =
                js_sys::Reflect::get(&js_sys::global(), &"location".into()).map_err(closed)?;
            let actual = js_sys::Reflect::get(&location, &"origin".into()).map_err(closed)?;
            require(actual.as_string().as_deref() == Some(expected))?;
            let wall = js_sys::Date::now();
            let elapsed = monotonic().map_err(closed)?;
            require(wall.is_finite() && wall > 0. && elapsed.is_finite() && elapsed >= 0.)?;
            Ok(Self { wall, elapsed })
        }

        fn expires(&self) -> u64 {
            ((self.wall + LIFETIME_MS) / 1000.) as u64
        }

        fn check(&self) -> Result<()> {
            let now = Self::read()?;
            require(
                now.wall >= self.wall
                    && now.wall < (self.expires() as f64) * 1000.
                    && (0.0..LIFETIME_MS).contains(&(now.elapsed - self.elapsed)),
            )
        }
    }

    pub(crate) struct Pending {
        token: String,
        start: Clock,
        digest: String,
        founding: Founding,
        possession: Box<[u8; 3309]>,
        bytes: Vec<u8>,
    }

    impl Pending {
        fn prepare(wallet: &OpenedWallet, pins: &[u8], raw: &str) -> Result<(Self, String)> {
            let start = Clock::read()?;
            require(raw.len() <= 2048)?;
            let input = object(raw)?;
            exact(
                &input,
                &["nonce", "previous", "ownerEd", "ownerMlCommitment"],
            )?;
            require(
                input["ownerEd"] == wallet.public_key_hex()
                    && input["ownerMlCommitment"] == wallet.ml_dsa_public_key_commitment_hex(),
            )?;
            let terms = Terms::read(
                pins,
                option_env!("CASTALIA_DIRECT_JOIN_PIN_SHA256").ok_or_else(invalid)?,
                input["nonce"].as_u64().ok_or_else(invalid)?,
                &input["previous"],
            )?;
            let ed = wallet.signing_key.verifying_key().to_bytes();
            let pq = &wallet.ml_dsa_public_key;
            let founding = Founding::new(&ed, pq);
            // Needed for the review digest. Never release the possession signature before approval.
            let possession: Box<[u8; 3309]> = wallet
                .sign_dregg_pq(&founding.creation(&ed, pq))?
                .into_boxed_slice()
                .try_into()
                .map_err(closed)?;
            let bytes = founding.encode(&terms, &ed, pq, &possession);
            require(bytes.len() == TRANSCRIPT_LEN)?;
            let digest = hex::encode(Sha256::digest(&bytes));
            let mut random = [0; 32];
            OsRng.try_fill_bytes(&mut random).map_err(closed)?;
            let token = hex::encode(random);
            let preview = json!({"token":token,"expires":start.expires(),
                "summary":founding.summary(&terms, &digest)})
            .to_string();
            start.check()?;
            Ok((
                Self {
                    token,
                    start,
                    digest,
                    founding,
                    possession,
                    bytes,
                },
                preview,
            ))
        }

        fn approve(self, wallet: &OpenedWallet, token: &str, digest: &str) -> Result<String> {
            require(
                self.token == token
                    && self.digest == digest
                    && wallet.dregg_hybrid_id_commitment() == self.founding.pair,
            )?;
            self.start.check()?;
            let pq = wallet
                .ml_dsa_signing_key
                .try_sign_with_rng(&mut OsRng, &self.bytes, CONTEXT.as_bytes())
                .map_err(closed)?;
            let ed = wallet.sign(&self.bytes)?;
            let request = json!({
                "owner":{"ed":wallet.public_key_hex(),"pq":hex::encode(wallet.ml_dsa_public_key),
                    "pair":hex::encode(self.founding.pair),
                    "ml_commitment":wallet.ml_dsa_public_key_commitment_hex()},
                "member":hex::encode(self.founding.member), "cell":hex::encode(self.founding.cell),
                "possession":hex::encode(self.possession.as_ref()),
                "memo":memo(&self.bytes, &ed, &pq), "review_sha256":self.digest,
                "approval":{"ed":hex::encode(ed),"pq":hex::encode(pq)}
            })
            .to_string();
            self.start.check()?;
            Ok(request)
        }
    }

    #[cfg(any(feature = "web-directory-trial", feature = "web-directory-durable"))]
    use super::super::publication::{AUDIENCE, Body, DOMAIN, Fields, Header, Signed};
    #[cfg(any(feature = "web-directory-trial", feature = "web-directory-durable"))]
    pub(crate) struct Disclosure {
        start: Clock,
        token: String,
        digest: String,
        header: Header,
        body: Option<Body>,
    }
    #[cfg(any(feature = "web-directory-trial", feature = "web-directory-durable"))]
    impl Disclosure {
        fn prepare(
            wallet: &OpenedWallet,
            pins: &[u8],
            raw: &str,
            encrypted: &str,
        ) -> Result<(Self, String)> {
            let start = Clock::read()?;
            require(raw.len() <= 4096)?;
            let v = object(raw)?;
            exact(
                &v,
                &[
                    "nonce",
                    "previous",
                    "receipt",
                    "kind",
                    "revision",
                    "predecessor",
                    "operation",
                    "fields",
                ],
            )?;
            let t = Terms::read(
                pins,
                option_env!("CASTALIA_DIRECT_JOIN_PIN_SHA256").ok_or_else(invalid)?,
                v["nonce"].as_u64().ok_or_else(invalid)?,
                &v["previous"],
            )?;
            let f = Founding::new(
                &wallet.signing_key.verifying_key().to_bytes(),
                &wallet.ml_dsa_public_key,
            );
            let mut random = [0; 32];
            OsRng.try_fill_bytes(&mut random).map_err(closed)?;
            let token = hex::encode(random);
            let op = v["operation"].as_str().ok_or_else(invalid)?;
            let body = if op == "withdraw" {
                require(v["fields"].is_null())?;
                None
            } else {
                let fields: Fields = serde_json::from_value(v["fields"].clone()).map_err(closed)?;
                require(json!(fields) == v["fields"] && fields.kind() == v["kind"].as_str())?;
                if fields.project.is_none() && fields.relationship.is_none() {
                    let profile = wallet.open_identity_section(encrypted.as_bytes())?;
                    let saved = crate::portable::parse_unique(&profile).map_err(closed)?;
                    crate::portable::identity(&saved, &wallet.public_key_hex()).map_err(closed)?;

                    for (field, value) in v["fields"].as_object().ok_or_else(invalid)? {
                        require(
                            value.is_string()
                                && *value == saved["subject"]["fields"][field]["value"],
                        )?;
                    }
                }
                OsRng.try_fill_bytes(&mut random).map_err(closed)?;
                let b = Body {
                    salt: hex::encode(random),
                    fields,
                };
                require(b.valid())?;
                Some(b)
            };
            let kind = v["kind"].as_str().ok_or_else(invalid)?;
            let header = Header {
                kind: kind.into(),
                object: super::super::publication::object_id(
                    &hex::encode(t.genesis),
                    &hex::encode(f.member),
                    kind,
                ),
                item: None,
                schema: String::from_utf8(DOMAIN.to_vec()).map_err(closed)?,
                genesis: hex::encode(t.genesis),
                federation: hex::encode(t.federation),
                member: hex::encode(f.member),
                cell: hex::encode(f.cell),
                pair: hex::encode(f.pair),
                receipt: hex::encode(id(&v["receipt"])?),
                epoch: 0,
                audience: AUDIENCE.into(),
                operation: op.into(),
                revision: v["revision"].as_u64().ok_or_else(invalid)?,
                predecessor: if v["predecessor"].is_null() {
                    None
                } else {
                    Some(hex::encode(id(&v["predecessor"])?))
                },
                body: body.as_ref().map(Body::digest),
                created: (start.wall / 1000.) as u64,
                payer: hex::encode(t.payer),
                nonce: t.nonce,
                previous: hex::encode(t.previous.ok_or_else(invalid)?),
                fee: 3606,
            };
            require(header.valid())?;
            let digest = hex::encode(Sha256::digest(header.transcript()));
            let preview=json!({"token":token,"expires":start.expires(),"summary":{"header":header,"fields":v["fields"],"review_sha256":digest}}).to_string();
            start.check()?;
            Ok((
                Self {
                    start,
                    token,
                    digest,
                    header,
                    body,
                },
                preview,
            ))
        }
        fn approve(self, w: &OpenedWallet, token: &str, digest: &str) -> Result<String> {
            require(
                token == self.token
                    && self.digest == digest
                    && self.header.pair == hex::encode(w.dregg_hybrid_id_commitment()),
            )?;
            self.start.check()?;
            let msg = self.header.transcript();
            let ed = hex::encode(w.sign(&msg)?);
            let pq = hex::encode(
                w.ml_dsa_signing_key
                    .try_sign_with_rng(&mut OsRng, &msg, DOMAIN)
                    .map_err(closed)?,
            );
            self.start.check()?;
            Ok(json!({"join":null,"publication":Signed{header:self.header,ed,pq},"body":self.body}).to_string())
        }
    }
    // Both hosts operate on their own unlocked session. No key or signing handle crosses hosts.
    macro_rules! directory_operations {
        ($host:ident) => {
            #[cfg(any(feature = "web-directory-trial", feature = "web-directory-durable"))]
            #[wasm_bindgen]
            impl $host {
                #[wasm_bindgen(js_name=directoryMember)]
                pub fn directory_member(&self) -> core::result::Result<String, JsValue> {
                    Clock::read().map_err(|_| REFUSED)?;
                    let w = self.inner.as_ref().ok_or(REFUSED)?;
                    Ok(hex::encode(
                        Founding::new(
                            &w.signing_key.verifying_key().to_bytes(),
                            &w.ml_dsa_public_key,
                        )
                        .member,
                    ))
                }
                #[wasm_bindgen(js_name=preparePublication)]
                pub fn prepare_publication(
                    &mut self,
                    pins: &[u8],
                    terms: &str,
                    profile: &str,
                ) -> core::result::Result<String, JsValue> {
                    self.cancel_direct_join();
                    let (d, preview) = Disclosure::prepare(
                        self.inner.as_ref().ok_or(REFUSED)?,
                        pins,
                        terms,
                        profile,
                    )
                    .map_err(|_| REFUSED)?;
                    self.disclosure = Some(d);
                    Ok(preview)
                }
                #[wasm_bindgen(js_name=approvePublication)]
                pub fn approve_publication(
                    &mut self,
                    token: &str,
                    digest: &str,
                ) -> core::result::Result<String, JsValue> {
                    let pending = self.disclosure.take();
                    self.cancel_direct_join();
                    pending
                        .ok_or(REFUSED)?
                        .approve(self.inner.as_ref().ok_or(REFUSED)?, token, digest)
                        .map_err(|_| REFUSED.into())
                }
            }
            #[wasm_bindgen]
            impl $host {
                /// Prepare a single private Join using an independently verified tip.
                #[wasm_bindgen(js_name = prepareDirectJoin)]
                pub fn prepare_direct_join(
                    &mut self,
                    pins: &[u8],
                    terms: &str,
                ) -> core::result::Result<String, JsValue> {
                    self.cancel_direct_join();
                    let wallet = self.inner.as_ref().ok_or(REFUSED)?;
                    let (pending, preview) =
                        Pending::prepare(wallet, pins, terms).map_err(|_| REFUSED)?;
                    self.join = Some(pending);
                    Ok(preview)
                }

                /// Consume even on refusal. The trusted owner UI must explicitly approve the exact preview.
                #[wasm_bindgen(js_name = approveDirectJoin)]
                pub fn approve_direct_join(
                    &mut self,
                    token: &str,
                    reviewed_sha256: &str,
                ) -> core::result::Result<String, JsValue> {
                    let pending = self.join.take();
                    self.cancel_direct_join();
                    let pending = pending.ok_or(REFUSED)?;
                    let wallet = self.inner.as_ref().ok_or(REFUSED)?;
                    pending
                        .approve(wallet, token, reviewed_sha256)
                        .map_err(|_| REFUSED.into())
                }

                #[wasm_bindgen(js_name = cancelDirectJoin)]
                pub fn cancel_direct_join(&mut self) {
                    self.join = None;
                    #[cfg(any(feature = "web-directory-trial", feature = "web-directory-durable"))]
                    {
                        self.disclosure = None;
                    }
                }
            }
        };
    }
    directory_operations!(WebWalletCustody);
    #[cfg(feature = "chrome-membership-v2")]
    use crate::WasmWallet;
    #[cfg(feature = "chrome-membership-v2")]
    directory_operations!(WasmWallet);
}

#[test]
fn profile_bounds_and_review_are_consistent() {
    let ed = [1; 32];
    let pq = [2; 1952];
    let asset = *blake3::hash(b"default").as_bytes();
    let payer = derive("dregg-cell-id-v1", &[&ed, &asset]);
    let pins = serde_json::to_vec(&json!({
        "genesis": "11".repeat(32), "federation": "22".repeat(32),
        "kalpis": {"public_key":hex::encode(ed), "ml_dsa_public_key":hex::encode(pq),
            "token_id":hex::encode(asset), "id":hex::encode(payer), "balance":7383}
    }))
    .unwrap();
    let digest = hex::encode(Sha256::digest(&pins));
    let read = |n, previous: &Value| Terms::read(&pins, &digest, n, previous);
    let prior = json!("aa".repeat(32));
    assert!(read(0, &prior).is_err());
    for bad in [
        Value::Null,
        json!("00".repeat(32)),
        json!("AA".repeat(32)),
        json!("01".repeat(31)),
    ] {
        assert!(read(1, &bad).is_err());
    }
    let founding = Founding::new(&ed, &pq);
    assert_ne!(founding.creation(&ed, &pq), [0; 32]);
    for n in [
        0,
        1,
        2,
        15,
        16,
        17,
        127,
        128,
        4_294_967_295,
        4_294_967_296,
        u64::MAX,
    ] {
        let terms = read(n, if n == 0 { &Value::Null } else { &prior });
        let limit = if DURABLE {
            4_294_967_295
        } else if TRIAL {
            15
        } else {
            1
        };
        assert_eq!(terms.is_ok(), n <= limit, "nonce {n}");
        let Ok(t) = terms else { continue };
        let bytes = founding.encode(&t, &ed, &pq, &[0; 3309]);
        assert_eq!(bytes.len(), TRANSCRIPT_LEN);
        let height = if DURABLE { n + 1800 } else { 1800 };
        assert_eq!(
            &bytes[bytes.len() - 42..bytes.len() - 34],
            &height.to_le_bytes()
        );
        assert_eq!(founding.summary(&t, "test")["last_valid_height"], height);
        let tag = if DURABLE {
            "m1"
        } else if TRIAL {
            "t2"
        } else {
            "d1"
        };
        assert!(memo(&bytes, &[0; 64], &[0; 3309]).starts_with(&format!("castalia/join/{tag}/")));
    }
}

// Rebuild all frozen bytes from public synthetic inputs, without loading a private key.
#[cfg(all(
    test,
    not(any(feature = "web-directory-trial", feature = "web-directory-durable"))
))]
#[test]
#[ignore = "set DREGG_ROOT to the pinned public test fixtures"]
fn frozen_direct_join() {
    use ed25519_dalek::{Signature, VerifyingKey};
    use fips204::{
        ml_dsa_65,
        traits::{SerDes, Verifier},
    };
    fn field<const N: usize>(v: &Value) -> [u8; N] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }
    let root = std::path::PathBuf::from(std::env::var("DREGG_ROOT").unwrap());
    let read = |name: &str| std::fs::read(root.join(name)).unwrap();
    let vectors = read("membership/fixtures/approval-draft-1.json");
    assert_eq!(
        hex::encode(Sha256::digest(&vectors)),
        "53b4667bc981611558cecf1ee0740493a4e44a1df07a2af900bc9221261512ad"
    );
    let fixture: Value = serde_json::from_slice(&vectors).unwrap();
    let mut changes = 0;
    for v in fixture["vectors"].as_array().unwrap() {
        let tag = v["fixture"].as_str().unwrap();
        let i = v["turn_index"].as_u64().unwrap();
        let pins = read(&format!("ops/direct/pins-{tag}.json"));
        let expected = match tag {
            "99b61e050dfc" => "719d712eb55330676cf9a599713272b1205d90f9d8067f1f3cd16aaef4dea33f",
            "67e6209e96ce" => "6461f072684a05b04535cf4815087368be1848db46e7ce3bf7416ac88bbf621e",
            _ => panic!("unexpected fixture"),
        };
        let terms = Terms::read(&pins, expected, i, &v["previous_receipt"]).unwrap();
        let bundle: Value =
            serde_json::from_slice(&read(&format!("membership/fixtures/direct-{tag}.json")))
                .unwrap();
        let req = &bundle["turns"][i as usize]["request"];
        let ed = field(&req["owner"]["ed"]);
        let pq = field(&req["owner"]["pq"]);
        let founding = Founding::new(&ed, &pq);
        let proof = field(&req["possession"]);
        let key = ml_dsa_65::PublicKey::try_from_bytes(pq).unwrap();
        assert!(key.verify(
            &founding.creation(&ed, &pq),
            &proof,
            crate::DREGG_HYBRID_TURN_PQ_CONTEXT
        ));
        let bytes = founding.encode(&terms, &ed, &pq, &proof);
        assert_eq!(hex::encode(&bytes), v["transcript_hex"]);
        assert_eq!(bytes.len(), 5706);
        let digest = hex::encode(Sha256::digest(&bytes));
        assert_eq!(digest, v["sha256"]);
        assert_eq!(founding.summary(&terms, &digest)["member"], v["member"]);
        let sig = field(&req["approval"]["ed"]);
        let ml = field(&req["approval"]["pq"]);
        assert_eq!(memo(&bytes, &sig, &ml), v["memo"]);
        let verify = |b: &[u8]| {
            (
                VerifyingKey::from_bytes(&ed)
                    .unwrap()
                    .verify_strict(b, &Signature::from_bytes(&sig))
                    .is_ok(),
                key.verify(b, &ml, CONTEXT.as_bytes()),
            )
        };
        assert_eq!(verify(&bytes), (true, true));
        for mutation in v["reject_with_original_signatures"].as_array().unwrap() {
            let mut altered = bytes.clone();
            altered[mutation["xor_index"].as_u64().unwrap() as usize] ^=
                mutation["xor_mask"].as_u64().unwrap() as u8;
            assert_eq!(hex::encode(Sha256::digest(&altered)), mutation["sha256"]);
            assert_eq!(verify(&altered), (false, false));
            changes += 1;
        }
    }
    assert_eq!(changes, 80);
}
