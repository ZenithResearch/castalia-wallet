// Shared by verification-core and the Web Wallet trial. The wire transcript is
// ordered, typed Serde JSON (UTF-8, no whitespace, no maps, no floats).
use serde::{Deserialize, Serialize};
// Profiles are fixed by the build. v4 is the public Directory profile on the
// production history; v2/v3 remain the Halifax trial and durable profiles.
pub const PUBLIC: bool = cfg!(feature = "web-directory-public");
pub const DOMAIN: &[u8] = if PUBLIC {
    b"castalia.directory-object.v4"
} else if cfg!(feature = "web-directory-durable") {
    b"castalia.directory-object.v3"
} else {
    b"castalia.directory-object.v2"
};
const MAX_NONCE: u64 = if PUBLIC || cfg!(feature = "web-directory-durable") {
    u32::MAX as u64
} else {
    15
};
pub const AUDIENCE: &str = if PUBLIC { "public" } else { "halifax-invited" };
// PROVISIONAL for v4: the stock fee measured for the Model B publication turn.
// The production-profile fee must be measured on unmodified Dregg before release.
pub const FEE: u64 = 3606;
pub fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
pub fn canonical<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("string and integer record")
}
pub fn hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|x| x.is_ascii_digit() || matches!(x, b'a'..=b'f'))
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Fields {
    #[serde(rename = "displayName", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<Project>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<Relationship>,
    // v4 only. Absent fields are not serialized, so v2/v3 bytes are unchanged.
    #[serde(rename = "givenName", skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub title: String,
    pub description: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Relationship {
    pub project: String,
    pub member: String,
    pub role: String,
}
pub fn object_id(genesis: &str, member: &str, kind: &str) -> String {
    digest(&canonical(&("castalia.object.v1", genesis, member, kind)))
}
impl Fields {
    pub fn kind(&self) -> Option<&'static str> {
        match (
            &self.display_name,
            &self.headline,
            &self.project,
            &self.relationship,
            &self.given_name,
        ) {
            (Some(_), None, None, None, None) => Some("displayName"),
            (None, Some(_), None, None, None) => Some("headline"),
            (None, None, Some(_), None, None) => Some("project"),
            (None, None, None, Some(_), None) => Some("relationship"),
            (None, None, None, None, Some(_)) if PUBLIC => Some("givenName"),
            _ => None,
        }
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub salt: String,
    pub fields: Fields,
}
impl Body {
    pub fn valid(&self) -> bool {
        let valid = |s: &String, n| {
            !s.is_empty() && s.trim()==s && s.chars().count()<=n &&
   !s.chars().any(|c| c.is_control()||matches!(c,'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
        };
        hex32(&self.salt)
            && self.salt != "0".repeat(64)
            && canonical(self).len() <= 653
            && self.fields.kind().is_some()
            && self
                .fields
                .project
                .as_ref()
                .is_none_or(|p| valid(&p.title, 80) && valid(&p.description, 360))
            && self
                .fields
                .relationship
                .as_ref()
                .is_none_or(|r| hex32(&r.member) && hex32(&r.project) && valid(&r.role, 64))
            && self
                .fields
                .display_name
                .as_ref()
                .is_none_or(|s| valid(s, 80))
            && self.fields.headline.as_ref().is_none_or(|s| valid(s, 160))
            && self.fields.given_name.as_ref().is_none_or(|s| valid(s, 80))
    }
    pub fn digest(&self) -> String {
        digest(&canonical(self))
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub schema: String,
    pub kind: String,
    pub object: String,
    pub genesis: String,
    pub federation: String,
    pub member: String,
    pub cell: String,
    pub pair: String,
    pub receipt: String,
    pub epoch: u64,
    pub audience: String,
    pub operation: String,
    pub revision: u64,
    pub predecessor: Option<String>,
    pub body: Option<String>,
    pub created: u64,
    pub payer: String,
    pub nonce: u64,
    pub previous: String,
    pub fee: u64,
}
impl Header {
    pub fn transcript(&self) -> Vec<u8> {
        [DOMAIN, b"\0", &canonical(self)].concat()
    }
    pub fn valid(&self) -> bool {
        self.schema.as_bytes() == DOMAIN
            && self.audience == AUDIENCE
            && self.epoch == 0
            && self.fee == FEE
            && (matches!(
                self.kind.as_str(),
                "displayName" | "headline" | "project" | "relationship"
            ) || (PUBLIC && self.kind == "givenName"))
            && self.object == object_id(&self.genesis, &self.member, &self.kind)
            && (1..=MAX_NONCE).contains(&self.nonce)
            && (1..=self.nonce).contains(&self.revision)
            && (1..=9_007_199_254_740_991).contains(&self.created)
            && [
                &self.genesis,
                &self.federation,
                &self.member,
                &self.cell,
                &self.pair,
                &self.receipt,
                &self.payer,
                &self.previous,
            ]
            .iter()
            .all(|x| hex32(x))
            && (self.revision == 1) == self.predecessor.is_none()
            && self.predecessor.as_ref().is_none_or(|x| hex32(x))
            && match self.operation.as_str() {
                "withdraw" => self.revision > 1 && self.body.is_none(),
                "publish" | "replace" => self.body.as_ref().is_some_and(|x| hex32(x)),
                _ => false,
            }
    }
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub header: Header,
    pub ed: String,
    pub pq: String,
}
impl Signed {
    // The verifier also uses this shared type. Indexing signed IDs belongs to the verifier.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub fn id(&self) -> String {
        digest(&canonical(self))
    }
}
#[test]
fn disclosure_is_bounded_and_salted() {
    let b: Body = serde_json::from_value(
        serde_json::json!({"salt":"11".repeat(32),"fields":{"displayName":"River"}}),
    )
    .unwrap();
    assert!(b.valid());
    let mut other = b.clone();
    other.salt = "aa".repeat(32);
    assert_ne!(b.digest(), other.digest());
    for name in ["", " River", "A\nB", "\u{202e}Z", &"X".repeat(81)] {
        other.fields.display_name = Some(name.into());
        assert!(!other.valid());
    }
    assert!(serde_json::from_str::<Fields>(r#"{"biography":"private"}"#).is_err());
    assert!(serde_json::from_str::<Fields>(r#"{"headline":"a","headline":"b"}"#).is_err());
}

#[test]
fn header_profile_is_fixed_by_the_build() {
    let durable = PUBLIC || cfg!(feature = "web-directory-durable");
    let (schema, other) = if PUBLIC {
        (
            "castalia.directory-object.v4",
            "castalia.directory-object.v3",
        )
    } else if durable {
        (
            "castalia.directory-object.v3",
            "castalia.directory-object.v2",
        )
    } else {
        (
            "castalia.directory-object.v2",
            "castalia.directory-object.v3",
        )
    };
    let id = "33".repeat(32);
    let mut h: Header = serde_json::from_value(serde_json::json!({
        "schema":schema, "kind":"headline", "object":object_id(&id,&id,"headline"),
        "genesis":id, "federation":id, "member":id, "cell":id, "pair":id, "receipt":id,
        "epoch":0, "audience":AUDIENCE, "operation":"publish", "revision":1,
        "predecessor":null, "body":id, "created":1, "payer":id, "nonce":1, "previous":id, "fee":3606
    }))
    .unwrap();
    assert!(h.transcript().starts_with(format!("{schema}\0").as_bytes()));
    for nonce in [0, 1, 15, 16, 17, 127, 128, 4_294_967_295, 4_294_967_296] {
        h.nonce = nonce;
        assert_eq!(
            h.valid(),
            (1..=if durable { 4_294_967_295 } else { 15 }).contains(&nonce)
        );
    }
    h.nonce = 1;
    h.schema = other.to_owned();
    assert!(!h.valid());
    h.schema = schema.to_owned();
    h.audience = if PUBLIC { "halifax-invited" } else { "public" }.to_owned();
    assert!(!h.valid());
    h.audience = AUDIENCE.to_owned();
    h.kind = "givenName".to_owned();
    h.object = object_id(&id, &id, "givenName");
    assert_eq!(h.valid(), PUBLIC);
    h.kind = "headline".to_owned();
    h.object = object_id(&id, &id, "headline");
    assert!(h.valid());
    let s = Signed {
        header: h,
        ed: "00".repeat(64),
        pq: "00".repeat(3309),
    };
    assert!(hex32(&s.id()));
}
#[test]
fn given_name_is_public_profile_only() {
    let b: Body = serde_json::from_value(
        serde_json::json!({"salt":"11".repeat(32),"fields":{"givenName":"Synthetic"}}),
    )
    .unwrap();
    assert_eq!(b.valid(), PUBLIC);
    assert_eq!(b.fields.kind(), PUBLIC.then_some("givenName"));
    // Exactly one field per object, including the new kind.
    let two: Body = serde_json::from_value(serde_json::json!({
        "salt":"11".repeat(32),"fields":{"givenName":"Synthetic","displayName":"River"}
    }))
    .unwrap();
    assert!(!two.valid());
    let mut other = b.clone();
    for name in ["", " Synthetic", "A\nB", "\u{202e}Z", &"X".repeat(81)] {
        other.fields.given_name = Some(name.into());
        assert!(!other.valid());
    }
    // Existing kinds serialize exactly as before (no givenName key).
    let old: Body = serde_json::from_value(
        serde_json::json!({"salt":"11".repeat(32),"fields":{"displayName":"River"}}),
    )
    .unwrap();
    assert_eq!(
        canonical(&old),
        format!(
            r#"{{"salt":"{}","fields":{{"displayName":"River"}}}}"#,
            "11".repeat(32)
        )
        .into_bytes()
    );
}
