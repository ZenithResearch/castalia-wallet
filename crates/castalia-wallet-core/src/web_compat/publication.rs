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
// The sponsor turn carries the payload (115-byte prefix, then the canonical
// body) in N 32-byte field writes. Every claim that fits 24 writes keeps the
// exact bytes, keys and fee it always had. Longer v4 claims use up to 1024
// further writes. Measured on stock Dregg 83908efd: fee(N) = 678 + 122 * N
// (N = 24, 48, 129, 505 executed and debited exactly).
pub const PREFIX: usize = 115;
pub const BASE_CHUNKS: usize = 24;
pub const MAX_EXTRA: usize = if PUBLIC { 1024 } else { 0 };
pub const MAX_BODY: usize = if PUBLIC {
    32 * (BASE_CHUNKS + MAX_EXTRA) - PREFIX
} else {
    653
};
/// fee(24): every short claim, and the only fee outside the v4 profile.
pub const FEE: u64 = 3606;
pub const fn fee(chunks: usize) -> u64 {
    678 + 122 * chunks as u64
}
/// Field writes for a canonical optional body of `len` bytes.
pub const fn chunks(len: usize) -> usize {
    let n = (PREFIX + len).div_ceil(32);
    if n < BASE_CHUNKS { BASE_CHUNKS } else { n }
}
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
/// The exact fee a header must carry for this body (withdrawals: None).
pub fn fee_for(body: Option<&Body>) -> u64 {
    fee(chunks(canonical(&body).len()))
}

// Kinds. Text kinds have one object per member. Role, affiliation and
// journal items each have their own object, named by a random item id.
// Halifax "project" and "relationship" (a project edge) are unchanged.
pub const TEXT_KINDS: [&str; 7] = [
    "displayName",
    "givenName",
    "familyName",
    "headline",
    "biography",
    "website",
    "orcid",
];
/// Item kinds and the profile maximum of active public items of each.
pub const ITEM_KINDS: [(&str, usize); 3] = [("role", 12), ("affiliation", 12), ("journal", 24)];
pub fn item_cap(kind: &str) -> Option<usize> {
    ITEM_KINDS.iter().find(|(k, _)| *k == kind).map(|(_, n)| *n)
}
/// Kinds this build publishes.
pub fn known_kind(kind: &str) -> bool {
    matches!(
        kind,
        "displayName" | "headline" | "project" | "relationship"
    ) || (PUBLIC && (TEXT_KINDS.contains(&kind) || item_cap(kind).is_some()))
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
    #[serde(rename = "familyName", skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub biography: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orcid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affiliation: Option<Affiliation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal: Option<Journal>,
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
// The profile item shapes (zenith.identity-section.v1) without "disclosure".
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub role: String,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Affiliation {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub department: String,
    pub position: String,
    pub identifier: String,
    pub website: String,
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub relationship: String,
    pub identifier: String,
    pub website: String,
}
pub fn object_id(genesis: &str, member: &str, kind: &str) -> String {
    digest(&canonical(&("castalia.object.v1", genesis, member, kind)))
}
/// One role, affiliation or journal item: its own object and chain.
pub fn item_object_id(genesis: &str, member: &str, kind: &str, item: &str) -> String {
    digest(&canonical(&(
        "castalia.object.v1",
        genesis,
        member,
        kind,
        item,
    )))
}
impl Fields {
    pub fn kind(&self) -> Option<&'static str> {
        let present = [
            ("displayName", self.display_name.is_some()),
            ("headline", self.headline.is_some()),
            ("project", self.project.is_some()),
            ("relationship", self.relationship.is_some()),
            ("givenName", self.given_name.is_some()),
            ("familyName", self.family_name.is_some()),
            ("biography", self.biography.is_some()),
            ("website", self.website.is_some()),
            ("orcid", self.orcid.is_some()),
            ("role", self.role.is_some()),
            ("affiliation", self.affiliation.is_some()),
            ("journal", self.journal.is_some()),
        ];
        let mut set = present.iter().filter(|(_, p)| *p);
        match (set.next(), set.next()) {
            (Some((k, _)), None) if known_kind(k) => Some(k),
            _ => None,
        }
    }
}
// Public display text: non-empty, trimmed, no controls (a biography may hold
// line feeds), no bidi or invisible format characters. Profile limits count
// UTF-16 units, exactly as the saved profile does. Nothing is ever cut.
fn text_ok(s: &str, max: usize, lines: bool) -> bool {
    let units = if PUBLIC {
        s.encode_utf16().count()
    } else {
        s.chars().count()
    };
    !s.is_empty()
        && s.trim() == s
        && units <= max
        && !s.chars().any(|c| {
            (c.is_control() && !(lines && c == '\n'))
                || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}
fn optional_ok(s: &str, max: usize) -> bool {
    s.is_empty() || text_ok(s, max, false)
}
fn https_ok(s: &str) -> bool {
    s.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(['/', '?', '#', '@', ':']))
        && text_ok(s, 320, false)
        && !s.chars().any(char::is_whitespace)
}
fn orcid_ok(s: &str) -> bool {
    s.len() == 19
        && s.bytes().enumerate().all(|(i, b)| {
            if [4, 9, 14].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (i == 18 && b == b'X')
            }
        })
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub salt: String,
    pub fields: Fields,
}
impl Body {
    pub fn valid(&self) -> bool {
        let f = &self.fields;
        let (short, long) = if PUBLIC { (320, 320) } else { (80, 160) };
        hex32(&self.salt)
            && self.salt != "0".repeat(64)
            && canonical(self).len() <= MAX_BODY
            && f.kind().is_some()
            && f.project
                .as_ref()
                .is_none_or(|p| text_ok(&p.title, 80, false) && text_ok(&p.description, 360, false))
            && f.relationship.as_ref().is_none_or(|r| {
                hex32(&r.member) && hex32(&r.project) && text_ok(&r.role, 64, false)
            })
            && f.display_name
                .as_ref()
                .is_none_or(|s| text_ok(s, short, false))
            && f.headline.as_ref().is_none_or(|s| text_ok(s, long, false))
            && f.given_name.as_ref().is_none_or(|s| text_ok(s, 320, false))
            && f.family_name
                .as_ref()
                .is_none_or(|s| text_ok(s, 320, false))
            && f.biography.as_ref().is_none_or(|s| text_ok(s, 4000, true))
            && f.website.as_ref().is_none_or(|s| https_ok(s))
            && f.orcid.as_ref().is_none_or(|s| orcid_ok(s))
            && f.role.as_ref().is_none_or(|r| text_ok(&r.role, 80, false))
            && f.affiliation.as_ref().is_none_or(|a| {
                a.kind == "AcademicInstitution"
                    && text_ok(&a.name, 240, false)
                    && [&a.department, &a.position, &a.identifier]
                        .iter()
                        .all(|s| optional_ok(s, 240))
                    && (a.website.is_empty() || https_ok(&a.website))
            })
            && f.journal.as_ref().is_none_or(|j| {
                j.kind == "Journal"
                    && matches!(
                        j.relationship.as_str(),
                        "Author" | "Editor" | "Reviewer" | "Contributor"
                    )
                    && text_ok(&j.name, 240, false)
                    && optional_ok(&j.identifier, 240)
                    && (j.website.is_empty() || https_ok(&j.website))
            })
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
    // v4 item kinds only. Absent otherwise and then never serialized, so every
    // v2/v3 and v4 text-kind transcript keeps its exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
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
    /// Where this object's head is kept: the kind, or kind:item for items.
    pub fn slot(&self) -> String {
        slot(&self.kind, self.item.as_deref())
    }
    pub fn valid(&self) -> bool {
        let item_kind = item_cap(&self.kind).is_some();
        let object = match &self.item {
            Some(item) => item_object_id(&self.genesis, &self.member, &self.kind, item),
            None => object_id(&self.genesis, &self.member, &self.kind),
        };
        self.schema.as_bytes() == DOMAIN
            && self.audience == AUDIENCE
            && self.epoch == 0
            && (FEE..=fee(BASE_CHUNKS + MAX_EXTRA)).contains(&self.fee)
            && (self.fee - fee(0)) % 122 == 0
            && known_kind(&self.kind)
            && self.item.is_some() == item_kind
            && self
                .item
                .as_ref()
                .is_none_or(|x| hex32(x) && *x != "0".repeat(64))
            && self.object == object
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
pub fn slot(kind: &str, item: Option<&str>) -> String {
    match item {
        Some(item) => format!("{kind}:{item}"),
        None => kind.to_owned(),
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
    let over = "X".repeat(if PUBLIC { 321 } else { 81 });
    for name in ["", " River", "A\nB", "\u{202e}Z", &over] {
        other.fields.display_name = Some(name.into());
        assert!(!other.valid());
    }
    assert!(serde_json::from_str::<Fields>(r#"{"nationality":"private"}"#).is_err());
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
    for name in ["", " Synthetic", "A\nB", "\u{202e}Z", &"X".repeat(321)] {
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

#[cfg(test)]
fn body(fields: serde_json::Value) -> Body {
    serde_json::from_value(serde_json::json!({"salt": "11".repeat(32), "fields": fields})).unwrap()
}

#[test]
fn every_profile_category_is_a_v4_kind_only() {
    let cases = [
        serde_json::json!({"familyName": "Ōkawa-Nguyễn"}),
        serde_json::json!({"biography": "Line one.\nLine \"two\" \\ <script>"}),
        serde_json::json!({"website": "https://example.org/a?b=c#d"}),
        serde_json::json!({"orcid": "0000-0002-1825-009X"}),
        serde_json::json!({"role": {"role": "Reviewer"}}),
        serde_json::json!({"affiliation": {"type": "AcademicInstitution", "name": "Université Laval",
            "department": "", "position": "Professor", "identifier": "", "website": ""}}),
        serde_json::json!({"journal": {"type": "Journal", "name": "Synthetic Letters",
            "relationship": "Editor", "identifier": "1234-5678", "website": "https://example.org"}}),
    ];
    for c in cases {
        let b = body(c.clone());
        assert_eq!(b.valid(), PUBLIC, "{c}");
        assert_eq!(b.fields.kind().is_some(), PUBLIC);
    }
    if !PUBLIC {
        return;
    }
    // Exactly one claim per object; unknown or mistyped members are refused.
    assert!(
        !body(serde_json::json!({"role": {"role": "A"}, "orcid": "0000-0002-1825-009X"})).valid()
    );
    for bad in [
        r#"{"salt":"11","fields":{"role":{"role":"A","disclosure":"selected"}}}"#,
        r#"{"salt":"11","fields":{"affiliation":{"type":"AcademicInstitution","name":"A"}}}"#,
    ] {
        assert!(serde_json::from_str::<Body>(bad).is_err());
    }
    let refused = [
        serde_json::json!({"website": "http://example.org"}),
        serde_json::json!({"website": "https://"}),
        serde_json::json!({"website": "https://exa mple.org"}),
        serde_json::json!({"orcid": "0000-0002-1825-009x"}),
        serde_json::json!({"orcid": "0000000218250097"}),
        serde_json::json!({"role": {"role": ""}}),
        serde_json::json!({"role": {"role": "R".repeat(81)}}),
        serde_json::json!({"biography": "a\r\nb"}),
        serde_json::json!({"biography": "a\u{202e}b"}),
        serde_json::json!({"biography": "\nleading"}),
        serde_json::json!({"affiliation": {"type": "Company", "name": "A", "department": "",
            "position": "", "identifier": "", "website": ""}}),
        serde_json::json!({"affiliation": {"type": "AcademicInstitution", "name": "", "department": "",
            "position": "", "identifier": "", "website": ""}}),
        serde_json::json!({"journal": {"type": "Journal", "name": "J", "relationship": "Owner",
            "identifier": "", "website": ""}}),
    ];
    for c in refused {
        assert!(!body(c.clone()).valid(), "{c}");
    }
}

#[test]
fn profile_limits_count_utf16_and_are_never_cut() {
    if !PUBLIC {
        return;
    }
    // 4000 UTF-16 units: the largest biography (three-byte characters).
    let bmp = "語".repeat(4000);
    let b = body(serde_json::json!({ "biography": bmp }));
    assert!(b.valid());
    let len = canonical(&b).len();
    assert!(len > 12_000 && len <= MAX_BODY);
    assert_eq!(chunks(len), (PREFIX + len).div_ceil(32));
    assert_eq!(fee_for(Some(&b)), fee(chunks(len)));
    // 2000 astral characters are 4000 units; one more is refused, not cut.
    assert!(body(serde_json::json!({"biography": "𝄞".repeat(2000)})).valid());
    assert!(!body(serde_json::json!({"biography": "𝄞".repeat(2000) + "a"})).valid());
    assert!(!body(serde_json::json!({"biography": "a".repeat(4001)})).valid());
    // Escaping counts: quotes and backslashes double in the canonical body.
    let q = body(serde_json::json!({"biography": "\"\\".repeat(2000)}));
    assert!(q.valid());
    assert_eq!(
        canonical(&q).len(),
        8000 + canonical(&body(serde_json::json!({"biography": ""}))).len()
    );
    // Short claims keep the fixed 24 writes and the fee they always had.
    let short = body(serde_json::json!({"givenName": "River"}));
    assert_eq!(fee_for(Some(&short)), FEE);
    assert_eq!(fee_for(None), FEE);
    assert_eq!(chunks(653), 24);
    assert_eq!(chunks(654), 25);
    assert_eq!(fee(48), 6534);
    assert_eq!(fee(129), 16416);
    assert_eq!(fee(505), 62288);
}

#[test]
fn item_headers_carry_an_item_and_text_headers_keep_their_bytes() {
    let id = "33".repeat(32);
    let text: Header = serde_json::from_value(serde_json::json!({
        "schema": std::str::from_utf8(DOMAIN).unwrap(), "kind": "headline", "object": object_id(&id, &id, "headline"),
        "genesis": id, "federation": id, "member": id, "cell": id, "pair": id, "receipt": id,
        "epoch": 0, "audience": AUDIENCE, "operation": "publish", "revision": 1,
        "predecessor": null, "body": id, "created": 1, "payer": id, "nonce": 1, "previous": id, "fee": 3606
    }))
    .unwrap();
    assert!(text.valid());
    assert!(
        !String::from_utf8(canonical(&text))
            .unwrap()
            .contains("\"item\"")
    );
    let mut h = text.clone();
    h.kind = "role".into();
    h.object = object_id(&id, &id, "role");
    assert!(!h.valid(), "an item kind without an item");
    let item = "44".repeat(32);
    h.item = Some(item.clone());
    h.object = item_object_id(&id, &id, "role", &item);
    assert_eq!(h.valid(), PUBLIC);
    assert_eq!(h.slot(), format!("role:{item}"));
    let mut t = text.clone();
    t.item = Some(item.clone());
    assert!(!t.valid(), "a text kind with an item");
    h.item = Some("00".repeat(32));
    h.object = item_object_id(&id, &id, "role", &"00".repeat(32));
    assert!(!h.valid());
    // Fees: fee(N) only, and only up to 1048 writes in v4.
    let mut f = text.clone();
    for (fee_value, ok) in [
        (3605, false),
        (3607, false),
        (3728, PUBLIC),
        (fee(1048), PUBLIC),
        (fee(1049), false),
    ] {
        f.fee = fee_value;
        assert_eq!(f.valid(), ok, "fee {fee_value}");
    }
}
