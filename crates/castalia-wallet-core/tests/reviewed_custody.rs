//! Reviewed signing: one review binds exact bytes, one approval signs them once.
use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use castalia_wallet_core::{
    CardanoFundingNetworkV1, OpenedWallet, import_wallet, reviewed_custody::ReviewedCustody,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const TAG: &str = "example/reviewed-signature/v1";

fn fixture_wallet() -> OpenedWallet {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/castalia-wallet-custody-v1.vector.json"
    ))
    .unwrap();
    import_wallet(
        &serde_json::to_vec(&vector["container"]).unwrap(),
        vector["inputs"]["passphraseUnicode"].as_str().unwrap(),
    )
    .unwrap()
}

fn verify(public_key: &str, message: &[u8], signature: &[u8]) -> bool {
    let key: [u8; 32] = hex::decode(public_key).unwrap().try_into().unwrap();
    let signature: [u8; 64] = signature.try_into().unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(message, &Signature::from_bytes(&signature))
        .is_ok()
}

fn blake2b256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).unwrap();
    hasher.update(bytes);
    let mut digest = [0; 32];
    hasher.finalize_variable(&mut digest).unwrap();
    digest
}

fn tagged(tag: &str, rest: &[u8]) -> Vec<u8> {
    [tag.as_bytes(), &[0], rest].concat()
}

// A small CBOR writer for test bodies.
fn head(major: u8, n: u64) -> Vec<u8> {
    let major = major << 5;
    match n {
        0..=23 => vec![major | n as u8],
        24..=0xff => vec![major | 24, n as u8],
        0x100..=0xffff => [vec![major | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![major | 26], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![major | 27], n.to_be_bytes().to_vec()].concat(),
    }
}
fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}
fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}
fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}
fn set(items: &[Vec<u8>]) -> Vec<u8> {
    [head(6, 258), array(items)].concat()
}
fn map(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend(uint(*key));
        out.extend(value);
    }
    out
}
fn reference(byte: u8, index: u64) -> Vec<u8> {
    array(&[bytes(&[byte; 32]), uint(index)])
}
fn address(header: u8, key_hash: &[u8]) -> Vec<u8> {
    bytes(&[&[header], key_hash].concat())
}

type Fields = Vec<(u64, Vec<u8>)>;

/// A plain payment from the wallet: one input, a payment and change.
fn payment(key_hash: &[u8], network_id: u64) -> Fields {
    let header = 0x60 | network_id as u8;
    vec![
        (0, set(&[reference(0x11, 0)])),
        (
            1,
            array(&[
                array(&[address(header, &[0x22; 28]), uint(3_000_000)]),
                array(&[address(header, key_hash), uint(6_800_000)]),
            ]),
        ),
        (2, uint(200_000)),
        (3, uint(123_456_789)),
        (14, set(&[bytes(key_hash)])),
        (15, uint(network_id)),
    ]
}

fn anchors(body: &[u8]) -> Value {
    json!({
        "bodyHash": hex::encode(blake2b256(body)),
        "inputs": [{"txHash": "11".repeat(32), "outputIndex": 0}],
        "referenceInputs": [],
        "collateralInputs": [],
        "maxFee": "200000",
    })
}

struct Mainnet {
    wallet: OpenedWallet,
    network: CardanoFundingNetworkV1,
    key_hash: Vec<u8>,
    public_key: String,
}
impl Mainnet {
    fn new() -> Self {
        let wallet = fixture_wallet();
        let network = CardanoFundingNetworkV1::mainnet();
        let account = wallet.cardano_funding_account(&network).unwrap();
        Self {
            key_hash: hex::decode(account.payment_key_hash()).unwrap(),
            public_key: account.payment_public_key().to_owned(),
            wallet,
            network,
        }
    }
    fn review(
        &self,
        custody: &mut ReviewedCustody,
        body: &[u8],
        anchors: &Value,
    ) -> Result<String, &'static str> {
        custody.review_cardano_transaction(&self.wallet, &self.network, body, &anchors.to_string())
    }
    /// The body must be refused, and nothing may be left to witness.
    fn refused(&self, body: &[u8], anchors: &Value) {
        let mut custody = ReviewedCustody::default();
        assert!(self.review(&mut custody, body, anchors).is_err());
        assert!(
            custody
                .witness_cardano_transaction(&self.wallet, "", body)
                .is_err()
        );
    }
}

#[test]
fn mainnet_account_derivation_is_pinned() {
    let mainnet = Mainnet::new();
    let account = mainnet
        .wallet
        .cardano_funding_account(&mainnet.network)
        .unwrap();
    assert_eq!(
        account.address(),
        "addr1vxw9tsfvgpu5qspuly54uq5a0nxrn23v8qstfa6dd2ftunsvuka9n"
    );
    assert_eq!(
        account.payment_key_hash(),
        "9c55c12c407940403cf9295e029d7ccc39aa2c3820b4f74d6a92be4e"
    );
    assert_eq!(
        account.payment_public_key(),
        "672395b53d8af83efcc51cbced2341c6ddee66b6e8451dce08e260fc7190de2b"
    );
}

#[test]
fn signs_the_reviewed_tagged_message_once() {
    let wallet = fixture_wallet();
    let message = tagged(TAG, b"approve exactly these bytes");
    let mut custody = ReviewedCustody::default();
    let review = custody
        .review_tagged_signature(&wallet, TAG, &message)
        .unwrap();
    let shown: Value = serde_json::from_str(&review).unwrap();
    assert_eq!(
        shown,
        json!({
            "schema": "castalia.tagged-signature-review.v1",
            "tag": TAG,
            "memberKey": wallet.public_key_hex(),
            "messageBytes": message.len(),
            "messageSha256": hex::encode(Sha256::digest(&message)),
        })
    );
    let signature = custody.approve_tagged_signature(&wallet, &review).unwrap();
    assert!(verify(&wallet.public_key_hex(), &message, &signature));
    assert_eq!(hex::encode(signature), PINNED_TAGGED_SIGNATURE);
    assert!(custody.approve_tagged_signature(&wallet, &review).is_err());
}

/// From an independent Ed25519 implementation over the same bytes and fixture seed.
const PINNED_TAGGED_SIGNATURE: &str = "392fdee20b5f9d764324a2c0ee43b2f04ea2e2f1d8259a0ae756edfe332e11d1b013963d7c71e5d129fb9d62804137cf3b5d2b1fc02dfcd487d3ac8eae01110a";

#[test]
fn a_stale_changed_or_foreign_approval_signs_nothing() {
    let wallet = fixture_wallet();
    let message = tagged(TAG, b"first");
    let mut custody = ReviewedCustody::default();
    let first = custody
        .review_tagged_signature(&wallet, TAG, &message)
        .unwrap();

    // A newer review replaces the older one.
    let second = custody
        .review_tagged_signature(&wallet, TAG, &tagged(TAG, b"second"))
        .unwrap();
    assert!(custody.approve_tagged_signature(&wallet, &first).is_err());
    // The failed attempt used up the pending review.
    assert!(custody.approve_tagged_signature(&wallet, &second).is_err());

    // Another wallet cannot approve.
    let (other, _) = castalia_wallet_core::create_wallet("different test passphrase", 0).unwrap();
    let review = custody
        .review_tagged_signature(&wallet, TAG, &message)
        .unwrap();
    assert!(custody.approve_tagged_signature(&other, &review).is_err());

    // Cancel discards the review. A transaction review cannot be approved as a signature.
    let review = custody
        .review_tagged_signature(&wallet, TAG, &message)
        .unwrap();
    custody.cancel();
    assert!(custody.approve_tagged_signature(&wallet, &review).is_err());
    let mainnet = Mainnet::new();
    let body = map(&payment(&mainnet.key_hash, 1));
    let review = mainnet
        .review(&mut custody, &body, &anchors(&body))
        .unwrap();
    assert!(custody.approve_tagged_signature(&wallet, &review).is_err());
}

/// A well-formed message under `tag` that is never 32 bytes long, whatever
/// the tag's length, so the tag alone decides whether review accepts it.
fn probe(tag: &str) -> Vec<u8> {
    let message = tagged(tag, &[0x61; 32]);
    assert!(message.len() > 32);
    message
}

fn review_probe(wallet: &OpenedWallet, tag: &str) -> Result<String, &'static str> {
    ReviewedCustody::default().review_tagged_signature(wallet, tag, &probe(tag))
}

/// Core's own domains that still appear in its source, kept here apart from
/// core's reservation list. The scan below must find exactly these.
const CORE_DOMAINS: &[&str] = &[
    "castalia/access-request-approval/v1",
    "castalia/castaway-local-section/v1",
    "castalia/castaway-wallet/wrapping/v1",
    "castalia/chain-account-id/v1",
    "castalia/chain-account/cardano-payment/v1",
    "castalia/chain-account/evm/v1",
    "castalia/chain-account/solana/v1",
    "castalia/chain-key-id/v1",
    "castalia/community-id/v1",
    "castalia/files-folder-backup/wrapping/v1",
    "castalia/files-key-wrap/v1",
    "castalia/member-application/v1",
    "castalia/read-access-approval/v1",
    "castalia/recovery-key/v1",
    "castalia/scoped-membership-credential/v4",
    "castalia/scoped-membership-id/v4",
    "castalia/scoped-membership-join/v4",
    "castalia/signed-selected-claims/v1",
    "castalia/wallet-local-state/v1",
    "castalia/wallet-membership-enrollment/v2",
    "castalia/zenith-membership-credential/v3",
    "castalia/zenith-membership-id/v3",
    "castalia/zenith-membership-join/v3",
    "zenith/resource-owner-approval/v1",
];

/// Domains of the synthetic fixture that left core. Signatures under them
/// exist, so they stay reserved. No source uses them any more, so only this
/// list keeps them protected.
const RETIRED_DOMAINS: &[&str] = &[
    "castalia/cardano-fixture-admission/v1",
    "castalia/cardano-fixture-admission/v2",
    "castalia/cardano-fixture-context/v1",
    "castalia/cardano-fixture-profile/v1",
];

#[test]
fn refuses_malformed_extended_and_untagged_messages() {
    let wallet = fixture_wallet();
    let mut custody = ReviewedCustody::default();
    for tag in [
        "",
        "a/b/v1",
        "example/v1",
        "example/reviewed-signature",
        "example/reviewed-signature/v0",
        "example/reviewed-signature/v01",
        "example/reviewed-signature/1",
        "Example/reviewed-signature/v1",
        "example/reviewed signature/v1",
        "example/reviewed.signature/v1",
        "example//v1",
        "example/-reviewed/v1",
        "example/reviewed-/v1",
        "/example/reviewed/v1",
        "example/reviewed-signature/v1/",
        "example/reviewed-signature/v1\0",
        &format!("example/{}/v1", "a".repeat(64)),
    ] {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("invalid signature tag"),
            "{tag}"
        );
    }
    // A tag that extends a reserved one is refused as well.
    for tag in [
        "castalia/recovery-key/v10",
        "castalia/recovery-key/v1/extended/v1",
        "castalia/chain-account/evm/v1-next/v1",
    ] {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("reserved signature tag"),
            "{tag}"
        );
    }
    for message in [
        &b""[..],
        TAG.as_bytes(),
        &tagged(TAG, b""),
        &[TAG.as_bytes(), b"x"].concat(),
        &tagged("example/another-signature/v1", b"x"),
        &tagged(TAG, &[0x61; 4096]),
    ] {
        assert_eq!(
            custody.review_tagged_signature(&wallet, TAG, message),
            Err("message does not carry its tag")
        );
    }
    for rest in [&b"x"[..], b"xxx", &[0x61; 4096 - 30]] {
        let review = custody
            .review_tagged_signature(&wallet, TAG, &tagged(TAG, rest))
            .unwrap();
        assert!(custody.approve_tagged_signature(&wallet, &review).is_ok());
    }
}

/// Other custody paths sign raw 32-byte digests with the member key, so no
/// tagged message may be exactly that long, under any tag.
#[test]
fn a_message_of_exactly_32_bytes_is_refused_under_any_tag() {
    let wallet = fixture_wallet();
    let mut custody = ReviewedCustody::default();
    let mut refused = 0;
    for tag in [
        "a/b-c/v1",
        "example/a/v1",
        TAG,
        "example/reviewed-signatures/v1",
    ] {
        for length in [31_usize, 32, 33] {
            let Some(rest) = length.checked_sub(tag.len() + 1).filter(|&rest| rest > 0) else {
                continue;
            };
            let message = tagged(tag, &vec![0x61; rest]);
            assert_eq!(message.len(), length);
            let review = custody.review_tagged_signature(&wallet, tag, &message);
            if length == 32 {
                assert_eq!(review, Err("message does not carry its tag"), "{tag}");
                refused += 1;
            } else {
                let signature = custody
                    .approve_tagged_signature(&wallet, &review.unwrap())
                    .unwrap();
                assert!(verify(&wallet.public_key_hex(), &message, &signature));
            }
        }
    }
    assert_eq!(refused, 4);
}

/// Direct cases, one per domain. Each must be refused because it is
/// reserved, and for no other reason.
#[test]
fn named_core_and_retired_domains_are_reserved() {
    let wallet = fixture_wallet();
    for tag in [
        "castalia/community-id/v1",
        "castalia/scoped-membership-credential/v4",
        "castalia/cardano-fixture-admission/v1",
        "castalia/cardano-fixture-admission/v2",
        "castalia/cardano-fixture-context/v1",
        "castalia/cardano-fixture-profile/v1",
        "castalia/member-application/v1",
        "castalia/wallet-local-state/v1",
    ] {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("reserved signature tag"),
            "{tag}"
        );
        let extended = format!("{tag}/next/v1");
        assert_eq!(
            review_probe(&wallet, &extended),
            Err("reserved signature tag"),
            "{extended}"
        );
    }
    // The same probe signs under application tags, including one as long as
    // the two 30-byte domains above.
    let mut custody = ReviewedCustody::default();
    for tag in [
        TAG,
        "example/reviewed-signatures/v1",
        "castalia-app/review/v1",
    ] {
        let review = custody
            .review_tagged_signature(&wallet, tag, &probe(tag))
            .unwrap();
        let signature = custody.approve_tagged_signature(&wallet, &review).unwrap();
        assert!(verify(&wallet.public_key_hex(), &probe(tag), &signature));
    }
    assert_eq!("example/reviewed-signatures/v1".len(), 30);
    assert_eq!("castalia/member-application/v1".len(), 30);
    assert_eq!("castalia/wallet-local-state/v1".len(), 30);
}

/// The selected-claims file and the public Directory object (v4) have their
/// own consent. Generic review can never produce either transcript.
#[test]
fn selected_claims_and_public_directory_domains_are_reserved() {
    let wallet = fixture_wallet();
    let v4 = "castalia.directory-object.v4";
    for tag in [
        "castalia/signed-selected-claims/v1",
        "castalia/signed-selected-claims/v1/next/v1",
    ] {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("reserved signature tag"),
            "{tag}"
        );
    }
    // The v4 domain is not tag-shaped, so generic review refuses it by shape
    // before any reservation check. Either way no v4 signature is produced.
    for tag in [v4, "castalia.directory-object.v4/next/v1"] {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("invalid signature tag"),
            "{tag}"
        );
    }
    // A v4 transcript is the domain, a zero byte and the header JSON. It
    // never carries a reviewable tag, whatever tag the host names.
    let transcript = tagged(v4, br#"{"schema":"castalia.directory-object.v4"}"#);
    let mut custody = ReviewedCustody::default();
    for tag in [
        TAG,
        "castalia/directory-object/v4",
        "castalia-app/review/v1",
    ] {
        assert!(
            custody
                .review_tagged_signature(&wallet, tag, &transcript)
                .is_err(),
            "{tag}"
        );
    }
    // The older Halifax profiles stay outside generic review too.
    for tag in [
        "castalia.directory-object.v2",
        "castalia.directory-object.v3",
    ] {
        assert!(review_probe(&wallet, tag).is_err(), "{tag}");
    }
}

/// The tag grammar, written again here so the scan does not lean on core's.
fn tag_shaped(tag: &str) -> bool {
    let segments: Vec<&str> = tag.split('/').collect();
    let version = segments[segments.len() - 1];
    (8..=64).contains(&tag.len())
        && segments.len() >= 3
        && segments.iter().all(|segment| {
            !segment.is_empty() && !segment.starts_with('-') && !segment.ends_with('-')
        })
        && version.len() >= 2
        && version.starts_with('v')
        && !version[1..].starts_with('0')
        && version[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Every domain in core's source must be one this test already knows, and
/// every known domain must be refused. Core holds no application domains.
///
/// The scan reads source text, not literals: every run of tag characters is
/// a candidate, so a domain is found in a plain string, a byte string, a
/// format string such as `"…/v1\0{}"`, or a comment. It skips core's own
/// reservation list, so a domain counts only where core uses it.
///
/// What it cannot see: a domain built at run time or by a macro from pieces,
/// one written as numbers or escapes, one read from a data file, and one in
/// a dependency. `include!`, `#[path]` and `concat!` would bring in or build
/// text the scan does not read, so their use fails here until it is covered.
#[test]
fn no_core_domain_can_be_signed_through_review() {
    fn sources(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, files);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    // Follow the module declarations from the crate root. The scan must hold
    // exactly those files, so none that core compiles escapes it.
    fn declared(
        file: &std::path::Path,
        found: &mut std::collections::BTreeSet<std::path::PathBuf>,
    ) {
        found.insert(file.to_owned());
        let name = file.file_stem().unwrap().to_str().unwrap();
        let parent = file.parent().unwrap();
        let directory = if name == "lib" || name == "mod" {
            parent.to_owned()
        } else {
            parent.join(name)
        };
        for line in std::fs::read_to_string(file).unwrap().lines() {
            let line = line.trim();
            let Some(module) = ["pub mod ", "pub(crate) mod ", "pub(super) mod ", "mod "]
                .iter()
                .find_map(|form| line.strip_prefix(form))
                .and_then(|rest| rest.strip_suffix(';'))
            else {
                continue;
            };
            let flat = directory.join(format!("{module}.rs"));
            let nested = directory.join(module).join("mod.rs");
            let source = if flat.is_file() { flat } else { nested };
            assert!(source.is_file(), "module {module} has no source file");
            declared(&source, found);
        }
    }
    let mut compiled = std::collections::BTreeSet::new();
    declared(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
        &mut compiled,
    );
    assert_eq!(
        files
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        compiled
    );
    let wallet = fixture_wallet();
    let mut found = std::collections::BTreeSet::new();
    let mut signable = std::collections::BTreeSet::new();
    let mut skipped_reservation_list = false;
    for file in files {
        let mut source = std::fs::read_to_string(&file).unwrap();
        for form in ["include!(", "#[path", "concat!("] {
            assert!(
                !source.contains(form),
                "{} uses {form}, which this scan does not follow",
                file.display()
            );
        }
        if let Some(start) = source.find("const RESERVED_TAGS") {
            let end = start + source[start..].find("];").unwrap();
            source.replace_range(start..end, "");
            skipped_reservation_list = true;
        }
        let tag_character = |c: char| matches!(c, 'a'..='z' | '0'..='9' | '/' | '-');
        for run in source.split(|c| !tag_character(c)) {
            let run = run.trim_matches(|c| c == '/' || c == '-');
            // A domain may be followed by more path, so try each leading part.
            let ends = run
                .match_indices('/')
                .map(|(index, _)| index)
                .chain([run.len()]);
            for candidate in ends.map(|end| &run[..end]) {
                if candidate.is_empty() {
                    continue;
                }
                if review_probe(&wallet, candidate).is_ok() {
                    signable.insert(candidate.to_owned());
                }
                if tag_shaped(candidate) {
                    found.insert(candidate.to_owned());
                }
            }
        }
    }
    assert!(skipped_reservation_list);
    assert_eq!(
        signable.into_iter().collect::<Vec<_>>(),
        Vec::<String>::new()
    );
    assert_eq!(
        found.iter().map(String::as_str).collect::<Vec<_>>(),
        CORE_DOMAINS
    );
    for tag in CORE_DOMAINS.iter().chain(RETIRED_DOMAINS) {
        assert_eq!(
            review_probe(&wallet, tag),
            Err("reserved signature tag"),
            "{tag}"
        );
        let extended = format!("{tag}/next/v1");
        assert_eq!(
            review_probe(&wallet, &extended),
            Err("reserved signature tag"),
            "{extended}"
        );
    }
    assert_eq!(CORE_DOMAINS.len() + RETIRED_DOMAINS.len(), 28);
}

#[test]
fn witnesses_the_reviewed_transaction_once() {
    let mainnet = Mainnet::new();
    let body = map(&payment(&mainnet.key_hash, 1));
    let mut custody = ReviewedCustody::default();
    let review = mainnet
        .review(&mut custody, &body, &anchors(&body))
        .unwrap();
    let shown: Value = serde_json::from_str(&review).unwrap();
    let wallet_address = format!("61{}", hex::encode(&mainnet.key_hash));
    assert_eq!(
        shown,
        json!({
            "schema": "castalia.cardano-transaction-review.v1",
            "network": mainnet.network,
            "address": "addr1vxw9tsfvgpu5qspuly54uq5a0nxrn23v8qstfa6dd2ftunsvuka9n",
            "paymentKeyHash": hex::encode(&mainnet.key_hash),
            "bodyHash": hex::encode(blake2b256(&body)),
            "fee": "200000",
            "expirySlot": "123456789",
            "inputs": [{"txHash": "11".repeat(32), "outputIndex": 0}],
            "referenceInputs": [],
            "collateralInputs": [],
            "requiredSigners": [hex::encode(&mainnet.key_hash)],
            "outputs": [
                {"address": format!("61{}", "22".repeat(28)), "lovelace": "3000000", "plain": true},
                {"address": wallet_address, "lovelace": "6800000", "plain": true},
            ],
            "collateralReturn": null,
            "totalCollateral": null,
            "mints": false,
        })
    );
    let witness: Value = serde_json::from_str(
        &custody
            .witness_cardano_transaction(&mainnet.wallet, &review, &body)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(witness["publicKey"], mainnet.public_key);
    let signature = hex::decode(witness["signature"].as_str().unwrap()).unwrap();
    assert!(verify(&mainnet.public_key, &blake2b256(&body), &signature));
    assert_eq!(hex::encode(blake2b256(&body)), PINNED_BODY_HASH);
    assert_eq!(witness["signature"], PINNED_WITNESS_SIGNATURE);
    assert_eq!(witness.as_object().unwrap().len(), 2);
    assert!(
        custody
            .witness_cardano_transaction(&mainnet.wallet, &review, &body)
            .is_err()
    );
}

/// From an independent derivation, body encoding and Ed25519 implementation.
const PINNED_WITNESS_SIGNATURE: &str = "dbcaf3870e859c3f41b093dc1e81ee3dfb533938d84974bfd20951c304109863c9fdd6c220b04704a089650b8027c76d165ccd79c48ae6c9924aa89105d5400a";
const PINNED_BODY_HASH: &str = "006c2e1495c8224866ba45cba09d9e11ef5446a691a7a75d0461e513054fbc8c";

#[test]
fn a_changed_body_review_or_wallet_is_not_witnessed() {
    let mainnet = Mainnet::new();
    let body = map(&payment(&mainnet.key_hash, 1));
    let mut changed = payment(&mainnet.key_hash, 1);
    changed[2].1 = uint(199_999);
    let changed = map(&changed);
    let mut custody = ReviewedCustody::default();

    let review = mainnet
        .review(&mut custody, &body, &anchors(&body))
        .unwrap();
    assert!(
        custody
            .witness_cardano_transaction(&mainnet.wallet, &review, &changed)
            .is_err()
    );
    // The failed attempt used up the review.
    assert!(
        custody
            .witness_cardano_transaction(&mainnet.wallet, &review, &body)
            .is_err()
    );

    let review = mainnet
        .review(&mut custody, &body, &anchors(&body))
        .unwrap();
    let edited = review.replace("3000000", "3000001");
    assert!(
        custody
            .witness_cardano_transaction(&mainnet.wallet, &edited, &body)
            .is_err()
    );

    let (other, _) = castalia_wallet_core::create_wallet("different test passphrase", 0).unwrap();
    let review = mainnet
        .review(&mut custody, &body, &anchors(&body))
        .unwrap();
    assert!(
        custody
            .witness_cardano_transaction(&other, &review, &body)
            .is_err()
    );

    // A signature review cannot be used to witness.
    let review = custody
        .review_tagged_signature(&mainnet.wallet, TAG, &tagged(TAG, b"x"))
        .unwrap();
    assert!(
        custody
            .witness_cardano_transaction(&mainnet.wallet, &review, &body)
            .is_err()
    );
}

#[test]
fn refuses_bodies_outside_the_reviewed_payment_shape() {
    let mainnet = Mainnet::new();
    let base = || payment(&mainnet.key_hash, 1);
    let check = |edit: &dyn Fn(&mut Fields)| {
        let mut fields = base();
        edit(&mut fields);
        let body = map(&fields);
        mainnet.refused(&body, &anchors(&body));
    };
    // Wrong or missing network marker, expiry, signer set and fee.
    check(&|f| f[5].1 = uint(0));
    check(&|f| drop(f.remove(5)));
    check(&|f| drop(f.remove(3)));
    check(&|f| drop(f.remove(4)));
    check(&|f| f[4].1 = set(&[bytes(&[0x33; 28])]));
    check(&|f| f[4].1 = set(&[bytes(&mainnet.key_hash), bytes(&mainnet.key_hash)]));
    check(&|f| f[2].1 = uint(200_001));
    // Inputs the host did not anchor.
    check(&|f| f[0].1 = set(&[reference(0x11, 1)]));
    check(&|f| f[0].1 = set(&[reference(0x11, 0), reference(0x12, 0)]));
    check(&|f| f[0].1 = set(&[]));
    check(&|f| f.push((13, set(&[reference(0x44, 0)]))));
    check(&|f| f.push((17, uint(5_000_000))));
    check(&|f| f.push((18, set(&[reference(0x55, 0)]))));
    // Outputs on another network or of an unsupported kind, and no outputs.
    check(&|f| {
        f[1].1 = array(&[array(&[address(0x60, &[0x22; 28]), uint(9_800_000)])]);
    });
    check(&|f| {
        f[1].1 = array(&[array(&[address(0xe1, &[0x22; 28]), uint(9_800_000)])]);
    });
    check(&|f| f[1].1 = array(&[]));
    check(&|f| f.push((16, array(&[address(0x60, &mainnet.key_hash), uint(1)]))));
    // Certificates, withdrawals, updates, votes, proposals and treasury fields.
    for field in [4, 5, 6, 19, 20, 21, 22] {
        check(&|f| f.push((field, array(&[]))));
    }

    // The anchors themselves.
    let body = map(&base());
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut anchors = anchors(&body);
        change(&mut anchors);
        mainnet.refused(&body, &anchors);
    };
    edit(&|a| a["bodyHash"] = json!("00".repeat(32)));
    edit(&|a| a["maxFee"] = json!("199999"));
    edit(&|a| a["maxFee"] = json!(200000));
    edit(&|a| a["maxFee"] = json!("0200000"));
    edit(&|a| a["inputs"] = json!([]));
    edit(&|a| a["inputs"][0]["txHash"] = json!("11".repeat(31)));
    edit(&|a| a["inputs"][0]["outputIndex"] = json!(65536));
    edit(&|a| {
        let input = a["inputs"][0].clone();
        a["inputs"] = json!([input.clone(), input]);
    });
    edit(&|a| a["referenceInputs"] = json!([{"txHash": "55".repeat(32), "outputIndex": 0}]));
    edit(&|a| a["extra"] = json!(true));
    let duplicate = anchors(&body)
        .to_string()
        .replacen('{', "{\"maxFee\":\"1\",", 1);
    let mut custody = ReviewedCustody::default();
    assert!(
        custody
            .review_cardano_transaction(&mainnet.wallet, &mainnet.network, &body, &duplicate)
            .is_err()
    );
    // Trailing bytes and oversized bodies.
    let trailing = [body.clone(), vec![0]].concat();
    mainnet.refused(&trailing, &anchors(&trailing));
    let large = vec![0; 16_385];
    mainnet.refused(&large, &anchors(&large));
}

#[test]
fn reviews_script_spends_and_reports_what_is_not_plain() {
    let mainnet = Mainnet::new();
    let mut fields = payment(&mainnet.key_hash, 1);
    let token = [
        head(5, 1),
        bytes(&[0x66; 28]),
        head(5, 1),
        bytes(b"T"),
        uint(1),
    ]
    .concat();
    fields[1].1 = array(&[
        map(&[
            (0, address(0x71, &[0x77; 28])),
            (1, array(&[uint(2_000_000), token.clone()])),
            (
                2,
                array(&[uint(1), [head(6, 24), bytes(&[0xd8, 0x79, 0x80])].concat()]),
            ),
        ]),
        array(&[address(0x61, &mainnet.key_hash), uint(7_800_000)]),
    ]);
    fields.extend([
        (9, token),
        (11, bytes(&[0x88; 32])),
        (13, set(&[reference(0x44, 1)])),
        (
            16,
            array(&[address(0x61, &mainnet.key_hash), uint(1_000_000)]),
        ),
        (17, uint(5_000_000)),
        (18, set(&[reference(0x55, 0)])),
    ]);
    let body = map(&fields);
    let mut anchors = anchors(&body);
    anchors["collateralInputs"] = json!([{"txHash": "44".repeat(32), "outputIndex": 1}]);
    anchors["referenceInputs"] = json!([{"txHash": "55".repeat(32), "outputIndex": 0}]);
    let mut custody = ReviewedCustody::default();
    let review: Value =
        serde_json::from_str(&mainnet.review(&mut custody, &body, &anchors).unwrap()).unwrap();
    assert_eq!(review["outputs"][0]["plain"], false);
    assert_eq!(review["outputs"][0]["lovelace"], "2000000");
    assert_eq!(
        review["outputs"][0]["address"],
        format!("71{}", "77".repeat(28))
    );
    assert_eq!(review["outputs"][1]["plain"], true);
    assert_eq!(review["collateralReturn"]["lovelace"], "1000000");
    assert_eq!(review["totalCollateral"], "5000000");
    assert_eq!(review["mints"], true);
    assert_eq!(review["collateralInputs"], anchors["collateralInputs"]);
    assert_eq!(review["referenceInputs"], anchors["referenceInputs"]);

    // Collateral without a stated total is refused.
    let mut unbounded = fields.clone();
    unbounded.retain(|(field, _)| *field != 17);
    let unbounded = map(&unbounded);
    let mut unbounded_anchors = anchors.clone();
    unbounded_anchors["bodyHash"] = json!(hex::encode(blake2b256(&unbounded)));
    mainnet.refused(&unbounded, &unbounded_anchors);

    // The same reference may not be both spent and used as collateral.
    anchors["collateralInputs"] = json!([{"txHash": "11".repeat(32), "outputIndex": 0}]);
    fields[7].1 = set(&[reference(0x11, 0)]);
    let body = map(&fields);
    anchors["bodyHash"] = json!(hex::encode(blake2b256(&body)));
    mainnet.refused(&body, &anchors);
}

#[test]
fn the_network_is_data_and_binds_the_body() {
    let wallet = fixture_wallet();
    let testnet = CardanoFundingNetworkV1::testnet(42, &"22".repeat(32)).unwrap();
    let account = wallet.cardano_funding_account(&testnet).unwrap();
    let key_hash = hex::decode(account.payment_key_hash()).unwrap();
    let body = map(&payment(&key_hash, 0));
    let mut custody = ReviewedCustody::default();
    let review = custody
        .review_cardano_transaction(&wallet, &testnet, &body, &anchors(&body).to_string())
        .unwrap();
    let shown: Value = serde_json::from_str(&review).unwrap();
    assert_eq!(shown["network"]["networkMagic"], 42);
    assert_eq!(shown["address"], account.address());
    assert!(
        custody
            .witness_cardano_transaction(&wallet, &review, &body)
            .is_ok()
    );
    // A testnet body is refused for mainnet, and a mainnet body for a testnet.
    let mainnet = Mainnet::new();
    mainnet.refused(&body, &anchors(&body));
    let body = map(&payment(&key_hash, 1));
    assert!(
        custody
            .review_cardano_transaction(&wallet, &testnet, &body, &anchors(&body).to_string())
            .is_err()
    );
}

/// Replays vectors captured from another build or implementation:
/// `CASTALIA_REVIEWED_CUSTODY_VECTORS=<file> cargo test ... -- --ignored`.
#[test]
#[ignore = "needs an external vector file"]
fn reproduces_external_vectors() {
    let path = std::env::var("CASTALIA_REVIEWED_CUSTODY_VECTORS").unwrap();
    let vector: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let wallet = fixture_wallet();
    assert_eq!(vector["wallet"]["memberKey"], wallet.public_key_hex());
    assert_eq!(
        vector["chainAccountsSha256"],
        hex::encode(Sha256::digest(wallet.chain_accounts().unwrap().as_bytes()))
    );
    let network =
        CardanoFundingNetworkV1::from_json(vector["network"].to_string().as_bytes()).unwrap();
    let account = wallet.cardano_funding_account(&network).unwrap();
    assert_eq!(vector["account"]["address"], account.address());
    assert_eq!(
        vector["account"]["paymentKeyHash"],
        account.payment_key_hash()
    );
    assert_eq!(
        vector["account"]["paymentPublicKey"],
        account.payment_public_key()
    );

    let mut custody = ReviewedCustody::default();
    let signatures = vector["signatures"].as_array().unwrap();
    let transactions = vector["transactions"].as_array().unwrap();
    assert!(!signatures.is_empty() && !transactions.is_empty());
    for case in signatures {
        let message = hex::decode(text(&case["messageHex"])).unwrap();
        let review = custody
            .review_tagged_signature(&wallet, &text(&case["tag"]), &message)
            .unwrap();
        let signature = custody.approve_tagged_signature(&wallet, &review).unwrap();
        assert_eq!(hex::encode(signature), text(&case["signatureHex"]));
    }
    for case in transactions {
        let body = hex::decode(text(&case["bodyHex"])).unwrap();
        let review = custody
            .review_cardano_transaction(&wallet, &network, &body, &case["anchors"].to_string())
            .unwrap();
        let witness = custody
            .witness_cardano_transaction(&wallet, &review, &body)
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&witness).unwrap(),
            case["witness"]
        );
    }
    println!(
        "reproduced {} signatures and {} witnesses",
        signatures.len(),
        transactions.len()
    );
}
