//! Isolated account admission draft. The trusted host supplies an authenticated
//! snapshot twice. No external digest, signature, signing key or domain is accepted.
use crate::{OpenedWallet, decode_hex_32};
use ed25519_dalek::VerifyingKey;
use fips204::{
    ml_dsa_65,
    traits::{SerDes as _, Signer as _, Verifier as _},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

type Id = [u8; 32];
type Result<T> = std::result::Result<T, ()>;
const MEMBER: &str = "castalia/account/member/draft-1";
const ADMISSION: &str = "castalia/account/admission/draft-1";
const MAX_SAFE: u64 = (1 << 53) - 1;
// Castalia caps G3 at the pinned Dregg default, below the protocol maximum.
const G3_HORIZON: u64 = 1_800;
const LENGTH: [u8; 4] = 1952u32.to_le_bytes();
const LIFETIME: f64 = 120_000.;

fn ensure(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(())
}
fn derive(label: &str, parts: &[&[u8]]) -> Id {
    let mut h = blake3::Hasher::new_derive_key(label);
    for part in parts {
        h.update(part);
    }
    *h.finalize().as_bytes()
}
fn id(s: &str) -> Result<Id> {
    let bytes = decode_hex_32(s).map_err(|_| ())?;
    ensure(bytes != [0; 32])?;
    Ok(bytes)
}
fn parse<T: serde::de::DeserializeOwned>(raw: &str, limit: usize) -> Result<T> {
    ensure(raw.len() <= limit)?;
    let unique = crate::portable::parse_unique(raw).map_err(|_| ())?;
    serde_json::from_value(unique).map_err(|_| ())
}
fn prior(count: u64, value: &Value) -> Result<Id> {
    match (count, value) {
        (0, Value::Null) => Ok([0; 32]),
        (1.., Value::String(s)) => id(s),
        _ => Err(()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    ed: String,
    pq: String,
}

pub(super) struct Public {
    ed: Id,
    pq: Box<[u8; 1952]>,
}
impl Public {
    pub(super) fn owner(wallet: &OpenedWallet) -> Self {
        Self {
            ed: wallet.signing_key.verifying_key().to_bytes(),
            pq: Box::new(wallet.ml_dsa_public_key),
        }
    }
    fn decode(k: &Keys) -> Result<Self> {
        let ed = id(&k.ed)?;
        ensure(VerifyingKey::from_bytes(&ed).is_ok_and(|v| !v.is_weak()))?;
        ensure(k.pq.len() == 3904)?;
        let pq: Box<[u8; 1952]> = hex::decode(&k.pq)
            .map_err(|_| ())?
            .into_boxed_slice()
            .try_into()
            .map_err(|_| ())?;
        ensure(
            hex::encode(pq.as_slice()) == k.pq && ml_dsa_65::PublicKey::try_from_bytes(*pq).is_ok(),
        )?;
        Ok(Self { ed, pq })
    }
    fn keys(&self) -> Keys {
        Keys {
            ed: hex::encode(self.ed),
            pq: hex::encode(self.pq.as_slice()),
        }
    }
    fn pair(&self) -> Id {
        derive("dregg-hybrid-id-v1", &[&self.ed, &LENGTH, &*self.pq])
    }
    fn address(&self, token: &Id) -> Id {
        derive("dregg-cell-id-v1", &[&self.ed, token])
    }
    fn creation(&self, token: &Id) -> Id {
        derive(
            "dregg-cell-pq-creation-v1",
            &[&self.address(token), &self.ed, token, &LENGTH, &*self.pq],
        )
    }
    fn commitment(&self, token: &Id, proof: &[u8]) -> Result<Id> {
        let message = self.creation(token);
        let signature: &[u8; 3309] = proof.try_into().map_err(|_| ())?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.pq).map_err(|_| ())?;
        ensure(pk.verify(&message, signature, crate::DREGG_HYBRID_TURN_PQ_CONTEXT))?;
        Ok(derive(
            "castalia/account/create-hybrid/draft-1",
            &[&message, &0u64.to_le_bytes(), proof],
        ))
    }
}

// The public Directory custody re-derives member, cell and pair from these.
pub(super) struct Identity {
    pub(super) pair: Id,
    pub(super) member: Id,
    asset: Id,
    account: Id,
    token: Id,
    pub(super) cell: Id,
}
impl Identity {
    pub(super) fn new(owner: &Public) -> Self {
        let pair = owner.pair();
        let member = derive("castalia-membership-id-v1", &[&pair]);
        let asset = *blake3::hash(b"default").as_bytes();
        let token = derive("castalia-membership-token-v0", &[&member]);
        Self {
            pair,
            member,
            asset,
            token,
            account: owner.address(&asset),
            cell: owner.address(&token),
        }
    }
    fn descriptor(&self, owner: &Public) -> Value {
        json!({"keys":owner.keys(),"pair":hex::encode(self.pair),"member":hex::encode(self.member),
            "account":hex::encode(self.account),"cell":hex::encode(self.cell),"token":hex::encode(self.token)})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    genesis: String,
    federation: String,
    validator: Keys,
    authority: Keys,
    rules: String,
    sponsor: Keys,
    recipient: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    height: u64,
    root: String,
    receipt: Value,
    nonce: u64,
    previous: Value,
    account: Value,
    member_pair: String,
    fee: u64,
    registration: String,
    pending: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Existing {
    address: String,
    pair: String,
    leaf: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    mode: String,
    #[serde(default, deserialize_with = "explicit_expiry")]
    expires: Option<u64>,
    replay_id: String,
    recovery: String,
}

// Only absence can request a default. Explicit null and non-integers are malformed.
fn explicit_expiry<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}

impl Intent {
    fn deadline(&self, height: u64) -> Result<u64> {
        ensure(height <= MAX_SAFE)?;
        let end = match self.expires {
            Some(end) => end,
            None if cfg!(feature = "g3-web") && self.mode == "new" => {
                height.checked_add(G3_HORIZON).ok_or(())?
            }
            None => return Err(()),
        };
        // Subtract so an explicit short window can still end at MAX_SAFE.
        let span = end.checked_sub(height).ok_or(())?;
        ensure(end <= MAX_SAFE && (1..=G3_HORIZON).contains(&span))?;
        Ok(end)
    }
}

struct Terms {
    expires: u64,
    policy: Policy,
    state: State,
    intent: Intent,
    ids: Identity,
    validator: Id,
    authority: Id,
    sponsor: Id,
    payer: Id,
    leaf: Option<Id>,
    replay: Id,
    recovery: Id,
}
impl Terms {
    fn read(owner: &Public, policy: &str, state: &str, intent: &str, pin: &str) -> Result<Self> {
        ensure(policy.len() <= 16384 && hex::encode(Sha256::digest(policy.as_bytes())) == pin)?;
        let p: Policy = parse(policy, 16384)?;
        let s: State = parse(state, 2048)?;
        let i: Intent = parse(intent, 1024)?;
        let ids = Identity::new(owner);
        ensure(
            s.registration == "absent" && s.pending.is_null() && id(&s.member_pair)? == ids.pair,
        )?;
        let validator = Public::decode(&p.validator)?;
        let authority = Public::decode(&p.authority)?;
        let sponsor = Public::decode(&p.sponsor)?;
        let roles = [owner, &validator, &authority, &sponsor];
        for (idx, role) in roles.iter().enumerate() {
            ensure(
                roles[..idx]
                    .iter()
                    .all(|other| other.ed != role.ed && other.pq != role.pq),
            )?;
        }
        let payer = sponsor.address(&ids.asset);
        ensure(![ids.account, ids.cell, payer].contains(&id(&p.recipient)?))?;
        id(&p.genesis)?;
        id(&p.federation)?;
        id(&p.rules)?;
        id(&s.root)?;
        ensure((1..=MAX_SAFE).contains(&s.fee) && s.nonce <= s.height)?;
        let expires = i.deadline(s.height)?;
        let receipt = prior(s.height, &s.receipt)?;
        let previous = prior(s.nonce, &s.previous)?;
        ensure(s.height != s.nonce || receipt == previous)?;
        let leaf = match i.mode.as_str() {
            "new" if s.account.is_null() => None,
            "existing" if s.height > 0 => {
                let a: Existing = serde_json::from_value(s.account.clone()).map_err(|_| ())?;
                ensure(id(&a.address)? == ids.account && id(&a.pair)? == ids.pair)?;
                Some(id(&a.leaf)?)
            }
            _ => return Err(()),
        };
        let recovery = if i.recovery == "same-keys" {
            [0; 32]
        } else {
            id(&i.recovery)?
        };
        let replay = id(&i.replay_id)?;
        Ok(Self {
            policy: p,
            state: s,
            intent: i,
            expires,
            ids,
            validator: validator.pair(),
            authority: authority.pair(),
            sponsor: sponsor.pair(),
            payer,
            leaf,
            replay,
            recovery,
        })
    }
    fn consent(&self, owner: &Public, first: Option<&[u8]>, second: &[u8]) -> Result<Id> {
        let (p, s, k) = (&self.policy, &self.state, &self.ids);
        let initial = match (self.leaf, first) {
            (Some(leaf), None) => leaf,
            (None, Some(sig)) => owner.commitment(&k.asset, sig)?,
            _ => return Err(()),
        };
        let membership = owner.commitment(&k.token, second)?;
        Ok(derive(
            MEMBER,
            &[
                &id(&p.genesis)?,
                &id(&p.federation)?,
                &self.validator,
                &self.authority,
                &id(&p.rules)?,
                &self.sponsor,
                &self.payer,
                &k.asset,
                &id(&p.recipient)?,
                &s.fee.to_le_bytes(),
                &s.height.to_le_bytes(),
                &id(&s.root)?,
                &prior(s.height, &s.receipt)?,
                &s.nonce.to_le_bytes(),
                &prior(s.nonce, &s.previous)?,
                &self.expires.to_le_bytes(),
                &self.replay,
                &k.member,
                &k.pair,
                &k.account,
                &k.token,
                &k.cell,
                &[u8::from(self.leaf.is_some())],
                &initial,
                &membership,
                &[u8::from(self.recovery != [0; 32])],
                &self.recovery,
            ],
        ))
    }
    fn summary(&self, consent: &Id) -> Value {
        let (p, s, i, k) = (&self.policy, &self.state, &self.intent, &self.ids);
        json!({"profile":"castalia/account/draft-1","genesis":p.genesis,"federation":p.federation,
            "validator":hex::encode(self.validator),"authority":hex::encode(self.authority),"rules":p.rules,
            "sponsor":hex::encode(self.sponsor),"payer":hex::encode(self.payer),"recipient":p.recipient,
            "fee":s.fee,"member_cost":0,"height":s.height,"root":s.root,"receipt":s.receipt,
            "nonce":s.nonce,"previous":s.previous,"expires":self.expires,"replay_id":i.replay_id,
            "member":hex::encode(k.member),"pair":hex::encode(k.pair),"account":hex::encode(k.account),
            "cell":hex::encode(k.cell),"token":hex::encode(k.token),"mode":i.mode,
            "account_leaf":self.leaf.map(hex::encode),"recovery":i.recovery,"consent":hex::encode(consent),
            "operations":if self.leaf.is_some(){vec!["create-membership"]}else{vec!["create-account","create-membership"]}})
    }
}

fn decision(consent: &Id, ed: &[u8], pq: &[u8]) -> Id {
    derive(ADMISSION, &[consent, ed, pq])
}

#[derive(Clone, Copy)]
pub(super) struct Clock {
    pub(super) wall: f64,
    pub(super) elapsed: f64,
}
impl Clock {
    pub(super) fn live(&self, now: Self) -> Result<()> {
        ensure(
            (0.0..LIFETIME).contains(&(now.wall - self.wall))
                && (0.0..LIFETIME).contains(&(now.elapsed - self.elapsed)),
        )
    }
}

struct Review {
    terms: Terms,
    consent: Id,
    token: String,
    started: Clock,
    policy_hash: Id,
    state_hash: Id,
    intent_hash: Id,
    account: Option<Vec<u8>>,
    membership: Vec<u8>,
}
#[derive(Default)]
pub(crate) struct Session {
    pending: Option<Review>,
    // Only a local guard. The sponsor must reserve durably across restarts and devices.
    released: BTreeSet<Id>,
}
fn hash(s: &str) -> Id {
    Sha256::digest(s.as_bytes()).into()
}
impl Session {
    fn prepare(
        &mut self,
        w: &OpenedWallet,
        inputs: [&str; 3],
        pin: &str,
        now: Clock,
    ) -> Result<String> {
        self.pending = None;
        let [policy, state, intent] = inputs;
        let owner = Public::owner(w);
        let terms = Terms::read(&owner, policy, state, intent, pin)?;
        ensure(!self.released.contains(&terms.replay))?;
        // These exact possession bytes enter the consent commitment. Keep them private until approval.
        let proof = |token: &Id| w.sign_dregg_pq(&owner.creation(token)).map_err(|_| ());
        let account = terms
            .leaf
            .is_none()
            .then(|| proof(&terms.ids.asset))
            .transpose()?;
        let membership = proof(&terms.ids.token)?;
        let consent = terms.consent(&owner, account.as_deref(), &membership)?;
        let mut random = [0; 32];
        OsRng.try_fill_bytes(&mut random).map_err(|_| ())?;
        let token = hex::encode(random);
        let preview =
            json!({"token":token,"expires_ms":now.wall+LIFETIME,"summary":terms.summary(&consent)})
                .to_string();
        self.pending = Some(Review {
            terms,
            consent,
            token,
            started: now,
            account,
            membership,
            policy_hash: hash(policy),
            state_hash: hash(state),
            intent_hash: hash(intent),
        });
        Ok(preview)
    }
    fn approve(
        &mut self,
        w: &OpenedWallet,
        token: &str,
        digest: &str,
        current: [&str; 3],
        now: Clock,
    ) -> Result<String> {
        let r = self.pending.take().ok_or(())?;
        let [policy, state, intent] = current;
        ensure(
            policy.len() <= 16384
                && state.len() <= 2048
                && intent.len() <= 1024
                && r.token == token
                && hex::encode(r.consent) == digest
                && r.policy_hash == hash(policy)
                && r.state_hash == hash(state)
                && r.intent_hash == hash(intent)
                && r.terms.ids.pair == w.dregg_hybrid_id_commitment(),
        )?;
        r.started.live(now)?;
        let ed = w.sign(&r.consent).map_err(|_| ())?;
        let pq = w
            .ml_dsa_signing_key
            .try_sign_with_rng(&mut OsRng, &r.consent, MEMBER.as_bytes())
            .map_err(|_| ())?;
        let request_id = decision(&r.consent, &ed, &pq);
        ensure(self.released.insert(r.terms.replay))?;
        Ok(json!({"request_id":hex::encode(request_id),"approval":{
            "profile":"castalia/account/draft-1","member":Public::owner(w).keys(),
            "account_proof":r.account.map(hex::encode),"membership_proof":hex::encode(r.membership),
            "fee":r.terms.state.fee,"expires":r.terms.expires,"replay_id":r.terms.intent.replay_id,
            "recovery":r.terms.intent.recovery,"member_signature":{"ed":hex::encode(ed),"pq":hex::encode(pq)}
        }}).to_string())
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) mod host;
#[cfg(test)]
mod tests;
