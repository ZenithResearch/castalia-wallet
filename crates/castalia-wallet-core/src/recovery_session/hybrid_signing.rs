use super::{RecoverySession, Result, installation_id};
use crate::{MAX_WALLET_BYTES, OpenedWallet};
use base64::{Engine, engine::general_purpose::STANDARD};
use fips204::traits::Signer as _;
use rand_core::OsRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAX_CONTEXTS: usize = 16;
const MAX_REVIEW_SECONDS: u64 = 300;

pub(super) struct HybridSigning {
    contexts: Vec<String>,
    pending: Option<PendingReview>,
}

struct PendingReview {
    token: String,
    context: String,
    transcript: Zeroizing<Vec<u8>>,
    digest: String,
    owner: String,
    commitment: String,
    expires_at: u64,
    deadline: Instant,
}

impl PendingReview {
    fn require_live(&self) -> Result<()> {
        if Instant::now() >= self.deadline || unix_seconds()? >= self.expires_at {
            return Err("hybrid_signing_review_stale");
        }
        Ok(())
    }
}

impl HybridSigning {
    fn new(contexts: Vec<String>) -> Result<Self> {
        if contexts.is_empty()
            || contexts.len() > MAX_CONTEXTS
            || contexts.iter().any(|context| !valid_context(context))
            || contexts
                .iter()
                .enumerate()
                .any(|(index, value)| contexts[..index].contains(value))
        {
            return Err("invalid_hybrid_signing_policy");
        }
        Ok(Self {
            contexts,
            pending: None,
        })
    }

    fn validate_transcript(&self, context: &str, transcript: &[u8]) -> Result<()> {
        if !self.contexts.iter().any(|allowed| allowed == context) {
            return Err("invalid_hybrid_signing_transcript");
        }
        let body = transcript
            .strip_prefix(context.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"\0"))
            .ok_or("invalid_hybrid_signing_transcript")?;
        // A Dregg outer turn always signs exactly 32 raw bytes.
        if transcript.len() == 32 || body.is_empty() || body.len() > MAX_WALLET_BYTES {
            return Err("invalid_hybrid_signing_transcript");
        }
        Ok(())
    }
}

// Only draft application domains. Never let this policy authorize established
// enrollment, access or service transcripts that have their own review paths.
fn valid_context(context: &str) -> bool {
    context.len() <= 255
        && context.ends_with("/draft-1")
        && context.bytes().filter(|&byte| byte == b'/').count() >= 2
        && context.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

impl RecoverySession {
    /// Selects the trusted native host's contexts before any requests or unlock.
    pub fn new_with_hybrid_signing_draft(contexts: Vec<String>) -> Result<Self> {
        Ok(Self {
            hybrid_signing: Some(HybridSigning::new(contexts)?),
            ..Self::default()
        })
    }

    /// Invalidate consent if transport framing fails before command dispatch.
    pub fn clear_hybrid_signing(&mut self) {
        if let Some(signing) = self.hybrid_signing.as_mut() {
            signing.pending = None;
        }
    }

    pub(super) fn prepare_hybrid_signing(
        &mut self,
        context: String,
        encoded: String,
        owner_public_key: String,
        owner_ml_dsa_commitment: String,
        expires_at: u64,
    ) -> Result<Value> {
        if self.pending.is_some() {
            return Err("hybrid_signing_review_stale");
        }
        let started = Instant::now();
        let now = unix_seconds()?;
        let lifetime = expires_at
            .checked_sub(now)
            .filter(|seconds| (1..=MAX_REVIEW_SECONDS).contains(seconds))
            .ok_or("invalid_hybrid_signing_expiry")?;
        let wallet = self.graph_wallet_v2()?;
        check_owner(wallet, &owner_public_key, &owner_ml_dsa_commitment)?;
        let signing = self
            .hybrid_signing
            .as_mut()
            .ok_or("hybrid_signing_unavailable")?;
        let encoded = Zeroizing::new(encoded);
        let transcript = Zeroizing::new(
            STANDARD
                .decode(encoded.as_bytes())
                .map_err(|_| "invalid_hybrid_signing_transcript")?,
        );
        signing.validate_transcript(&context, &transcript)?;
        let pending = PendingReview {
            token: installation_id(),
            digest: hex::encode(Sha256::digest(&*transcript)),
            context,
            transcript,
            owner: owner_public_key,
            commitment: owner_ml_dsa_commitment,
            expires_at,
            deadline: started + Duration::from_secs(lifetime),
        };
        let preview = json!({
            "token":pending.token, "context":pending.context, "reviewedSha256":pending.digest,
            "ownerPublicKey":pending.owner, "ownerMlDsaCommitment":pending.commitment,
            "expiresAt":pending.expires_at,
        });
        signing.pending = Some(pending);
        Ok(preview)
    }

    pub(super) fn approve_hybrid_signing(&mut self, token: &str, digest: &str) -> Result<Value> {
        let signing = self
            .hybrid_signing
            .as_mut()
            .ok_or("hybrid_signing_unavailable")?;
        let pending = signing
            .pending
            .take_if(|review| review.token == token)
            .ok_or("hybrid_signing_review_stale")?;
        if pending.digest != digest {
            return Err("hybrid_signing_review_stale");
        }
        pending.require_live()?;
        let wallet = self.graph_wallet_v2()?;
        check_owner(wallet, &pending.owner, &pending.commitment)?;
        let signing = self
            .hybrid_signing
            .as_ref()
            .ok_or("hybrid_signing_unavailable")?;
        signing.validate_transcript(&pending.context, &pending.transcript)?;
        let pq = wallet
            .ml_dsa_signing_key
            .try_sign_with_rng(&mut OsRng, &pending.transcript, pending.context.as_bytes())
            .map_err(|_| "hybrid_signing_failed")?;
        let ed = wallet
            .sign(&pending.transcript)
            .map_err(|_| "hybrid_signing_failed")?;
        pending.require_live()?;
        Ok(json!({
            "ed25519Signature":STANDARD.encode(ed),
            "mlDsa65Signature":STANDARD.encode(pq),
            "mlDsa65PublicKey":STANDARD.encode(wallet.ml_dsa_public_key),
        }))
    }

    pub(super) fn cancel_hybrid_signing(&mut self, token: &str) -> Result<Value> {
        let signing = self
            .hybrid_signing
            .as_mut()
            .ok_or("hybrid_signing_unavailable")?;
        Ok(json!({"cancelled":signing.pending.take_if(|review| review.token == token).is_some()}))
    }
}

fn check_owner(wallet: &OpenedWallet, public_key: &str, commitment: &str) -> Result<()> {
    if wallet.public_key_hex() != public_key
        || wallet.ml_dsa_public_key_commitment_hex() != commitment
    {
        return Err("hybrid_signing_owner_changed");
    }
    Ok(())
}

fn unix_seconds() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| "wallet_clock_unavailable")
}
