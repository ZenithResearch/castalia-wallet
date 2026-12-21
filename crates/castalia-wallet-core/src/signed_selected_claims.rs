//! A Wallet signs just the selected projection of its encrypted Person profile.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer as _, Verifier},
};
use rand_core::{OsRng, RngCore};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::{CustodyError, OpenedWallet, Result, closed, decode_exact, decode_hex_32, portable};

const SCHEMA: &str = "castalia.signed-selected-claims.v1";
const DOMAIN: &[u8] = b"castalia/signed-selected-claims/v1\0";
const ML_DSA_CONTEXT: &[u8] = b"castalia-signed-selected-claims-v1";
const MAX_BYTES: usize = 128 * 1024;
const MAX_TIMESTAMP: u64 = 9_007_199_254_740_991;

fn invalid() -> CustodyError {
    CustodyError::InvalidWalletFile
}

fn map(value: &Value) -> Result<&Map<String, Value>> {
    value.as_object().ok_or_else(invalid)
}

fn array(value: &Value) -> Result<&Vec<Value>> {
    value.as_array().ok_or_else(invalid)
}

fn exact(value: &Value, keys: &[&str]) -> Result<()> {
    let fields = map(value)?;
    if fields.len() == keys.len() && keys.iter().all(|key| fields.contains_key(*key)) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn selected_profile_claims(identity: &Value, owner: &str) -> Result<Value> {
    portable::identity(identity, owner).map_err(closed)?;
    let subject = &identity["subject"];
    let fields: Map<String, Value> = map(&subject["fields"])?
        .iter()
        .filter(|(_, claim)| {
            claim["disclosure"] == "selected"
                && claim["value"].as_str().is_some_and(|s| !s.is_empty())
        })
        .map(|(name, claim)| (name.clone(), claim["value"].clone()))
        .collect();
    let roles: Vec<Value> = array(&subject["roles"])?
        .iter()
        .filter(|claim| claim["disclosure"] == "selected")
        .map(|claim| claim["role"].clone())
        .collect();
    let mut claims = json!({ "fields": fields, "roles": roles });
    for name in ["affiliations", "journals"] {
        let mut selected = Vec::new();
        for claim in array(&subject[name])? {
            if claim["disclosure"] == "selected" {
                let mut data = map(claim)?.clone();
                data.remove("disclosure");
                selected.push(Value::Object(data));
            }
        }
        claims[name] = json!(selected);
    }
    if empty_claims(&claims)? {
        return Err(invalid());
    }
    Ok(claims)
}

fn empty_claims(claims: &Value) -> Result<bool> {
    Ok(map(&claims["fields"])?.is_empty()
        && array(&claims["roles"])?.is_empty()
        && array(&claims["affiliations"])?.is_empty()
        && array(&claims["journals"])?.is_empty())
}

fn validate_claims_shape(claims: &Value, owner: &str, created_at: u64) -> Result<()> {
    exact(claims, &["fields", "roles", "affiliations", "journals"])?;
    if empty_claims(claims)? {
        return Err(invalid());
    }
    let selected = map(&claims["fields"])?;
    let mut fields: Map<String, Value> = portable::IDENTITY_FIELDS
        .iter()
        .map(|name| {
            (
                (*name).to_owned(),
                json!({ "value": "", "disclosure": "private" }),
            )
        })
        .collect();
    for (name, claim) in selected {
        let field = fields.get_mut(name).ok_or_else(invalid)?;
        if claim.as_str().is_none_or(str::is_empty) {
            return Err(invalid());
        }
        *field = json!({ "value": claim, "disclosure": "selected" });
    }
    let roles: Vec<Value> = array(&claims["roles"])?
        .iter()
        .map(|role| json!({ "role": role, "disclosure": "selected" }))
        .collect();
    let mut subject =
        json!({ "type": "Person", "memberKey": owner, "fields": fields, "roles": roles });
    for name in ["affiliations", "journals"] {
        let mut projected = Vec::new();
        for claim in array(&claims[name])? {
            let mut data = map(claim)?.clone();
            if data
                .insert("disclosure".into(), json!("selected"))
                .is_some()
            {
                return Err(invalid());
            }
            projected.push(Value::Object(data));
        }
        subject[name] = json!(projected);
    }
    portable::identity(
        &json!({ "schema": "zenith.identity-section.v1", "version": 1, "subject": subject, "updatedAt": created_at }),
        owner,
    ).map_err(closed)
}

fn transcript(payload: &Value) -> Result<Vec<u8>> {
    let mut message = DOMAIN.to_vec();
    message.extend(serde_jcs::to_vec(payload).map_err(closed)?);
    Ok(message)
}

impl OpenedWallet {
    /// Sign only the approved projection reconstructed from the encrypted profile.
    pub fn sign_selected_claims(
        &self,
        encrypted_profile: &[u8],
        approved_claims: &str,
        created_at: u64,
    ) -> Result<String> {
        if approved_claims.len() > MAX_BYTES || created_at > MAX_TIMESTAMP {
            return Err(invalid());
        }
        let profile = self.open_identity_section(encrypted_profile)?;
        let identity = portable::parse_unique(&profile).map_err(closed)?;
        let owner = self.public_key_hex();
        let claims = selected_profile_claims(&identity, &owner)?;
        if claims != portable::parse_unique(approved_claims).map_err(closed)? {
            return Err(invalid());
        }
        let mut payload = json!({
            "schema": SCHEMA,
            "version": 1,
            "assurance": "self-asserted",
            "subject": { "type": "Person", "memberKey": owner, "mlDsa65PublicKey": self.ml_dsa_public_key_base64url() },
            "claims": claims,
            "createdAt": created_at
        });
        let message = transcript(&payload)?;
        let mut randomness = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(randomness.as_mut()).map_err(closed)?;
        let pq = self
            .ml_dsa_signing_key
            .try_sign_with_seed(&randomness, &message, ML_DSA_CONTEXT)
            .map_err(closed)?;
        payload["signatures"] = json!({
            "ed25519": B64.encode(self.signing_key.sign(&message).to_bytes()),
            "mlDsa65": B64.encode(pq),
        });
        let result = serde_jcs::to_string(&payload).map_err(closed)?;
        if result.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(result)
    }
}

/// Verify the portable self-assertion and return its verified public payload.
pub fn verify_signed_selected_claims(raw: &str) -> Result<Value> {
    if raw.len() > MAX_BYTES {
        return Err(invalid());
    }
    let mut value = portable::parse_unique(raw).map_err(closed)?;
    exact(
        &value,
        &[
            "schema",
            "version",
            "assurance",
            "subject",
            "claims",
            "createdAt",
            "signatures",
        ],
    )?;
    exact(
        &value["subject"],
        &["type", "memberKey", "mlDsa65PublicKey"],
    )?;
    exact(&value["signatures"], &["ed25519", "mlDsa65"])?;
    let created_at = value["createdAt"]
        .as_u64()
        .filter(|n| *n <= MAX_TIMESTAMP)
        .ok_or_else(invalid)?;
    if value["schema"] != SCHEMA
        || value["version"] != 1
        || value["assurance"] != "self-asserted"
        || value["subject"]["type"] != "Person"
    {
        return Err(invalid());
    }
    let owner = value["subject"]["memberKey"].as_str().ok_or_else(invalid)?;
    validate_claims_shape(&value["claims"], owner, created_at)?;
    let ed_key = VerifyingKey::from_bytes(&decode_hex_32(owner)?).map_err(closed)?;
    let ml_key = ml_dsa_65::PublicKey::try_from_bytes(decode_exact(
        value["subject"]["mlDsa65PublicKey"]
            .as_str()
            .ok_or_else(invalid)?,
    )?)
    .map_err(closed)?;
    let signatures = value
        .as_object_mut()
        .ok_or_else(invalid)?
        .remove("signatures")
        .ok_or_else(invalid)?;
    let message = transcript(&value)?;
    let signature = Signature::from_bytes(&decode_exact(
        signatures["ed25519"].as_str().ok_or_else(invalid)?,
    )?);
    ed_key.verify_strict(&message, &signature).map_err(closed)?;
    let pq = decode_exact(signatures["mlDsa65"].as_str().ok_or_else(invalid)?)?;
    if !ml_key.verify(&message, &pq, ML_DSA_CONTEXT) {
        return Err(invalid());
    }
    Ok(value)
}
