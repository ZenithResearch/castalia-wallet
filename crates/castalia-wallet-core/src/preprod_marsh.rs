//! Typed holder authorization for the pilot Kettle and the wallet's own Preprod account.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{OpenedWallet, marsh_creation, preprod_payment::PREPROD_GENESIS};

const KETTLE: &str = "c8bac261b38c0ee4a983b8d52c22278b8f8032fb7154e06995dabf22";
const MARKER: &str = "50524f504f53414c5f5354415445";
const WALLET_DISCRIMINATOR: &str =
    "4a22689934287eb1a4b39243ea7048202825de76e1c8ff209821ab9d93ce0dcc";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PreprodSeed {
    transaction_id: String,
    output_index: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreationRequest {
    seed: PreprodSeed,
}

pub(crate) struct PendingPreprodMarsh {
    request_hash: String,
    controller: String,
    member_key: String,
    context: Value,
}

fn creation_terms(seed: PreprodSeed, controller: &str) -> Value {
    json!({
        "interface": "castalia.marsh-creation-authority.v1",
        "deployment": {
            "network": {
                "family": "Cardano",
                "id": { "kind": "testnet", "magic": 1 },
                "genesisKind": "shelley-genesis-raw-json-blake2b256",
                "genesisDigest": PREPROD_GENESIS,
            },
            "discriminator": WALLET_DISCRIMINATOR,
        },
        "seed": seed,
        "initialController": controller,
        "initialSecondary": { "kind": "absent" },
        "initialReceiver": {
            "address": { "payment": { "kind": "key", "hash": controller }, "stake": { "kind": "none" } },
            "datum": { "kind": "none" },
        },
        "fixedKettle": {
            "stateToken": { "policyId": KETTLE, "assetName": MARKER },
            "stateAddress": { "payment": { "kind": "script", "hash": KETTLE }, "stake": { "kind": "none" } },
        },
    })
}

impl PendingPreprodMarsh {
    pub(crate) fn prepare(
        wallet: &OpenedWallet,
        request: &str,
    ) -> marsh_creation::Result<(Self, String)> {
        let request = serde_json::from_value::<CreationRequest>(marsh_creation::parse(request)?)
            .map_err(|_| "invalid marsh creation request")?;
        let member_key = wallet.public_key_hex();
        let account = wallet
            .preprod_payment_account()
            .map_err(|_| "invalid payment account")?;
        let context = creation_terms(request.seed, &account.payment_key_hash);
        let transcript = marsh_creation::wallet_holder_transcript(&context, &member_key)?;
        let request_hash = hex::encode(marsh_creation::hash(&transcript));
        let review = json!({
            "schema": "castalia.preprod-marsh-holder-review.v1",
            "requestHash": request_hash,
            "memberKey": member_key,
            "paymentAddress": account.address,
            "context": context,
        });
        Ok((
            Self {
                request_hash,
                controller: account.payment_key_hash,
                member_key,
                context,
            },
            review.to_string(),
        ))
    }

    pub(crate) fn approve(
        self,
        wallet: &OpenedWallet,
        approved: &str,
    ) -> marsh_creation::Result<String> {
        let account = wallet
            .preprod_payment_account()
            .map_err(|_| "invalid payment account")?;
        if self.request_hash != approved
            || self.member_key != wallet.public_key_hex()
            || self.controller != account.payment_key_hash
        {
            return Err("creation review changed");
        }
        let transcript = marsh_creation::wallet_holder_transcript(&self.context, &self.member_key)?;
        let holder_signature = wallet
            .sign(&transcript)
            .map_err(|_| "cannot sign creation proof")?;
        let signature = URL_SAFE_NO_PAD.encode(holder_signature);
        let proof = json!({
            "schema": "castalia.marsh-wallet-creation-proof.v2",
            "memberKey": self.member_key,
            "holderSignature": signature,
        });
        Ok(json!({ "context": self.context, "proof": proof }).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, VerifyingKey};

    #[test]
    fn a_fresh_wallet_can_authorize_only_its_reviewed_marsh() {
        let wallet = wallet();
        let request = request().to_string();
        let (pending, review) = PendingPreprodMarsh::prepare(&wallet, &request).unwrap();
        let review: Value = serde_json::from_str(&review).unwrap();
        let result: Value = serde_json::from_str(
            &pending
                .approve(&wallet, review["requestHash"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(result["context"], review["context"]);
        assert_eq!(
            result["proof"]["schema"],
            "castalia.marsh-wallet-creation-proof.v2"
        );
        assert_eq!(result["proof"]["memberKey"], wallet.public_key_hex());
        assert!(result["proof"]["credential"].is_null());
        let (other, _) = crate::create_wallet("different test passphrase", 0).unwrap();
        let (pending, _) = PendingPreprodMarsh::prepare(&wallet, &request).unwrap();
        assert!(
            pending
                .approve(&other, review["requestHash"].as_str().unwrap())
                .is_err()
        );
    }

    fn wallet() -> OpenedWallet {
        crate::create_wallet("wallet test passphrase", 0).unwrap().0
    }

    fn request() -> Value {
        json!({"seed": {"transactionId": "7a".repeat(32), "outputIndex": 3}})
    }

    #[test]
    fn rejects_legacy_credentials_and_overrides() {
        let wallet = wallet();
        for field in [
            "credential",
            "initialReceiver",
            "initialController",
            "deployment",
        ] {
            let mut invalid = request();
            invalid[field] = Value::Null;
            assert!(PendingPreprodMarsh::prepare(&wallet, &invalid.to_string()).is_err());
        }
        let invalid = format!(
            r#"{{"seed": {{ "transactionId": "{}", "outputIndex": 1, "outputIndex": 2 }}}}"#,
            "7a".repeat(32)
        );
        assert!(PendingPreprodMarsh::prepare(&wallet, &invalid).is_err());
        let mut invalid = request();
        invalid["seed"]["outputIndex"] = json!(65536);
        assert!(PendingPreprodMarsh::prepare(&wallet, &invalid.to_string()).is_err());
    }

    #[test]
    fn signs_the_reviewed_wallet_owned_transcript() {
        let wallet = wallet();
        let account = wallet.preprod_payment_account().unwrap();
        let (pending, review) =
            PendingPreprodMarsh::prepare(&wallet, &request().to_string()).unwrap();
        let review: Value = serde_json::from_str(&review).unwrap();
        assert_eq!(review["paymentAddress"], account.address);
        assert_eq!(
            review["context"]["initialController"],
            account.payment_key_hash
        );
        assert_eq!(
            review["context"]["deployment"]["discriminator"],
            WALLET_DISCRIMINATOR
        );
        let result: Value = serde_json::from_str(
            &pending
                .approve(&wallet, review["requestHash"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let transcript =
            marsh_creation::wallet_holder_transcript(&review["context"], &wallet.public_key_hex())
                .unwrap();
        let signature: [u8; 64] = URL_SAFE_NO_PAD
            .decode(result["proof"]["holderSignature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let public: [u8; 32] = hex::decode(wallet.public_key_hex())
            .unwrap()
            .try_into()
            .unwrap();
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify_strict(&transcript, &Signature::from_bytes(&signature))
            .unwrap();
    }
}
