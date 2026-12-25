//! Reviewed signing for hosts that keep their own application rules.
//!
//! Core checks structure, binds one review to exact bytes and signs once. It
//! does not know what a message or transaction is for. The host must verify
//! intent and chain state and obtain the holder's approval before it approves.
use std::collections::BTreeSet;

use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cardano_cbor::{self, Node, Value};
use crate::{CardanoFundingNetworkV1, OpenedWallet, portable::parse_unique};

pub type Result<T> = std::result::Result<T, &'static str>;

const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_BODY_BYTES: usize = 16_384;
const MAX_ANCHOR_BYTES: usize = 16_384;
const MAX_REFERENCES: usize = 64;

/// Payment-only Conway body fields. Certificates, withdrawals, protocol
/// updates, votes, proposals and treasury fields are refused.
const BODY_FIELDS: &[i128] = &[0, 1, 2, 3, 7, 8, 9, 11, 13, 14, 15, 16, 17, 18];

/// Domains this crate uses for its own signatures, identifiers and keys.
/// A caller can never obtain a signature under one of them.
const RESERVED_TAGS: &[&str] = &[
    "castalia/access-request-approval/v1",
    "castalia/cardano-fixture-admission/v1",
    "castalia/cardano-fixture-admission/v2",
    "castalia/cardano-fixture-context/v1",
    "castalia/cardano-fixture-profile/v1",
    "castalia/castaway-local-section/v1",
    "castalia/castaway-wallet/wrapping/v1",
    "castalia/chain-account-id/v1",
    "castalia/chain-account/cardano-payment/v1",
    "castalia/chain-account/evm/v1",
    "castalia/chain-account/solana/v1",
    "castalia/chain-key-id/v1",
    "castalia/files-folder-backup/wrapping/v1",
    "castalia/files-key-wrap/v1",
    "castalia/member-application/v1",
    "castalia/read-access-approval/v1",
    "castalia/recovery-key/v1",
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

/// Domains of application modules that are still compiled into this crate
/// by their own features. They leave with those modules.
const APPLICATION_RESERVED_TAGS: &[&str] = &[
    #[cfg(feature = "preprod-marsh")]
    "castalia/chain-account/cardano-preprod-payment/v1",
    #[cfg(feature = "mainnet-marsh-preflight")]
    "castalia/mainnet-marsh-contribution-evidence/v1",
    #[cfg(feature = "mainnet-marsh-preflight")]
    "castalia/mainnet-marsh-fixture-evidence/v1",
];

enum Pending {
    Signature {
        review: String,
        member_key: String,
        message: Vec<u8>,
    },
    Transaction {
        review: String,
        payment_key_hash: String,
        body_hash: [u8; 32],
    },
}

/// One pending review at a time. A new review, an approval attempt, a cancel
/// or a wallet lock discards the previous one.
#[derive(Default)]
pub struct ReviewedCustody {
    pending: Option<Pending>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OutputReference {
    tx_hash: String,
    output_index: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Anchors {
    body_hash: String,
    inputs: Vec<OutputReference>,
    reference_inputs: Vec<OutputReference>,
    collateral_inputs: Vec<OutputReference>,
    max_fee: String,
}

fn lowercase_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decimal(s: &str) -> Result<u64> {
    if s.is_empty()
        || s.len() > 20
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid amount");
    }
    s.parse().map_err(|_| "invalid amount")
}

/// `name/name/vN`: at least three segments of lowercase letters, digits and
/// inner hyphens, ending in a version.
fn well_formed_tag(tag: &str) -> bool {
    let segments: Vec<&str> = tag.split('/').collect();
    let version = segments.last().copied().unwrap_or_default();
    (8..=64).contains(&tag.len())
        && segments.len() >= 3
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('-')
                && !segment.ends_with('-')
                && segment
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
        && version.len() >= 2
        && version.starts_with('v')
        && !version[1..].starts_with('0')
        && version[1..].bytes().all(|b| b.is_ascii_digit())
}

fn blake2b256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).expect("fixed digest length");
    hasher.update(bytes);
    let mut digest = [0; 32];
    hasher
        .finalize_variable(&mut digest)
        .expect("fixed digest buffer");
    digest
}

fn cbor<T>(result: cardano_cbor::CborResult<T>) -> Result<T> {
    result.map_err(|error| error.0)
}

fn anchored(references: Vec<OutputReference>) -> Result<BTreeSet<OutputReference>> {
    let count = references.len();
    if count > MAX_REFERENCES || references.iter().any(|r| !lowercase_hex(&r.tx_hash, 32)) {
        return Err("invalid transaction reference");
    }
    let set: BTreeSet<_> = references.into_iter().collect();
    if set.len() != count {
        return Err("duplicate transaction reference");
    }
    Ok(set)
}

fn references(entries: Option<&Node>) -> Result<BTreeSet<OutputReference>> {
    let mut result = BTreeSet::new();
    let Some(entries) = entries else {
        return Ok(result);
    };
    for entry in cbor(entries.set())? {
        let [hash, index] = cbor(entry.array())? else {
            return Err("invalid transaction reference");
        };
        let hash = cbor(hash.bytes())?;
        let output_index =
            u16::try_from(cbor(index.int())?).map_err(|_| "invalid transaction reference")?;
        if hash.len() != 32
            || !result.insert(OutputReference {
                tx_hash: hex::encode(hash),
                output_index,
            })
        {
            return Err("invalid transaction reference");
        }
    }
    Ok(result)
}

fn amount(node: &Node) -> Result<u64> {
    u64::try_from(cbor(node.int())?).map_err(|_| "invalid amount")
}

/// Address, lovelace and whether the output is ADA only with no datum or script.
fn output(node: &Node, network_id: u8) -> Result<serde_json::Value> {
    let (address, value, extra) = match &node.value {
        Value::Map(_) => {
            cbor(node.closed_map(&[0, 1, 2, 3]))?;
            (
                cbor(node.required(0))?,
                cbor(node.required(1))?,
                cbor(node.field(2))?.is_some() || cbor(node.field(3))?.is_some(),
            )
        }
        _ => match cbor(node.array())? {
            [address, value] => (address, value, false),
            [address, value, _] => (address, value, true),
            _ => return Err("unsupported output"),
        },
    };
    let address = cbor(address.bytes())?;
    let header = address
        .first()
        .copied()
        .ok_or("unsupported output address")?;
    let supported = match header >> 4 {
        0..=3 => address.len() == 57,
        6 | 7 => address.len() == 29,
        _ => false,
    };
    if !supported || header & 0x0f != network_id {
        return Err("unsupported or wrong-network output address");
    }
    let (lovelace, assets) = match &value.value {
        Value::Int(_) => (amount(value)?, false),
        _ => {
            let [coin, assets] = cbor(value.array())? else {
                return Err("unsupported output value");
            };
            cbor(assets.map())?;
            (amount(coin)?, true)
        }
    };
    Ok(json!({
        "address": hex::encode(address),
        "lovelace": lovelace.to_string(),
        "plain": !assets && !extra,
    }))
}

impl ReviewedCustody {
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    /// Review a message that starts with `tag` and a zero byte. The returned
    /// text is what the holder approves.
    pub fn review_tagged_signature(
        &mut self,
        wallet: &OpenedWallet,
        tag: &str,
        message: &[u8],
    ) -> Result<String> {
        self.cancel();
        if !well_formed_tag(tag) {
            return Err("invalid signature tag");
        }
        // A tag that extends a reserved one is refused as well.
        if RESERVED_TAGS
            .iter()
            .chain(APPLICATION_RESERVED_TAGS)
            .any(|reserved| tag.starts_with(reserved))
        {
            return Err("reserved signature tag");
        }
        let prefix = tag.len() + 1;
        // Other custody paths sign raw 32-byte digests with this key, so a
        // tagged message may never be exactly that long.
        if message.len() <= prefix
            || message.len() == 32
            || message.len() > MAX_MESSAGE_BYTES
            || !message.starts_with(tag.as_bytes())
            || message[tag.len()] != 0
        {
            return Err("message does not carry its tag");
        }
        let member_key = wallet.public_key_hex();
        let review = serde_jcs::to_string(&json!({
            "schema": "castalia.tagged-signature-review.v1",
            "tag": tag,
            "memberKey": member_key,
            "messageBytes": message.len(),
            "messageSha256": hex::encode(Sha256::digest(message)),
        }))
        .map_err(|_| "could not encode review")?;
        self.pending = Some(Pending::Signature {
            review: review.clone(),
            member_key,
            message: message.to_vec(),
        });
        Ok(review)
    }

    /// Sign the reviewed message once with the member key.
    pub fn approve_tagged_signature(
        &mut self,
        wallet: &OpenedWallet,
        approved: &str,
    ) -> Result<[u8; 64]> {
        match self.pending.take() {
            Some(Pending::Signature {
                review,
                member_key,
                message,
            }) if review == approved && member_key == wallet.public_key_hex() => {
                wallet.sign(&message).map_err(|_| "signing failed")
            }
            _ => Err("no matching signature review"),
        }
    }

    /// Review an exact payment transaction body for this wallet's account on
    /// `network`. `anchors` states the body hash, every input the body may
    /// use and the highest fee the host accepts.
    pub fn review_cardano_transaction(
        &mut self,
        wallet: &OpenedWallet,
        network: &CardanoFundingNetworkV1,
        body: &[u8],
        anchors: &str,
    ) -> Result<String> {
        self.cancel();
        if body.is_empty() || body.len() > MAX_BODY_BYTES || anchors.len() > MAX_ANCHOR_BYTES {
            return Err("transaction review size limit");
        }
        let anchors: Anchors =
            serde_json::from_value(parse_unique(anchors).map_err(|_| "invalid anchors")?)
                .map_err(|_| "invalid anchors")?;
        let body_hash = blake2b256(body);
        if anchors.body_hash != hex::encode(body_hash) {
            return Err("body differs from its anchor");
        }
        let max_fee = decimal(&anchors.max_fee)?;
        let account = wallet
            .cardano_funding_account(network)
            .map_err(|_| "could not derive payment account")?;
        let network_id = u8::from(network.is_mainnet());

        let node = cbor(cardano_cbor::parse(body))?;
        cbor(node.closed_map(BODY_FIELDS))?;
        if cbor(cbor(node.required(15))?.int())? != i128::from(network_id) {
            return Err("explicit network marker required");
        }
        let inputs = references(Some(cbor(node.required(0))?))?;
        let reference_inputs = references(cbor(node.field(18))?)?;
        let collateral_inputs = references(cbor(node.field(13))?)?;
        if inputs.is_empty()
            || inputs != anchored(anchors.inputs)?
            || reference_inputs != anchored(anchors.reference_inputs)?
            || collateral_inputs != anchored(anchors.collateral_inputs)?
            || !inputs.is_disjoint(&reference_inputs)
            || !inputs.is_disjoint(&collateral_inputs)
            || !reference_inputs.is_disjoint(&collateral_inputs)
        {
            return Err("transaction inputs differ from their anchors");
        }
        let fee = amount(cbor(node.required(2))?)?;
        if fee > max_fee {
            return Err("fee above the anchored limit");
        }
        let expiry_slot = amount(cbor(node.required(3))?)?;
        let outputs = cbor(cbor(node.required(1))?.array())?
            .iter()
            .map(|node| output(node, network_id))
            .collect::<Result<Vec<_>>>()?;
        if outputs.is_empty() {
            return Err("transaction has no outputs");
        }
        let collateral_return = cbor(node.field(16))?
            .map(|node| output(node, network_id))
            .transpose()?;
        let total_collateral = cbor(node.field(17))?
            .map(amount)
            .transpose()?
            .map(|lovelace| lovelace.to_string());
        // Without a stated total, a failed script could take every collateral input.
        if collateral_inputs.is_empty() != total_collateral.is_none() {
            return Err("collateral needs a stated total");
        }
        let mut signers = BTreeSet::new();
        for signer in cbor(cbor(node.required(14))?.set())? {
            let signer = cbor(signer.bytes())?;
            if signer.len() != 28 || !signers.insert(hex::encode(signer)) {
                return Err("invalid required signers");
            }
        }
        if !signers.contains(account.payment_key_hash()) {
            return Err("wallet is not a required signer");
        }

        let review = serde_jcs::to_string(&json!({
            "schema": "castalia.cardano-transaction-review.v1",
            "network": network,
            "address": account.address(),
            "paymentKeyHash": account.payment_key_hash(),
            "bodyHash": anchors.body_hash,
            "fee": fee.to_string(),
            "expirySlot": expiry_slot.to_string(),
            "inputs": inputs,
            "referenceInputs": reference_inputs,
            "collateralInputs": collateral_inputs,
            "requiredSigners": signers,
            "outputs": outputs,
            "collateralReturn": collateral_return,
            "totalCollateral": total_collateral,
            "mints": cbor(node.field(9))?.is_some(),
        }))
        .map_err(|_| "could not encode review")?;
        self.pending = Some(Pending::Transaction {
            review: review.clone(),
            payment_key_hash: account.payment_key_hash().to_owned(),
            body_hash,
        });
        Ok(review)
    }

    /// Witness the reviewed body once with the wallet's payment key.
    pub fn witness_cardano_transaction(
        &mut self,
        wallet: &OpenedWallet,
        approved: &str,
        body: &[u8],
    ) -> Result<String> {
        let Some(Pending::Transaction {
            review,
            payment_key_hash,
            body_hash,
        }) = self.pending.take()
        else {
            return Err("no matching transaction review");
        };
        let root = Zeroizing::new(wallet.signing_key.to_bytes());
        let (public, hash) = crate::chain_accounts::cardano_payment_public(&root)
            .map_err(|_| "could not derive payment account")?;
        if review != approved
            || payment_key_hash != hex::encode(hash)
            || body.len() > MAX_BODY_BYTES
            || blake2b256(body) != body_hash
        {
            return Err("no matching transaction review");
        }
        let (key, signature) = crate::chain_accounts::cardano_payment_witness(&root, &body_hash);
        if key != public {
            return Err("signing failed");
        }
        Ok(json!({"publicKey": hex::encode(key), "signature": hex::encode(signature)}).to_string())
    }
}
