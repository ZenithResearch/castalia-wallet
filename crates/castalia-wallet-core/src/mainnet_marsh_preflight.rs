//! Structural preflight for a prospective mainnet custody integration.
//! External input and intent anchors are claims that require independent verification.
use std::collections::BTreeSet;

use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use serde::{Deserialize, Serialize};

use crate::cardano_cbor::{self, CborError, CborResult, Node};
use crate::{OpenedWallet, cardano_account::CardanoFundingNetworkV1};

const MAX_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Create,
    Contribute,
    Withdraw,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Input {
    tx_hash: String,
    output_index: u16,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Anchors {
    operation: Operation,
    body_hash: String,
    manifest_sha256: String,
    expected_signer: String,
    #[serde(deserialize_with = "unique_inputs")]
    inputs: BTreeSet<Input>,
    #[serde(deserialize_with = "unique_inputs")]
    reference_inputs: BTreeSet<Input>,
    #[serde(deserialize_with = "unique_inputs")]
    collateral_inputs: BTreeSet<Input>,
}

fn unique_inputs<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<Input>, D::Error> {
    let refs = Vec::<Input>::deserialize(deserializer)?;
    let count = refs.len();
    let set = refs.into_iter().collect::<BTreeSet<_>>();
    if set.len() != count {
        return Err(serde::de::Error::custom("duplicate input anchor"));
    }
    Ok(set)
}

fn lowercase_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn refs(entries: Option<&Node>) -> CborResult<BTreeSet<Input>> {
    let mut result = BTreeSet::new();
    if let Some(entries) = entries {
        for entry in entries.set()? {
            let [hash, index] = entry.array()? else {
                return Err(CborError("invalid input reference"));
            };
            let hash = hash.bytes()?;
            let output_index =
                u16::try_from(index.int()?).map_err(|_| CborError("invalid input index"))?;
            if hash.len() != 32
                || !result.insert(Input {
                    tx_hash: hex::encode(hash),
                    output_index,
                })
            {
                return Err(CborError("invalid or duplicate input reference"));
            }
        }
    }
    Ok(result)
}

fn mainnet_output(node: &Node) -> CborResult<()> {
    let address = match &node.value {
        cardano_cbor::Value::Map(_) => {
            node.closed_map(&[0, 1, 2, 3])?;
            node.required(1)?;
            node.required(0)?
        }
        _ => match node.array()? {
            [address, _] | [address, _, _] => address,
            _ => return Err(CborError("unsupported output shape")),
        },
    };
    let address = address.bytes()?;
    match (address.first().copied(), address.len()) {
        (Some(0x01 | 0x11 | 0x21 | 0x31), 57) | (Some(0x61 | 0x71), 29) => Ok(()),
        _ => Err(CborError("unsupported or wrong-network output address")),
    }
}

#[cfg(all(feature = "mainnet-marsh-creation", any(test, target_arch = "wasm32")))]
pub(crate) fn check_creation_body(
    body: &[u8],
    payment_key_hash: &str,
    seed: &(String, u16),
) -> CborResult<()> {
    let node = cardano_cbor::parse(body)?;
    node.closed_map(&[0, 1, 2, 3, 9, 11, 13, 14, 15, 16, 17, 18])?;
    let signers = node.required(14)?.set()?;
    let outputs = node.required(1)?.array()?;
    if node.required(15)?.int()? != 1
        || signers.len() != 1
        || hex::encode(signers[0].bytes()?) != payment_key_hash
        || outputs.len() != 2
        || refs(Some(node.required(0)?))?
            != BTreeSet::from([Input {
                tx_hash: seed.0.clone(),
                output_index: seed.1,
            }])
        || refs(Some(node.required(13)?))?.len() != 1
        || refs(Some(node.required(18)?))?.len() != 1
        || node.required(2)?.int()? <= 0
        || node.required(2)?.int()? >= 3_000_000
        || node.required(17)?.int()? != 5_000_000
    {
        return Err(CborError("unexpected mainnet creation body"));
    }
    node.required(9)?;
    node.required(11)?;
    node.required(3)?;
    mainnet_output(&outputs[0])?;
    let expected = format!("61{payment_key_hash}");
    if outputs[0].required(0)?.bytes()?.first() != Some(&0x71)
        || hex::encode(plain_ada(&outputs[1])?.0) != expected
        || hex::encode(plain_ada(node.required(16)?)?.0) != expected
    {
        return Err(CborError("unexpected mainnet creation outputs"));
    }
    Ok(())
}

fn inspect(body: &[u8], raw: &str, payment_key_hash: &str) -> CborResult<String> {
    if body.len() > MAX_BYTES || raw.len() > MAX_BYTES {
        return Err(CborError("mainnet preflight size limit"));
    }
    let anchors: Anchors =
        serde_json::from_str(raw).map_err(|_| CborError("invalid mainnet preflight anchors"))?;
    if !lowercase_hex(&anchors.manifest_sha256, 32) || anchors.expected_signer != payment_key_hash {
        return Err(CborError("invalid manifest digest or wallet signer"));
    }
    if anchors.body_hash != body_digest(body) {
        return Err(CborError("reviewed body changed"));
    }

    let node = cardano_cbor::parse(body)?;
    node.closed_map(&[0, 1, 2, 3, 8, 9, 11, 13, 14, 15, 16, 17, 18])?;
    if node.required(15)?.int()? != 1 {
        return Err(CborError("explicit mainnet body marker required"));
    }
    let inputs = refs(Some(node.required(0)?))?;
    let references = refs(node.field(18)?)?;
    let collateral = refs(node.field(13)?)?;
    if inputs.is_empty()
        || inputs != anchors.inputs
        || references != anchors.reference_inputs
        || collateral != anchors.collateral_inputs
        || !inputs.is_disjoint(&references)
        || !inputs.is_disjoint(&collateral)
        || !references.is_disjoint(&collateral)
    {
        return Err(CborError("invalid or changed transaction references"));
    }
    let outputs = node.required(1)?.array()?;
    if outputs.is_empty() || node.required(2)?.int()? < 0 {
        return Err(CborError("outputs and nonnegative fee required"));
    }
    for output in outputs {
        mainnet_output(output)?;
    }
    if let Some(return_output) = node.field(16)? {
        mainnet_output(return_output)?;
    }
    let mut signers = BTreeSet::new();
    for signer in node.required(14)?.set()? {
        let signer = signer.bytes()?;
        if signer.len() != 28 || !signers.insert(hex::encode(signer)) {
            return Err(CborError("invalid required signer set"));
        }
    }
    if !signers.contains(payment_key_hash) {
        return Err(CborError("wallet missing from explicit signer set"));
    }
    serde_json::to_string(&serde_json::json!({
        "schema": "castalia.mainnet-marsh-structural-preflight.v1",
        "network": CardanoFundingNetworkV1::mainnet(),
        "anchors": anchors,
    }))
    .map_err(|_| CborError("could not encode mainnet preflight"))
}

impl OpenedWallet {
    /// Check an exact body and caller's anchors against this wallet's mainnet account.
    pub fn preflight_mainnet_marsh(&self, body: &[u8], anchors_json: &str) -> CborResult<String> {
        let account = self
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .map_err(|_| CborError("could not derive mainnet payment account"))?;
        inspect(body, anchors_json, account.payment_key_hash())
    }
}

// The narrow ADA contribution builder uses one source and exactly one gift
// and change output, mirroring the established donation envelope.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ContributionTerms {
    destination_address: String,
    lovelace: u64,
    fee: u64,
    change_lovelace: u64,
    expiry_slot: u64,
}

fn plain_ada(output: &Node) -> CborResult<(&[u8], u64)> {
    let (address, value) = match &output.value {
        cardano_cbor::Value::Map(_) => {
            output.closed_map(&[0, 1])?;
            (output.required(0)?, output.required(1)?)
        }
        _ => {
            let [address, value] = output.array()? else {
                return Err(CborError("expected plain ADA output"));
            };
            (address, value)
        }
    };
    let amount = u64::try_from(value.int()?).map_err(|_| CborError("invalid lovelace amount"))?;
    Ok((address.bytes()?, amount))
}

fn body_digest(body: &[u8]) -> String {
    hex::encode(body_digest_bytes(body))
}

fn body_digest_bytes(body: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).expect("fixed digest length");
    hasher.update(body);
    let mut digest = [0; 32];
    hasher
        .finalize_variable(&mut digest)
        .expect("fixed digest buffer");
    digest
}

impl OpenedWallet {
    /// Check a one-input, ADA-only gift against the explicitly reviewed terms.
    /// The caller must independently establish that the destination is the
    /// intended Marsh and that the source is valid, on mainnet, and unspent.
    pub fn preflight_mainnet_marsh_contribution(
        &self,
        body: &[u8],
        anchors_json: &str,
        terms_json: &str,
        source_body: &[u8],
    ) -> CborResult<String> {
        let report = self.preflight_mainnet_marsh(body, anchors_json)?;
        if terms_json.len() > 1024 || source_body.len() > MAX_BYTES {
            return Err(CborError("contribution evidence size limit"));
        }
        let terms: ContributionTerms = serde_json::from_str(terms_json)
            .map_err(|_| CborError("invalid contribution terms"))?;
        let anchors: Anchors = serde_json::from_str(anchors_json)
            .map_err(|_| CborError("invalid contribution anchors"))?;
        let node = cardano_cbor::parse(body)?;
        node.closed_map(&[0, 1, 2, 3, 14, 15])?;
        let account = self
            .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
            .map_err(|_| CborError("could not derive mainnet payment account"))?;
        let (_, change_address) =
            bech32::decode(account.address()).map_err(|_| CborError("invalid change address"))?;
        let (hrp, destination) = bech32::decode(&terms.destination_address)
            .map_err(|_| CborError("invalid contribution destination"))?;
        if anchors.operation != Operation::Contribute
            || hrp.as_str() != "addr"
            || destination.len() != 29
            || destination.first() != Some(&0x71)
            || terms.lovelace == 0
            || terms.change_lovelace == 0
            || terms.fee == 0
            || terms.expiry_slot == 0
            || node.required(2)?.int()? != i128::from(terms.fee)
            || node.required(3)?.int()? != i128::from(terms.expiry_slot)
            || node.required(14)?.set()?.len() != 1
        {
            return Err(CborError("contribution differs from reviewed terms"));
        }
        let [gift, change] = node.required(1)?.array()? else {
            return Err(CborError("contribution requires gift and change"));
        };
        if plain_ada(gift)? != (destination.as_slice(), terms.lovelace)
            || plain_ada(change)? != (change_address.as_slice(), terms.change_lovelace)
        {
            return Err(CborError("changed gift or change output"));
        }
        let mut inputs = anchors.inputs.iter();
        let source = inputs
            .next()
            .ok_or(CborError("missing contribution source"))?;
        if inputs.next().is_some() || source.tx_hash != body_digest(source_body) {
            return Err(CborError("contribution source body mismatch"));
        }
        let source = cardano_cbor::parse(source_body)?
            .required(1)?
            .array()?
            .get(usize::from(source.output_index))
            .ok_or(CborError("source output missing"))
            .and_then(plain_ada)
            .map(|(address, amount)| (address == change_address, amount))?;
        let total = terms
            .lovelace
            .checked_add(terms.change_lovelace)
            .and_then(|sum| sum.checked_add(terms.fee))
            .ok_or(CborError("contribution amount overflow"))?;
        if source != (true, total) {
            return Err(CborError(
                "source must be wallet-owned plain ADA and cover exact outputs and fee",
            ));
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    pub(super) const KEY: &str = "9c55c12c407940403cf9295e029d7ccc39aa2c3820b4f74d6a92be4e";

    pub(super) fn vector_wallet() -> OpenedWallet {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/contracts/castalia-wallet-custody-v1.vector.json"
        ))
        .unwrap();
        crate::import_wallet(
            &serde_json::to_vec(&vector["container"]).unwrap(),
            vector["inputs"]["passphraseUnicode"].as_str().unwrap(),
        )
        .unwrap()
    }

    pub(super) fn fixture(network: u8, gift_header: u8) -> (Vec<u8>, Value, Vec<u8>) {
        let source = hex::decode(format!("a1018182581d61{KEY}1864")).unwrap();
        let input = body_digest(&source);
        let gift = "5a".repeat(28);
        let body = hex::decode(format!(
            "a60081825820{input}00018282581d{gift_header:02x}{gift}182882581d61{KEY}1832020a0318640e81581c{KEY}0f{network:02x}"
        ))
        .unwrap();
        let anchors = json!({
            "operation": "contribute", "bodyHash": body_digest(&body),
            "manifestSha256": "ab".repeat(32), "expectedSigner": KEY,
            "inputs": [{"txHash": input, "outputIndex": 0}],
            "referenceInputs": [], "collateralInputs": [],
        });
        (body, anchors, source)
    }

    #[test]
    fn refuses_changed_body_network_and_reference() {
        let (mut body, mut anchors, _) = fixture(1, 0x71);
        assert!(inspect(&body, &anchors.to_string(), KEY).is_ok());

        body.truncate(body.len() - 2);
        assert!(inspect(&body, &anchors.to_string(), KEY).is_err());
        body[0] = 0xa5;
        anchors["bodyHash"] = json!(body_digest(&body));
        assert!(inspect(&body, &anchors.to_string(), KEY).is_err());

        for (network, header) in [(0, 0x71), (1, 0x70)] {
            let (body, anchors, _) = fixture(network, header);
            assert!(inspect(&body, &anchors.to_string(), KEY).is_err());
        }
        let (body, mut anchors, _) = fixture(1, 0x71);
        anchors["inputs"][0]["outputIndex"] = json!(1);
        assert!(inspect(&body, &anchors.to_string(), KEY).is_err());
    }

    #[test]
    fn output_index_matches_web_unsigned_16_bit_boundary() {
        let (body, mut anchors, _) = fixture(1, 0x71);
        // The fixture's first input index occupies byte 38.
        assert_eq!(body[38], 0);
        let with_index = |index: &[u8]| [&body[..38], index, &body[39..]].concat();

        let max = with_index(&[0x19, 0xff, 0xff]);
        anchors["inputs"][0]["outputIndex"] = json!(65535);
        anchors["bodyHash"] = json!(body_digest(&max));
        assert!(inspect(&max, &anchors.to_string(), KEY).is_ok());

        let over_max = with_index(&[0x1a, 0x00, 0x01, 0x00, 0x00]);
        anchors["bodyHash"] = json!(body_digest(&over_max));
        assert_eq!(
            inspect(&over_max, &anchors.to_string(), KEY),
            Err(CborError("invalid input index"))
        );

        anchors["bodyHash"] = json!(body_digest(&max));
        anchors["inputs"][0]["outputIndex"] = json!(65536);
        assert_eq!(
            inspect(&max, &anchors.to_string(), KEY),
            Err(CborError("invalid mainnet preflight anchors"))
        );
    }

    #[test]
    fn recovered_payment_identity_checks_only_exact_plain_ada_gift() {
        let wallet = vector_wallet();
        let (body, mut anchors, mut source) = fixture(1, 0x71);
        let destination = bech32::encode::<bech32::Bech32>(
            bech32::Hrp::parse("addr").unwrap(),
            &[vec![0x71], vec![0x5a; 28]].concat(),
        )
        .unwrap();
        let mut terms = json!({
            "destinationAddress": destination,
            "lovelace": 40, "fee": 10, "changeLovelace": 50, "expirySlot": 100,
        });
        let run = |anchors: &Value, terms: &Value, source: &[u8]| {
            wallet.preflight_mainnet_marsh_contribution(
                &body,
                &anchors.to_string(),
                &terms.to_string(),
                source,
            )
        };
        assert!(run(&anchors, &terms, &source).is_ok());
        terms["lovelace"] = json!(41);
        assert!(run(&anchors, &terms, &source).is_err());
        terms["lovelace"] = json!(40);
        anchors["operation"] = json!("withdraw");
        assert!(run(&anchors, &terms, &source).is_err());
        anchors["operation"] = json!("contribute");
        source.push(0);
        assert!(run(&anchors, &terms, &source).is_err());
    }
}

#[cfg(any(not(target_arch = "wasm32"), feature = "mainnet-marsh-custody"))]
pub mod contribution_custody;
#[cfg(feature = "mainnet-marsh-custody")]
pub mod custody;
