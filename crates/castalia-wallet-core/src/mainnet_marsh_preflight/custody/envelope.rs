//! Closed synthetic ledger profile. A fixture signature alone cannot widen these rules.
use super::*;
use crate::cardano_cbor::Value;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Terms {
    outputs: Vec<Output>,
    fee: u64,
    expiry_slot: u64,
    valid_from_slot: u64,
    gross_lovelace: u64,
    kettle_lovelace: u64,
    prior_carry: u64,
    beneficiary_support: u64,
    kettle_support: u64,
    protected_lovelace: u64,
    marker_hex: String,
    script_data_hash: String,
    purpose: String,
    payer_lovelace: u64,
    prior_state_cbor: String,
    resolved_inputs: Vec<Resolved>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Output {
    role: String,
    address_hex: String,
    lovelace: u64,
    datum_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Resolved {
    role: String,
    tx_hash: String,
    output_index: u16,
    output_cbor: String,
}

const MARSH: [u8; 28] = [0x5a; 28];
const KETTLE: [u8; 28] = [0x6b; 28];
const MARKER: [u8; 32] = [1; 32];

fn require(condition: bool) -> CborResult<()> {
    if condition {
        Ok(())
    } else {
        Err(CborError("unsupported or inconsistent fixture"))
    }
}

fn data(node: &Node, tag: u64) -> CborResult<&[Node]> {
    let (actual, fields) = node.constructor()?;
    require(actual == tag)?;
    Ok(fields.to_vec())
}

fn datum(output: &Node) -> CborResult<Node> {
    let [format, value] = output.required(2)?.array()? else {
        return Err(CborError("invalid inline datum"));
    };
    require(format.int()? == 1)?;
    let Value::Tag(24, payload) = &value.value else {
        return Err(CborError("expected embedded datum CBOR"));
    };
    cardano_cbor::parse(payload.bytes()?)
}

fn check_marker(node: &Node) -> CborResult<()> {
    let [(policy, assets)] = node.map()? else {
        return Err(CborError("expected one policy"));
    };
    let [(marker, quantity)] = assets.map()? else {
        return Err(CborError("expected one marker"));
    };
    require(policy.bytes()? == MARSH && marker.bytes()? == MARKER && quantity.int()? == 1)
}

fn check_address(node: &Node, tag: u64, key: &[u8]) -> CborResult<()> {
    let [address, extra] = data(node, 0)? else {
        return Err(CborError("unexpected destination"));
    };
    let [payment, stake] = data(address, 0)? else {
        return Err(CborError("unexpected credential"));
    };
    let [hash] = data(payment, tag)? else {
        return Err(CborError("missing payment credential"));
    };
    require(hash.bytes()? == key && data(stake, 1)?.is_empty() && data(extra, 0)?.is_empty())
}

fn state(
    output: &Node,
    signer: &[u8],
    sequence: i128,
    coin: u64,
    protected: u64,
) -> CborResult<Vec<Node>> {
    output.closed_map(&[0, 1, 2])?;
    require(output.required(0)?.bytes() == [&[0x71][..], &MARSH].concat())?;
    let [value, assets] = output.required(1)?.array()? else {
        return Err(CborError("invalid state value"));
    };
    require(value.int()? == i128::from(coin))?;
    check_marker(assets)?;
    let state_datum = datum(output)?;
    let fields = data(&state_datum, 0)?;
    let [
        carry,
        controller,
        recovery,
        receiver,
        kettle,
        reserve,
        support,
        seq,
        beneficiary,
    ] = fields
    else {
        return Err(CborError("invalid state datum"));
    };
    require(
        carry.bytes()? == [0x42; 32]
            && controller.bytes()? == signer
            && data(recovery, 1)?.is_empty()
            && reserve.int()? == i128::from(protected)
            && support.int()? == 0
            && seq.int()? == sequence
            && beneficiary.bytes()? == [0x77; 32],
    )?;
    check_address(receiver, 0, signer)?;
    check_address(kettle, 1, &KETTLE)?;
    Ok(fields.to_vec())
}

fn output(node: &Node, review: &Output, role: &str, source: &[u8]) -> CborResult<()> {
    node.closed_map(&[0, 1, 2])?;
    let address = node.required(0)?.bytes()?;
    let value = node.required(1)?;
    let coin = if role == "marsh" {
        value
            .array()?
            .first()
            .ok_or(CborError("missing state coin"))?
    } else {
        value
    };
    let hash = node
        .field(2)?
        .map(|item| body_digest(&source[item.start..item.end]));
    require(
        review.role == role
            && review.address_hex == hex::encode(address)
            && coin.int()? == i128::from(review.lovelace)
            && review.lovelace > 0
            && hash == review.datum_hash
            && hash.is_some() == matches!(role, "marsh" | "kettle"),
    )
}

fn resolved(terms: &Terms, anchors: &Anchors, account: &[u8], create: bool) -> CborResult<()> {
    let roles = if create {
        &["payer", "collateral", "reference"][..]
    } else {
        &["payer", "marsh", "collateral", "reference"][..]
    };
    require(
        terms.resolved_inputs.len() == roles.len()
            && anchors.inputs.len() == roles.len() - 2
            && anchors.collateral_inputs.len() == 1
            && anchors.reference_inputs.len() == 1,
    )?;
    for (entry, role) in terms.resolved_inputs.iter().zip(roles) {
        let (hash, expected) = match *role {
            "payer" => (0x11, &anchors.inputs),
            "marsh" => (0x22, &anchors.inputs),
            "collateral" => (0x33, &anchors.collateral_inputs),
            _ => (0x44, &anchors.reference_inputs),
        };
        require(
            entry.role == *role
                && entry.tx_hash == hex::encode([hash; 32])
                && entry.output_index == 0
                && expected.contains(&Input {
                    tx_hash: entry.tx_hash.clone(),
                    output_index: 0,
                }),
        )?;
        let bytes =
            hex::decode(&entry.output_cbor).map_err(|_| CborError("invalid resolved output"))?;
        require(hex::encode(&bytes) == entry.output_cbor)?;
        let node = cardano_cbor::parse(&bytes)?;
        match *role {
            "payer" => require(plain_ada(&node)? == (account, terms.payer_lovelace))?,
            "collateral" => require(plain_ada(&node)? == (account, 3_000_000))?,
            "marsh" => require(entry.output_cbor == terms.prior_state_cbor)?,
            _ => {
                node.closed_map(&[0, 1, 3])?;
                require(
                    node.required(0)?.bytes()? == [&[0x71][..], &MARSH].concat()
                        && node.required(1)?.int()? == 3_000_000
                        && matches!(&node.required(3)?.value,Value::Tag(24,n) if n.bytes()?==b"\x82\x03\x47fixture"),
                )?;
            }
        }
    }
    Ok(())
}

fn payout(node: &Node, index: i128, support: u64) -> CborResult<()> {
    let [entry] = data(node, 0)? else {
        return Err(CborError("missing payout"));
    };
    let [destination, amount] = data(entry, 0)? else {
        return Err(CborError("invalid payout"));
    };
    require(destination.int()? == index && amount.int()? == i128::from(support))
}

fn redeemer(witnesses: &Node, source: &[u8], terms: &Terms, create: bool) -> CborResult<()> {
    witnesses.closed_map(&[5])?;
    let redeemers = witnesses.required(5)?;
    let [(key, redeemer)] = redeemers.map()? else {
        return Err(CborError("expected one action"));
    };
    let [purpose, index] = key.array()? else {
        return Err(CborError("unexpected action reference"));
    };
    require((purpose.int()?, index.int()?) == if create { (1, 0) } else { (0, 1) })?;
    let [action, units] = redeemer.array()? else {
        return Err(CborError("invalid action"));
    };
    let [mem, steps] = units.array()? else {
        return Err(CborError("invalid budget"));
    };
    require(mem.int()? == 1_000_000 && steps.int()? == 2_000_000)?;
    // Synthetic fixture language view only. Real cost models are outside this profile.
    let mut data_bytes = source[redeemers.start..redeemers.end].to_vec();
    data_bytes.push(0xa0);
    require(body_digest(&data_bytes) == terms.script_data_hash)?;
    let fields = data(action, 0)?;
    if create {
        return require(fields.is_empty());
    }
    let [carry, selected, purpose, receiver, kettle, a, b, c, d] = fields else {
        return Err(CborError("invalid release"));
    };
    require(carry.bytes()? == [0x42; 32] && purpose.bytes()? == terms.purpose.as_bytes())?;
    for field in [a, b, c, d] {
        require(field.int()? == 0)?;
    }
    payout(receiver, 1, terms.beneficiary_support)?;
    payout(kettle, 2, terms.kettle_support)?;
    let [line] = selected.array()? else {
        return Err(CborError("expected one currency"));
    };
    let [currency, gross, prior, left, right] = data(line, 0)? else {
        return Err(CborError("invalid release amount"));
    };
    let [policy, name] = data(currency, 0)? else {
        return Err(CborError("invalid currency"));
    };
    require(
        policy.bytes()?.is_empty()
            && name.bytes()?.is_empty()
            && gross.int()? == i128::from(terms.gross_lovelace)
            && prior.int()? == i128::from(terms.prior_carry)
            && left.array()?.is_empty()
            && right.array()?.is_empty(),
    )
}

pub(super) fn validate(
    wallet: &OpenedWallet,
    candidate: &Candidate<'_>,
    anchors: &Anchors,
    slot: u64,
) -> CborResult<Terms> {
    let terms: Terms =
        serde_json::from_str(candidate.terms).map_err(|_| CborError("invalid fixture terms"))?;
    let create = anchors.operation == Operation::Create;
    let envelope = cardano_cbor::parse(candidate.source)?;
    let [body, witnesses, valid, aux] = envelope.array()? else {
        return Err(CborError("invalid envelope"));
    };
    require(
        &candidate.source[body.start..body.end] == candidate.body
            && valid.value == Value::Bool(true)
            && aux.value == Value::Null,
    )?;
    body.closed_map(&[0, 1, 2, 3, 8, 9, 11, 13, 14, 15, 18])?;
    require(
        terms.fee == 200_000
            && body.required(2)?.int()? == i128::from(terms.fee)
            && terms.expiry_slot == 100
            && terms.valid_from_slot == 95
            && (terms.valid_from_slot..terms.expiry_slot).contains(&slot)
            && body.required(3)?.int()? == i128::from(terms.expiry_slot)
            && body.required(8)?.int()? == i128::from(terms.valid_from_slot)
            && terms.protected_lovelace == 3_000_000
            && terms.marker_hex == hex::encode(MARKER)
            && terms.script_data_hash == hex::encode(body.required(11)?.bytes()?)
            && body.required(14)?.set()?.len() == 1,
    )?;
    let account = wallet
        .cardano_funding_account(&CardanoFundingNetworkV1::mainnet())
        .map_err(|_| CborError("invalid payment account"))?;
    let (_, address) =
        bech32::decode(account.address()).map_err(|_| CborError("invalid payout address"))?;
    let signer = &address[1..];
    resolved(&terms, anchors, &address, create)?;
    redeemer(witnesses, candidate.source, &terms, create)?;
    let outputs = body.required(1)?.array()?;
    let roles = if create {
        &["marsh", "change"][..]
    } else {
        &["marsh", "beneficiary", "kettle", "change"][..]
    };
    require(outputs.len() == roles.len() && terms.outputs.len() == roles.len())?;
    for ((node, review), role) in outputs.iter().zip(&terms.outputs).zip(roles) {
        output(node, review, role, candidate.source)?;
    }
    let next = state(
        &outputs[0],
        signer,
        if create { 0 } else { 1 },
        terms.protected_lovelace,
        terms.protected_lovelace,
    )?;
    let (change_address, change) = plain_ada(&outputs[roles.len() - 1])?;
    require(
        change_address == address
            && change == 5_000_000
            && terms.prior_carry == 0
            && terms.beneficiary_support == 0,
    )?;
    if create {
        check_marker(body.required(9)?)?;
        require(
            terms.gross_lovelace == 0
                && terms.kettle_lovelace == 0
                && terms.kettle_support == 0
                && terms.purpose.is_empty()
                && terms.prior_state_cbor.is_empty()
                && terms.payer_lovelace == change + terms.fee + terms.protected_lovelace,
        )?;
    } else {
        require(
            body.field(9)?.is_none()
                && terms.purpose == "fixture"
                && terms.gross_lovelace == 2_000_000
                && terms.kettle_support == 2_000_000
                && terms.payer_lovelace == change + terms.fee + terms.kettle_support,
        )?;
        let prior_bytes =
            hex::decode(&terms.prior_state_cbor).map_err(|_| CborError("invalid prior state"))?;
        let prior_output = cardano_cbor::parse(&prior_bytes)?;
        let prior = state(
            &prior_output,
            signer,
            0,
            terms.protected_lovelace + terms.gross_lovelace,
            terms.protected_lovelace,
        )?;
        require(prior[..7] == next[..7] && prior[8] == next[8])?;
        let share = (terms.gross_lovelace * 7 + terms.prior_carry) / 1000;
        require(
            terms.kettle_lovelace == share
                && plain_ada(&outputs[1])?
                    == (
                        address.as_slice(),
                        terms.gross_lovelace - share + terms.beneficiary_support,
                    )
                && outputs[2].required(0)?.bytes()? == [&[0x71][..], &KETTLE].concat()
                && terms.outputs[2].lovelace == share + terms.kettle_support,
        )?;
        let kettle_datum = datum(&outputs[2])?;
        let [support] = data(&kettle_datum, 1)? else {
            return Err(CborError("invalid Kettle support"));
        };
        require(support.int()? == i128::from(terms.kettle_support))?;
    }
    Ok(terms)
}
