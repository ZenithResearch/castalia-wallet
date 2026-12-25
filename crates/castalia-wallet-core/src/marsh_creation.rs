//! Wallet-owned Marsh creation transcript and bounded input decoding.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
pub type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_JSON_BYTES: usize = 65536;
pub fn parse(raw: &str) -> Result<Value> {
    if raw.len() > MAX_JSON_BYTES {
        return Err("Marsh input too large");
    }
    crate::portable::parse_unique(raw)
}
fn exact(v: &Value, keys: &[&str]) -> Result<()> {
    let obj = v.as_object().ok_or("expected object")?;
    if obj.len() != keys.len() || keys.iter().any(|k| !obj.contains_key(*k)) {
        return Err("unsupported fields");
    }
    Ok(())
}
fn eq(v: &Value, s: &str) -> Result<()> {
    if v.as_str() == Some(s) {
        Ok(())
    } else {
        Err("unsupported value")
    }
}
fn raw(v: &Value, max: usize, size: Option<usize>) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or("expected hex")?;
    if s.len() > max * 2
        || s.len() % 2 != 0
        || size.is_some_and(|n| s.len() != n * 2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid hex");
    }
    hex::decode(s).map_err(|_| "invalid hex")
}
fn u32le(v: &Value) -> Result<[u8; 4]> {
    Ok(u32::try_from(v.as_u64().ok_or("invalid u32")?)
        .map_err(|_| "invalid u32")?
        .to_le_bytes())
}
fn u64le(v: &Value) -> Result<[u8; 8]> {
    let s = v.as_str().ok_or("invalid u64")?;
    if s.is_empty()
        || s.len() > 20
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid u64");
    }
    Ok(s.parse::<u64>().map_err(|_| "invalid u64")?.to_le_bytes())
}
pub(crate) fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
pub(crate) fn deployment(d: &Value) -> Result<Vec<u8>> {
    exact(d, &["network", "discriminator"])?;
    let n = &d["network"];
    exact(n, &["family", "id", "genesisKind", "genesisDigest"])?;
    exact(&n["id"], &["kind", "magic"])?;
    eq(&n["family"], "Cardano")?;
    if n["id"]["kind"] == "mainnet" && cfg!(feature = "mainnet-marsh-creation") {
        if n["id"]["magic"] != 764824073
            || n["genesisDigest"]
                != "1a3be38bcbb7911969283716ad7aa550250226b76a61fc51cc9a9a35d9276d81"
        {
            return Err("invalid mainnet deployment");
        }
    } else {
        eq(&n["id"]["kind"], "testnet")?;
    }
    eq(&n["genesisKind"], "shelley-genesis-raw-json-blake2b256")?;
    let mut b = vec![1];
    b.extend(u32le(&n["id"]["magic"])?);
    b.push(1);
    b.extend(raw(&n["genesisDigest"], 32, Some(32))?);
    b.extend(raw(&d["discriminator"], 32, Some(32))?);
    Ok(b)
}
fn credential(v: &Value) -> Result<Vec<u8>> {
    exact(v, &["kind", "hash"])?;
    let mut b = vec![match v["kind"].as_str() {
        Some("key") => 0,
        Some("script") => 1,
        _ => return Err("invalid address credential"),
    }];
    b.extend(raw(&v["hash"], 28, Some(28))?);
    Ok(b)
}
fn address(v: &Value) -> Result<Vec<u8>> {
    exact(v, &["payment", "stake"])?;
    let mut b = credential(&v["payment"])?;
    let s = &v["stake"];
    match s["kind"].as_str() {
        Some("none") => {
            exact(s, &["kind"])?;
            b.push(0);
        }
        Some("inline") => {
            exact(s, &["kind", "credential"])?;
            b.push(1);
            b.extend(credential(&s["credential"])?);
        }
        Some("pointer") => {
            exact(s, &["kind", "slot", "transactionIndex", "certificateIndex"])?;
            b.push(2);
            for k in ["slot", "transactionIndex", "certificateIndex"] {
                b.extend(u64le(&s[k])?);
            }
        }
        _ => return Err("invalid stake"),
    }
    Ok(b)
}
fn items(v: &Value) -> Result<&Vec<Value>> {
    let a = v.as_array().ok_or("expected array")?;
    if a.len() > 64 {
        return Err("too many Data children");
    }
    Ok(a)
}
fn data(v: &Value, depth: usize, nodes: &mut usize, b: &mut Vec<u8>) -> Result<()> {
    *nodes += 1;
    if depth > 16 || *nodes > 128 {
        return Err("Data structure bound");
    }
    match v["kind"].as_str() {
        Some("int") => {
            exact(v, &["kind", "value"])?;
            let s = v["value"].as_str().ok_or("invalid Data integer")?;
            let negative = s.starts_with('-');
            let n = if negative { &s[1..] } else { s };
            if s.len() > 79
                || n.is_empty()
                || !n.bytes().all(|x| x.is_ascii_digit())
                || (n.starts_with('0') && (n.len() > 1 || negative))
            {
                return Err("invalid Data integer");
            }
            let mut mag = vec![];
            for digit in n.bytes() {
                let mut carry = (digit - b'0') as u16;
                for byte in mag.iter_mut().rev() {
                    let x = (*byte as u16) * 10 + carry;
                    *byte = x as u8;
                    carry = x >> 8;
                }
                if carry > 0 {
                    mag.insert(0, carry as u8);
                }
                if mag.len() > 32 {
                    return Err("integer bound");
                }
            }
            b.extend([0, negative as u8, mag.len() as u8]);
            b.extend(mag);
        }
        Some("bytes") => {
            exact(v, &["kind", "hex"])?;
            let bytes = raw(&v["hex"], 2048, None)?;
            b.push(1);
            b.extend((bytes.len() as u16).to_le_bytes());
            b.extend(bytes);
        }
        Some("list") => {
            exact(v, &["kind", "items"])?;
            let a = items(&v["items"])?;
            b.push(2);
            b.extend((a.len() as u16).to_le_bytes());
            for x in a {
                data(x, depth + 1, nodes, b)?;
            }
        }
        Some("map") => {
            exact(v, &["kind", "entries"])?;
            let a = items(&v["entries"])?;
            b.push(3);
            b.extend((a.len() as u16).to_le_bytes());
            let mut keys = BTreeSet::new();
            for x in a {
                let pair = x
                    .as_array()
                    .filter(|x| x.len() == 2)
                    .ok_or("invalid Data pair")?;
                let start = b.len();
                data(&pair[0], depth + 1, nodes, b)?;
                if !keys.insert(b[start..].to_vec()) {
                    return Err("duplicate Data key");
                }
                data(&pair[1], depth + 1, nodes, b)?;
            }
        }
        Some("constructor") => {
            exact(v, &["kind", "index", "fields"])?;
            let a = items(&v["fields"])?;
            b.push(4);
            b.extend(u64le(&v["index"])?);
            b.extend((a.len() as u16).to_le_bytes());
            for x in a {
                data(x, depth + 1, nodes, b)?;
            }
        }
        _ => return Err("unsupported Data"),
    }
    if b.len() > 2048 {
        return Err("Data byte bound");
    }
    Ok(())
}
pub(crate) fn wallet_holder_transcript(c: &Value, member_key: &str) -> Result<Vec<u8>> {
    let mut commitment = b"castalia/marsh-wallet-creation/v2\0".to_vec();
    commitment.extend(raw(&Value::String(member_key.to_owned()), 32, Some(32))?);
    holder_terms(c, hash(&commitment))
}

fn holder_terms(c: &Value, commitment: [u8; 32]) -> Result<Vec<u8>> {
    exact(
        c,
        &[
            "interface",
            "deployment",
            "seed",
            "initialController",
            "initialSecondary",
            "initialReceiver",
            "fixedKettle",
        ],
    )?;
    eq(&c["interface"], "castalia.marsh-creation-authority.v1")?;
    let mut b = b"castalia/marsh-creation-holder/v1\0".to_vec();
    b.extend(commitment);
    b.extend(deployment(&c["deployment"])?);
    exact(&c["seed"], &["transactionId", "outputIndex"])?;
    b.extend(raw(&c["seed"]["transactionId"], 32, Some(32))?);
    b.extend(u32le(&c["seed"]["outputIndex"])?);
    let controller = raw(&c["initialController"], 28, Some(28))?;
    b.extend(&controller);
    let s = &c["initialSecondary"];
    match s["kind"].as_str() {
        Some("absent") => {
            exact(s, &["kind"])?;
            b.push(0);
        }
        Some("present") => {
            exact(s, &["kind", "paymentKeyHash"])?;
            let k = raw(&s["paymentKeyHash"], 28, Some(28))?;
            if k == controller {
                return Err("secondary equals controller");
            }
            b.push(1);
            b.extend(k);
        }
        _ => return Err("invalid secondary"),
    }
    let r = &c["initialReceiver"];
    exact(r, &["address", "datum"])?;
    b.extend(address(&r["address"])?);
    let d = &r["datum"];
    match d["kind"].as_str() {
        Some("none") => {
            exact(d, &["kind"])?;
            b.push(0);
        }
        Some("hash") => {
            exact(d, &["kind", "hash"])?;
            b.push(1);
            b.extend(raw(&d["hash"], 32, Some(32))?);
        }
        Some("inline") => {
            exact(d, &["kind", "value"])?;
            let mut encoded = vec![];
            data(&d["value"], 1, &mut 0, &mut encoded)?;
            b.push(2);
            b.extend((encoded.len() as u16).to_le_bytes());
            b.extend(encoded);
        }
        _ => return Err("invalid datum"),
    }
    let k = &c["fixedKettle"];
    exact(k, &["stateToken", "stateAddress"])?;
    exact(&k["stateToken"], &["policyId", "assetName"])?;
    b.extend(raw(&k["stateToken"]["policyId"], 28, Some(28))?);
    let name = raw(&k["stateToken"]["assetName"], 32, None)?;
    b.push(name.len() as u8);
    b.extend(name);
    b.extend(address(&k["stateAddress"])?);
    if b.len() > 2459 {
        return Err("holder byte bound");
    }
    Ok(b)
}
