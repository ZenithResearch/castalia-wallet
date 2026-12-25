#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborError(pub &'static str);
impl std::fmt::Display for CborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for CborError {}
pub type CborResult<T> = std::result::Result<T, CborError>;

#[derive(Clone, Debug)]
pub(crate) struct Node {
    #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
    pub start: usize,
    #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
    pub end: usize,
    pub value: Value,
}
impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}
impl Eq for Node {}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Int(i128),
    Bytes(Vec<u8>),
    Array(Vec<Node>),
    Map(Vec<(Node, Node)>),
    Tag(u64, Box<Node>),
    Bool(bool),
    Null,
}
impl Node {
    pub fn int(&self) -> CborResult<i128> {
        if let Value::Int(n) = self.value {
            Ok(n)
        } else {
            Err(CborError("expected integer"))
        }
    }
    pub fn bytes(&self) -> CborResult<&[u8]> {
        if let Value::Bytes(ref b) = self.value {
            Ok(b)
        } else {
            Err(CborError("expected bytes"))
        }
    }
    pub fn array(&self) -> CborResult<&[Node]> {
        if let Value::Array(ref a) = self.value {
            Ok(a)
        } else {
            Err(CborError("expected array"))
        }
    }
    pub fn set(&self) -> CborResult<&[Node]> {
        match &self.value {
            Value::Tag(258, n) => n.array(),
            _ => self.array(),
        }
    }
    pub fn map(&self) -> CborResult<&[(Node, Node)]> {
        if let Value::Map(ref m) = self.value {
            Ok(m)
        } else {
            Err(CborError("expected map"))
        }
    }
    pub fn field(&self, key: i128) -> CborResult<Option<&Node>> {
        Ok(self
            .map()?
            .iter()
            .find(|(k, _)| k.value == Value::Int(key))
            .map(|(_, v)| v))
    }
    pub fn required(&self, key: i128) -> CborResult<&Node> {
        self.field(key)?
            .ok_or(CborError("missing transaction field"))
    }
    pub fn closed_map(&self, keys: &[i128]) -> CborResult<()> {
        for (key, _) in self.map()? {
            if !keys.contains(&key.int()?) {
                return Err(CborError("unsupported map field"));
            }
        }
        Ok(())
    }
    #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
    pub fn constructor(&self) -> CborResult<(u64, &[Node])> {
        match &self.value {
            Value::Tag(tag, n) if (121..=127).contains(tag) => Ok((tag - 121, n.array()?)),
            Value::Tag(tag, n) if (1280..=1400).contains(tag) => Ok((tag - 1280 + 7, n.array()?)),
            _ => Err(CborError("unsupported Data constructor")),
        }
    }
}
pub(crate) fn parse(raw: &[u8]) -> CborResult<Node> {
    let mut parser = Parser {
        raw,
        pos: 0,
        nodes: 0,
    };
    let node = parser.item(0)?;
    if parser.pos != raw.len() {
        return Err(CborError("trailing CBOR bytes"));
    }
    Ok(node)
}
struct Parser<'a> {
    raw: &'a [u8],
    pos: usize,
    nodes: usize,
}
impl Parser<'_> {
    fn byte(&mut self) -> CborResult<u8> {
        let n = *self.raw.get(self.pos).ok_or(CborError("truncated CBOR"))?;
        self.pos += 1;
        Ok(n)
    }
    fn uint(&mut self, a: u8) -> CborResult<Option<u64>> {
        let count = match a {
            0..=23 => return Ok(Some(u64::from(a))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Ok(None),
            _ => return Err(CborError("invalid CBOR length")),
        };
        let mut value = 0;
        for _ in 0..count {
            value = (value << 8) | u64::from(self.byte()?);
        }
        Ok(Some(value))
    }
    fn length(&self, n: u64) -> CborResult<usize> {
        let n = usize::try_from(n).map_err(|_| CborError("CBOR length overflow"))?;
        if n > 65536 {
            Err(CborError("CBOR collection too large"))
        } else {
            Ok(n)
        }
    }
    fn item(&mut self, depth: usize) -> CborResult<Node> {
        if depth > 32 || self.nodes >= 8192 {
            return Err(CborError("CBOR structural limit"));
        }
        self.nodes += 1;
        #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
        let start = self.pos;
        let b = self.byte()?;
        let major = b >> 5;
        let a = b & 31;
        let n = self.uint(a)?;
        let value = match (major, n) {
            (0, Some(n)) => Value::Int(i128::from(n)),
            (1, Some(n)) => Value::Int(-1 - i128::from(n)),
            (2, Some(n)) => {
                let count = self.length(n)?;
                let end = self
                    .pos
                    .checked_add(count)
                    .ok_or(CborError("CBOR length overflow"))?;
                let b = self
                    .raw
                    .get(self.pos..end)
                    .ok_or(CborError("truncated CBOR bytes"))?
                    .to_vec();
                self.pos = end;
                Value::Bytes(b)
            }
            (2, None) => {
                let mut bytes = Vec::new();
                while self.raw.get(self.pos) != Some(&255) {
                    let next = *self
                        .raw
                        .get(self.pos)
                        .ok_or(CborError("truncated CBOR bytes"))?;
                    if next >> 5 != 2 || next & 31 == 31 {
                        return Err(CborError("invalid indefinite byte chunk"));
                    }
                    let part = self.item(depth + 1)?;
                    bytes.extend_from_slice(part.bytes()?);
                    if bytes.len() > 65536 {
                        return Err(CborError("CBOR bytes too large"));
                    }
                }
                self.pos += 1;
                Value::Bytes(bytes)
            }
            (4, n) => {
                let count = n.map(|n| self.length(n)).transpose()?;
                let mut items = Vec::new();
                while if let Some(n) = count {
                    items.len() < n
                } else {
                    self.raw.get(self.pos) != Some(&255)
                } {
                    items.push(self.item(depth + 1)?);
                }
                if count.is_none() {
                    self.pos += 1;
                }
                Value::Array(items)
            }
            (5, n) => {
                let count = n.map(|n| self.length(n)).transpose()?;
                let mut items: Vec<(Node, Node)> = Vec::new();
                while if let Some(n) = count {
                    items.len() < n
                } else {
                    self.raw.get(self.pos) != Some(&255)
                } {
                    if items.len() >= 128 {
                        return Err(CborError("CBOR map limit"));
                    }
                    let key = self.item(depth + 1)?;
                    if items.iter().any(|(k, _)| k == &key) {
                        return Err(CborError("duplicate CBOR map key"));
                    }
                    let value = self.item(depth + 1)?;
                    items.push((key, value));
                }
                if count.is_none() {
                    self.pos += 1;
                }
                Value::Map(items)
            }
            (6, Some(24)) => {
                let child = self.item(depth + 1)?;
                child.bytes()?;
                Value::Tag(24, Box::new(child))
            }
            (6, Some(n)) if n == 258 || (121..=127).contains(&n) || (1280..=1400).contains(&n) => {
                Value::Tag(n, Box::new(self.item(depth + 1)?))
            }
            (7, Some(20)) if a == 20 => Value::Bool(false),
            (7, Some(21)) if a == 21 => Value::Bool(true),
            (7, Some(22)) if a == 22 => Value::Null,
            _ => return Err(CborError("unsupported CBOR type")),
        };
        Ok(Node {
            #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
            start,
            #[cfg(any(feature = "funding-fixtures", feature = "mainnet-marsh-custody"))]
            end: self.pos,
            value,
        })
    }
}
