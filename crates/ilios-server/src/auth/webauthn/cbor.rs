//! The part of CBOR (RFC 8949) that authenticators use, in the canonical form
//! CTAP2 prescribes: definite lengths, shortest integers, no floats, no tags,
//! no duplicate keys. Anything else is an error, never a guess.

/// Nesting allowed by CTAP2.
const MAX_DEPTH: u8 = 4;
/// Entries of one array or map; authenticators send a handful.
const MAX_ITEMS: u64 = 64;

/// A decoded value; strings borrow from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&'a str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn is_map(&self) -> bool {
        matches!(self, Value::Map(_))
    }

    /// Entry of a map with an integer key.
    pub fn at(&self, key: i64) -> Option<&Value<'a>> {
        self.find(&Value::Int(key))
    }

    /// Entry of a map with a text key.
    pub fn field(&self, key: &str) -> Option<&Value<'a>> {
        self.find(&Value::Text(key))
    }

    fn find(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Decode the value at the start of `input`; returns it and what follows.
pub fn decode_first(input: &[u8]) -> Result<(Value<'_>, &[u8]), &'static str> {
    let mut d = Decoder { rest: input };
    let v = d.value(0)?;
    Ok((v, d.rest))
}

/// Decode `input`, which must be exactly one value.
pub fn decode(input: &[u8]) -> Result<Value<'_>, &'static str> {
    match decode_first(input)? {
        (v, []) => Ok(v),
        _ => Err("data after the CBOR value"),
    }
}

struct Decoder<'a> {
    rest: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or("CBOR ends too early")?;
        self.rest = tail;
        Ok(head)
    }

    /// Argument of an item head; only the shortest encoding is accepted.
    fn argument(&mut self, info: u8) -> Result<u64, &'static str> {
        let (len, min) = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err("CBOR of indefinite length"),
        };
        let n = self.take(len)?.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        if n < min { Err("CBOR number not in its shortest form") } else { Ok(n) }
    }

    fn string(&mut self, info: u8) -> Result<&'a [u8], &'static str> {
        let n = self.argument(info)?;
        self.take(usize::try_from(n).map_err(|_| "CBOR ends too early")?)
    }

    fn count(&mut self, info: u8) -> Result<u64, &'static str> {
        let n = self.argument(info)?;
        if n > MAX_ITEMS { Err("too many CBOR entries") } else { Ok(n) }
    }

    fn value(&mut self, depth: u8) -> Result<Value<'a>, &'static str> {
        if depth > MAX_DEPTH {
            return Err("CBOR nested too deeply");
        }
        let head = self.take(1)?[0];
        let info = head & 0x1f;
        Ok(match head >> 5 {
            0 => Value::Int(i64::try_from(self.argument(info)?).map_err(|_| "CBOR number too large")?),
            1 => Value::Int(-1 - i64::try_from(self.argument(info)?).map_err(|_| "CBOR number too large")?),
            2 => Value::Bytes(self.string(info)?),
            3 => Value::Text(std::str::from_utf8(self.string(info)?).map_err(|_| "CBOR text is not UTF-8")?),
            4 => {
                let n = self.count(info)?;
                Value::Array((0..n).map(|_| self.value(depth + 1)).collect::<Result<_, _>>()?)
            }
            5 => {
                let n = self.count(info)?;
                let mut m: Vec<(Value<'a>, Value<'a>)> = Vec::new();
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    if !matches!(k, Value::Int(_) | Value::Text(_)) {
                        return Err("unsupported CBOR map key");
                    }
                    if m.iter().any(|(x, _)| *x == k) {
                        return Err("duplicate CBOR map key");
                    }
                    let v = self.value(depth + 1)?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => return Err("unsupported CBOR value"),
            },
            _ => return Err("unsupported CBOR value"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        assert_eq!(decode(&[0x17]), Ok(Value::Int(23)));
        assert_eq!(decode(&[0x18, 0x18]), Ok(Value::Int(24)));
        assert_eq!(decode(&[0x39, 0x01, 0x00]), Ok(Value::Int(-257)));
        assert_eq!(decode(&[0x42, 1, 2]), Ok(Value::Bytes(&[1, 2])));
        let m = decode(&[0xa2, 0x01, 0xf5, 0x61, b'a', 0x82, 0x00, 0xf6]).unwrap();
        assert_eq!(m.at(1), Some(&Value::Bool(true)));
        assert_eq!(m.field("a"), Some(&Value::Array(vec![Value::Int(0), Value::Null])));
        assert_eq!(decode_first(&[0x01, 0xff]).unwrap(), (Value::Int(1), &[0xffu8][..]));
    }

    #[test]
    fn refused() {
        for (bytes, why) in [
            (&[][..], "empty"),
            (&[0x18, 0x17], "not the shortest form"),
            (&[0x19, 0x00, 0xff], "not the shortest form"),
            (&[0x42, 1], "truncated"),
            (&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], "huge length"),
            (&[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], "huge number"),
            (&[0x9b, 0, 0, 0, 1, 0, 0, 0, 0], "huge array"),
            (&[0x5f, 0x41, 0x00, 0xff], "indefinite length"),
            (&[0xa2, 0x01, 0x01, 0x01, 0x02], "duplicate key"),
            (&[0xa1, 0x41, 0x00, 0x01], "bytes as a key"),
            (&[0x61, 0xff], "not UTF-8"),
            (&[0xf9, 0x3c, 0x00], "float"),
            (&[0xc0, 0x00], "tag"),
            (&[0x81, 0x81, 0x81, 0x81, 0x81, 0x00], "too deep"),
            (&[0x01, 0x01], "trailing data"),
        ] {
            assert!(decode(bytes).is_err(), "{why}: {bytes:02x?}");
        }
    }
}
