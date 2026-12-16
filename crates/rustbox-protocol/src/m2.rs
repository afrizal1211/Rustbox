//! MikroTik Winbox M2 message format.
//!
//! A message is `b"M2"` followed by TLV entries. Each entry header is
//! `[key_low, key_high, namespace, type]`; the value encoding depends on
//! `type`. Full key id is `(namespace << 16) | (key_high << 8) | key_low`.
//!
//! On the wire, messages are carried in chunks:
//! `[chunk_len: u8][tag: u8][payload; chunk_len bytes]`, where
//! `chunk_len == 0xFF` means a full chunk with more to follow.

use std::collections::HashMap;

use thiserror::Error;

/// Message magic.
pub const M2_MAGIC: [u8; 2] = *b"M2";
/// Full-chunk marker.
pub const CHUNK_FULL: u8 = 0xFF;
/// First-chunk tag for unencrypted frames.
pub const TAG_PLAIN: u8 = 0x01;
/// First-chunk tag for encrypted frames.
pub const TAG_ENCRYPTED: u8 = 0x06;
/// Continuation chunk tag.
pub const TAG_CONTINUATION: u8 = 0xFF;

/// Maximum elements decoded from one M2 array.
pub const MAX_ARRAY_ELEMENTS: usize = 4096;

/// M2 namespace byte.
pub const NS_SYSTEM: u8 = 0xFF;
/// Session namespace.
pub const NS_SESSION: u8 = 0xFE;
/// User namespace.
pub const NS_USER: u8 = 0x00;

/// M2 key: namespace plus 16-bit key id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct M2Key {
    /// Namespace byte (`0xFF` system, `0xFE` session, `0x00` user).
    pub namespace: u8,
    /// Key id within the namespace.
    pub key: u16,
}

impl M2Key {
    /// Build a key.
    pub const fn new(namespace: u8, key: u16) -> Self {
        Self { namespace, key }
    }

    /// Full 32-bit id used in documentation: `(ns << 16) | key`.
    pub const fn full(self) -> u32 {
        ((self.namespace as u32) << 16) | self.key as u32
    }

    /// Destination handler path.
    pub const SYS_TO: Self = Self::new(NS_SYSTEM, 0x0001);
    /// Source handler path.
    pub const SYS_FROM: Self = Self::new(NS_SYSTEM, 0x0002);
    /// Request flag.
    pub const SYS_REQUEST: Self = Self::new(NS_SYSTEM, 0x0005);
    /// Request id.
    pub const SYS_REQID: Self = Self::new(NS_SYSTEM, 0x0006);
    /// Command id.
    pub const SYS_CMD: Self = Self::new(NS_SYSTEM, 0x0007);
    /// Response status.
    pub const SYS_STATUS: Self = Self::new(NS_SYSTEM, 0x0008);
    /// Terminal session id.
    pub const SESSION_ID: Self = Self::new(NS_SESSION, 0x0001);

    fn header(self, value_type: u8) -> [u8; 4] {
        [
            (self.key & 0xFF) as u8,
            (self.key >> 8) as u8,
            self.namespace,
            value_type,
        ]
    }
}

/// One M2 value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M2Value {
    /// Boolean.
    Bool(bool),
    /// Little-endian u32.
    U32(u32),
    /// u8.
    U8(u8),
    /// Little-endian u64.
    U64(u64),
    /// UTF-8 string.
    Str(String),
    /// Raw bytes.
    Raw(Vec<u8>),
    /// Embedded M2 message.
    Message(M2Message),
    /// Array of u32.
    U32Array(Vec<u32>),
    /// Array of strings.
    StrArray(Vec<String>),
    /// Array of embedded messages.
    MessageArray(Vec<M2Message>),
    /// Array of bools (ftype 16, wire `0x80`: count + one byte each).
    BoolArray(Vec<bool>),
    /// Array of u64 (ftype 18, wire `0x90`: count + 8 LE bytes each).
    U64Array(Vec<u64>),
    /// Array of IPv6 addresses (ftype 19, wire `0x98`: count + 16 bytes each).
    Addr6Array(Vec<Vec<u8>>),
    /// Array of raw blobs (ftype 22, wire `0xB0`: count + len-prefixed each).
    RawArray(Vec<Vec<u8>>),
}

/// One M2 TLV entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M2Entry {
    /// Entry key.
    pub key: M2Key,
    /// Entry value.
    pub value: M2Value,
}

/// An M2 message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct M2Message {
    entries: Vec<M2Entry>,
}

/// Errors from M2 encoding or decoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum M2Error {
    /// Input ended inside a header or value.
    #[error("truncated M2 data at offset {offset}: need {needed} bytes, have {available}")]
    Truncated {
        /// Offset where the read started.
        offset: usize,
        /// Bytes needed.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// Missing `M2` magic.
    #[error("missing M2 magic")]
    BadMagic,
    /// Unknown value type byte.
    #[error("unsupported M2 value type 0x{0:02x}")]
    UnsupportedType(u8),
    /// String was not UTF-8.
    #[error("invalid UTF-8 in M2 string")]
    InvalidUtf8,
    /// A length prefix did not fit in the buffer.
    #[error("M2 length overflow")]
    LengthOverflow,
    /// Chunk tag was not a recognized first tag.
    #[error("unexpected M2 chunk tag 0x{0:02x}")]
    BadChunkTag(u8),
    /// Array element count exceeds the decoder limit.
    #[error("M2 array count {0} exceeds limit")]
    ArrayTooLarge(usize),
}

impl M2Message {
    /// Empty message.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an entry.
    pub fn push(&mut self, key: M2Key, value: M2Value) -> &mut Self {
        self.entries.push(M2Entry { key, value });
        self
    }

    /// Entries in order.
    pub fn entries(&self) -> &[M2Entry] {
        &self.entries
    }

    /// First value for a key.
    pub fn get(&self, key: M2Key) -> Option<&M2Value> {
        self.entries
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| &entry.value)
    }

    /// Convenience: u32 value for a key.
    pub fn get_u32(&self, key: M2Key) -> Option<u32> {
        match self.get(key) {
            Some(M2Value::U32(value)) => Some(*value),
            Some(M2Value::U8(value)) => Some(*value as u32),
            _ => None,
        }
    }

    /// Encode as `M2` magic plus TLVs.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&M2_MAGIC);
        for entry in &self.entries {
            out.extend_from_slice(&entry.key.header(entry.value.type_byte()));
            entry.value.encode_value(&mut out);
        }
        out
    }

    /// Decode a full message (magic required).
    pub fn decode(data: &[u8]) -> Result<Self, M2Error> {
        if data.len() < 2 {
            return Err(M2Error::Truncated {
                offset: 0,
                needed: 2,
                available: data.len(),
            });
        }
        if data[..2] != M2_MAGIC {
            return Err(M2Error::BadMagic);
        }
        Self::decode_body(&data[2..])
    }

    /// Decode entries without the `M2` magic (embedded messages include it,
    /// but this helper keeps the parser reusable).
    pub fn decode_body(data: &[u8]) -> Result<Self, M2Error> {
        let mut message = M2Message::new();
        let mut offset = 0;

        while offset < data.len() {
            let header = data.get(offset..offset + 4).ok_or(M2Error::Truncated {
                offset,
                needed: 4,
                available: data.len() - offset,
            })?;
            let key = M2Key::new(header[2], (header[0] as u16) | ((header[1] as u16) << 8));
            let value_type = header[3];
            offset += 4;

            let (value, used) = M2Value::decode_value(value_type, &data[offset..])?;
            offset += used;
            message.entries.push(M2Entry { key, value });
        }

        Ok(message)
    }
}

impl M2Value {
    fn type_byte(&self) -> u8 {
        match self {
            M2Value::Bool(false) => 0x00,
            M2Value::Bool(true) => 0x01,
            M2Value::U32(_) => 0x08,
            M2Value::U8(_) => 0x09,
            M2Value::U64(_) => 0x10,
            M2Value::Str(value) => {
                if value.len() <= u8::MAX as usize {
                    0x21
                } else {
                    0x20
                }
            }
            M2Value::Raw(value) => {
                if value.len() <= u8::MAX as usize {
                    0x31
                } else {
                    0x30
                }
            }
            M2Value::Message(message) => {
                if message.encode().len() <= u8::MAX as usize {
                    0x29
                } else {
                    0x28
                }
            }
            M2Value::U32Array(_) => 0x88,
            M2Value::StrArray(_) => 0xA0,
            M2Value::MessageArray(_) => 0xA8,
            M2Value::BoolArray(_) => 0x80,
            M2Value::U64Array(_) => 0x90,
            M2Value::Addr6Array(_) => 0x98,
            M2Value::RawArray(_) => 0xB0,
            // Raw holding exactly 16 bytes encodes back as scalar addr6
            // is ambiguous with macaddr/padding; keep the raw form.
        }
    }

    fn encode_value(&self, out: &mut Vec<u8>) {
        match self {
            M2Value::Bool(_) => {}
            M2Value::U32(value) => out.extend_from_slice(&value.to_le_bytes()),
            M2Value::U8(value) => out.push(*value),
            M2Value::U64(value) => out.extend_from_slice(&value.to_le_bytes()),
            M2Value::Str(value) => push_bytes(out, value.as_bytes()),
            M2Value::Raw(value) => push_bytes(out, value),
            M2Value::Message(message) => push_bytes(out, &message.encode()),
            M2Value::U32Array(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            M2Value::StrArray(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
                    out.extend_from_slice(value.as_bytes());
                }
            }
            M2Value::MessageArray(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for message in values {
                    let encoded = message.encode();
                    out.extend_from_slice(&(encoded.len() as u16).to_le_bytes());
                    out.extend_from_slice(&encoded);
                }
            }
            M2Value::BoolArray(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.push(u8::from(*value));
                }
            }
            M2Value::U64Array(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            M2Value::Addr6Array(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.extend_from_slice(value);
                }
            }
            M2Value::RawArray(values) => {
                out.extend_from_slice(&(values.len() as u16).to_le_bytes());
                for value in values {
                    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
                    out.extend_from_slice(value);
                }
            }
        }
    }

    fn decode_value(value_type: u8, data: &[u8]) -> Result<(Self, usize), M2Error> {
        match value_type {
            0x00 => Ok((M2Value::Bool(false), 0)),
            0x01 => Ok((M2Value::Bool(true), 0)),
            0x08 => {
                let bytes = read_exact(data, 4, 0)?;
                Ok((
                    M2Value::U32(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                    4,
                ))
            }
            0x09 => {
                let bytes = read_exact(data, 1, 0)?;
                Ok((M2Value::U8(bytes[0]), 1))
            }
            0x10 => {
                let bytes = read_exact(data, 8, 0)?;
                let mut raw = [0u8; 8];
                raw.copy_from_slice(bytes);
                Ok((M2Value::U64(u64::from_le_bytes(raw)), 8))
            }
            0x20 | 0x21 => {
                let small = value_type == 0x21;
                let (len, prefix) = read_length(data, small)?;
                let bytes = read_exact(data, len, prefix)?;
                Ok((
                    M2Value::Str(
                        std::str::from_utf8(bytes)
                            .map_err(|_| M2Error::InvalidUtf8)?
                            .to_string(),
                    ),
                    prefix + len,
                ))
            }
            0x30 | 0x31 => {
                let small = value_type == 0x31;
                let (len, prefix) = read_length(data, small)?;
                let bytes = read_exact(data, len, prefix)?;
                Ok((M2Value::Raw(bytes.to_vec()), prefix + len))
            }
            0x28 | 0x29 => {
                let small = value_type == 0x29;
                let (len, prefix) = read_length(data, small)?;
                let bytes = read_exact(data, len, prefix)?;
                Ok((M2Value::Message(M2Message::decode(bytes)?), prefix + len))
            }
            0x88 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let bytes = read_exact(data, 4, offset)?;
                    values.push(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                    offset += 4;
                }
                Ok((M2Value::U32Array(values), offset))
            }
            0xA0 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let len_bytes = read_exact(data, 2, offset)?;
                    let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                    offset += 2;
                    let bytes = read_exact(data, len, offset)?;
                    offset += len;
                    values.push(
                        std::str::from_utf8(bytes)
                            .map_err(|_| M2Error::InvalidUtf8)?
                            .to_string(),
                    );
                }
                Ok((M2Value::StrArray(values), offset))
            }
            0xA8 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let len_bytes = read_exact(data, 2, offset)?;
                    let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                    offset += 2;
                    let bytes = read_exact(data, len, offset)?;
                    offset += len;
                    values.push(M2Message::decode(bytes)?);
                }
                Ok((M2Value::MessageArray(values), offset))
            }
            // Scalar addr6 (ftype 3, wire 0x18): sixteen bytes, no length.
            // Decoded as Raw; JG semantic layer formats ip6addr/network6.
            0x18 => {
                let bytes = read_exact(data, 16, 0)?;
                Ok((M2Value::Raw(bytes.to_vec()), 16))
            }
            0x80 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let bytes = read_exact(data, count, 2)?;
                Ok((
                    M2Value::BoolArray(bytes.iter().map(|b| *b != 0).collect()),
                    2 + count,
                ))
            }
            0x90 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let bytes = read_exact(data, 8, offset)?;
                    values.push(u64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]));
                    offset += 8;
                }
                Ok((M2Value::U64Array(values), offset))
            }
            0x98 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let bytes = read_exact(data, 16, offset)?;
                    values.push(bytes.to_vec());
                    offset += 16;
                }
                Ok((M2Value::Addr6Array(values), offset))
            }
            0xB0 => {
                let count_bytes = read_exact(data, 2, 0)?;
                let count = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
                if count > MAX_ARRAY_ELEMENTS {
                    return Err(M2Error::ArrayTooLarge(count));
                }
                let mut values = Vec::with_capacity(count);
                let mut offset = 2;
                for _ in 0..count {
                    let len_bytes = read_exact(data, 2, offset)?;
                    let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                    offset += 2;
                    let bytes = read_exact(data, len, offset)?;
                    values.push(bytes.to_vec());
                    offset += len;
                }
                Ok((M2Value::RawArray(values), offset))
            }
            other => Err(M2Error::UnsupportedType(other)),
        }
    }
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() <= u8::MAX as usize {
        out.push(bytes.len() as u8);
    } else {
        out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(bytes);
}

fn read_length(data: &[u8], small: bool) -> Result<(usize, usize), M2Error> {
    if small {
        let bytes = read_exact(data, 1, 0)?;
        Ok((bytes[0] as usize, 1))
    } else {
        let bytes = read_exact(data, 2, 0)?;
        Ok((u16::from_le_bytes([bytes[0], bytes[1]]) as usize, 2))
    }
}

fn read_exact(data: &[u8], len: usize, offset: usize) -> Result<&[u8], M2Error> {
    data.get(offset..offset + len).ok_or(M2Error::Truncated {
        offset,
        needed: len,
        available: data.len().saturating_sub(offset),
    })
}

/// Encode a payload into M2 chunks.
///
/// `first_tag` is [`TAG_PLAIN`] or [`TAG_ENCRYPTED`]; continuation chunks
/// use [`TAG_CONTINUATION`]. A payload that is an exact multiple of 255
/// ends with an empty final chunk, matching the reference implementation.
pub fn encode_chunks(first_tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 255 * 2 + 2);
    let mut remaining = payload;
    let mut tag = first_tag;

    loop {
        let chunk_len = remaining.len().min(CHUNK_FULL as usize);
        out.push(chunk_len as u8);
        out.push(tag);
        out.extend_from_slice(&remaining[..chunk_len]);
        remaining = &remaining[chunk_len..];

        if chunk_len < CHUNK_FULL as usize {
            break;
        }
        tag = TAG_CONTINUATION;
    }

    out
}

/// Decode one chunked frame, returning `(first_tag, payload)`.
///
/// Incomplete input yields `None`; malformed tags yield an error.
pub fn decode_chunks(data: &[u8]) -> Result<Option<(u8, Vec<u8>)>, M2Error> {
    Ok(decode_chunks_with_used(data)?.map(|(tag, payload, _)| (tag, payload)))
}

/// Decode one chunked frame, also returning how many input bytes it used.
pub fn decode_chunks_with_used(data: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, M2Error> {
    if data.len() < 2 {
        return Ok(None);
    }
    let first_tag = data[1];
    if first_tag != TAG_PLAIN && first_tag != TAG_ENCRYPTED {
        return Err(M2Error::BadChunkTag(first_tag));
    }

    let mut payload = Vec::new();
    let mut offset = 0;

    while offset + 2 <= data.len() {
        let chunk_len = data[offset] as usize;
        let chunk_tag = data[offset + 1];
        if !payload.is_empty() || offset > 0 {
            // Continuation chunks only.
            if chunk_tag != TAG_CONTINUATION {
                return Err(M2Error::BadChunkTag(chunk_tag));
            }
        }
        offset += 2;
        let end = offset + chunk_len;
        if end > data.len() {
            return Ok(None);
        }
        payload.extend_from_slice(&data[offset..end]);
        offset = end;
        if chunk_len < CHUNK_FULL as usize {
            return Ok(Some((first_tag, payload, offset)));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(value: M2Value) -> M2Value {
        let mut message = M2Message::new();
        message.push(M2Key::new(NS_USER, 7), value);
        let encoded = message.encode();
        let decoded = M2Message::decode(&encoded).unwrap();
        decoded.entries[0].value.clone()
    }

    #[test]
    fn key_header_is_little_endian_key_plus_namespace() {
        let mut message = M2Message::new();
        message.push(M2Key::SYS_TO, M2Value::U32Array(vec![13, 4]));
        let encoded = message.encode();
        assert_eq!(&encoded[..2], b"M2");
        assert_eq!(&encoded[2..6], &[0x01, 0x00, 0xFF, 0x88]);
    }

    #[test]
    fn key_full_id_matches_docs() {
        assert_eq!(M2Key::SYS_TO.full(), 0xFF0001);
        assert_eq!(M2Key::SYS_FROM.full(), 0xFF0002);
        assert_eq!(M2Key::SYS_REQUEST.full(), 0xFF0005);
        assert_eq!(M2Key::SYS_REQID.full(), 0xFF0006);
        assert_eq!(M2Key::SYS_CMD.full(), 0xFF0007);
        assert_eq!(M2Key::SESSION_ID.full(), 0xFE0001);
    }

    #[test]
    fn every_value_type_round_trips() {
        let values = [
            M2Value::Bool(false),
            M2Value::Bool(true),
            M2Value::U32(0xDEAD_BEEF),
            M2Value::U8(0x7F),
            M2Value::U64(0x0123_4567_89AB_CDEF),
            M2Value::Str("router".into()),
            M2Value::Str("x".repeat(300)),
            M2Value::Raw(vec![1, 2, 3]),
            M2Value::Message({
                let mut inner = M2Message::new();
                inner.push(M2Key::SESSION_ID, M2Value::U8(2));
                inner
            }),
            M2Value::U32Array(vec![1, 2, 3, 0xFFFF_FFFF]),
            M2Value::StrArray(vec!["ether1".into(), "bridge".into()]),
            M2Value::MessageArray(vec![{
                let mut inner = M2Message::new();
                inner.push(M2Key::SYS_CMD, M2Value::U32(7));
                inner
            }]),
        ];

        for value in values {
            let decoded = round_trip(value.clone());
            assert_eq!(decoded, value);
        }
    }

    #[test]
    fn embedded_message_keeps_its_magic() {
        let mut inner = M2Message::new();
        inner.push(M2Key::SYS_CMD, M2Value::U32(7));
        let mut outer = M2Message::new();
        outer.push(M2Key::new(NS_USER, 11), M2Value::Message(inner.clone()));
        let decoded = M2Message::decode(&outer.encode()).unwrap();
        assert_eq!(
            decoded.get(M2Key::new(NS_USER, 11)),
            Some(&M2Value::Message(inner))
        );
    }

    #[test]
    fn bad_magic_is_rejected() {
        assert_eq!(M2Message::decode(b"M3\x01").unwrap_err(), M2Error::BadMagic);
    }

    #[test]
    fn truncated_tlv_is_rejected() {
        let mut message = M2Message::new();
        message.push(M2Key::SYS_CMD, M2Value::U32(7));
        let mut encoded = message.encode();
        encoded.pop();
        assert!(matches!(
            M2Message::decode(&encoded).unwrap_err(),
            M2Error::Truncated { .. }
        ));
    }

    #[test]
    fn hostile_array_counts_error_without_panic() {
        // u32_array and str_array declare 65535 elements but carry none.
        assert!(M2Message::decode(&[b'M', b'2', 0x01, 0x00, 0x00, 0x88, 0xFF, 0xFF]).is_err());
        assert!(M2Message::decode(&[b'M', b'2', 0x01, 0x00, 0x00, 0xA0, 0xFF, 0xFF]).is_err());
        // Message array with an element length past the buffer.
        assert!(
            M2Message::decode(&[b'M', b'2', 0x01, 0x00, 0x00, 0xA8, 0x01, 0x00, 0xFF, 0x7F])
                .is_err()
        );
    }

    #[test]
    fn unknown_value_type_is_rejected() {
        let data = [b'M', b'2', 0x01, 0x00, 0xFF, 0xEE];
        assert_eq!(
            M2Message::decode(&data).unwrap_err(),
            M2Error::UnsupportedType(0xEE)
        );
    }

    #[test]
    fn chunks_round_trip_short_payload() {
        let payload = b"M2\x07";
        let encoded = encode_chunks(TAG_PLAIN, payload);
        assert_eq!(encoded, vec![3, TAG_PLAIN, b'M', b'2', 7]);
        let (tag, decoded) = decode_chunks(&encoded).unwrap().unwrap();
        assert_eq!(tag, TAG_PLAIN);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn chunks_round_trip_multi_chunk_payload() {
        let payload: Vec<u8> = (0..600).map(|value| value as u8).collect();
        let encoded = encode_chunks(TAG_ENCRYPTED, &payload);
        // 255 + 255 + 90
        assert_eq!(encoded[0], 0xFF);
        assert_eq!(encoded[257], 0xFF);
        assert_eq!(encoded[514], 90);
        assert_eq!(encoded[515], TAG_CONTINUATION);

        let (tag, decoded) = decode_chunks(&encoded).unwrap().unwrap();
        assert_eq!(tag, TAG_ENCRYPTED);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn chunks_exact_multiple_ends_with_empty_chunk() {
        let payload = vec![0xAA; 255];
        let encoded = encode_chunks(TAG_PLAIN, &payload);
        assert_eq!(encoded.len(), 2 + 255 + 2);
        let (_, decoded) = decode_chunks(&encoded).unwrap().unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn incomplete_chunks_return_none() {
        let payload: Vec<u8> = (0..300).map(|value| value as u8).collect();
        let encoded = encode_chunks(TAG_PLAIN, &payload);
        assert_eq!(decode_chunks(&encoded[..100]).unwrap(), None);
    }

    #[test]
    fn bad_continuation_tag_is_rejected() {
        // First chunk full (255 bytes, tag 0x06), continuation with wrong tag.
        let mut data = vec![0xFFu8, TAG_ENCRYPTED];
        data.extend(std::iter::repeat_n(0xAAu8, 255));
        data.extend([10u8, 0x42]);
        data.extend(std::iter::repeat_n(0xBBu8, 10));
        assert_eq!(
            decode_chunks(&data).unwrap_err(),
            M2Error::BadChunkTag(0x42)
        );
    }

    #[test]
    fn bad_chunk_tag_is_rejected() {
        assert_eq!(
            decode_chunks(&[1, 0x42, 0]).unwrap_err(),
            M2Error::BadChunkTag(0x42)
        );
    }

    fn test_catalog() -> M2Catalog {
        let mut catalog = M2Catalog::new();
        catalog.insert(
            "/test/things",
            M2Verb::Print,
            M2HandlerSpec::new(vec![42], 7)
                .field(1, "name")
                .field(2, "address"),
        );
        catalog
    }

    #[test]
    fn catalog_translates_path_verb_and_fields() {
        let catalog = test_catalog();
        let plan = catalog
            .translate(&[
                b"/test/things/print".to_vec(),
                b"=name=ether1".to_vec(),
                b"=address=10.0.0.1".to_vec(),
            ])
            .unwrap();

        assert_eq!(plan.path, "/test/things");
        assert_eq!(plan.verb, M2Verb::Print);
        assert_eq!(plan.handler.to, vec![42]);
        assert_eq!(
            plan.attributes,
            vec![(1, "ether1".to_string()), (2, "10.0.0.1".to_string())]
        );

        let message = plan.build_message(9, &[0, 3]);
        assert_eq!(message.get_u32(M2Key::SYS_REQID), Some(9));
        assert_eq!(message.get_u32(M2Key::SYS_CMD), Some(7));
        assert_eq!(
            message.get(M2Key::SYS_TO),
            Some(&M2Value::U32Array(vec![42]))
        );
        assert_eq!(
            message.get(M2Key::new(NS_USER, 1)),
            Some(&M2Value::Str("ether1".into()))
        );
    }

    #[test]
    fn catalog_defaults_missing_verb_to_print() {
        let catalog = test_catalog();
        let plan = catalog.translate(&[b"/test/things".to_vec()]).unwrap();
        assert_eq!(plan.verb, M2Verb::Print);
    }

    #[test]
    fn catalog_rejects_unknown_handler_and_field() {
        let catalog = test_catalog();
        assert!(matches!(
            catalog
                .translate(&[b"/test/missing/print".to_vec()])
                .unwrap_err(),
            M2CatalogError::UnknownHandler { .. }
        ));
        assert!(matches!(
            catalog
                .translate(&[b"/test/things/print".to_vec(), b"=nope=1".to_vec()])
                .unwrap_err(),
            M2CatalogError::UnknownField { .. }
        ));
    }

    #[test]
    fn catalog_maps_records_and_traps() {
        let catalog = test_catalog();
        let plan = catalog
            .translate(&[b"/test/things/print".to_vec()])
            .unwrap();

        let mut record = M2Message::new();
        record
            .push(M2Key::new(NS_USER, 1), M2Value::Str("ether1".into()))
            .push(M2Key::new(NS_USER, 2), M2Value::Str("10.0.0.1".into()))
            .push(M2Key::new(NS_USER, 99), M2Value::Str("ignored".into()));
        let row = plan.record_attributes(&record);
        assert_eq!(row.get("name").map(String::as_str), Some("ether1"));
        assert_eq!(row.get("address").map(String::as_str), Some("10.0.0.1"));
        assert!(!row.contains_key("ignored"));
        assert!(M2Plan::trap(&record).is_none());

        let mut trap = M2Message::new();
        trap.push(M2Key::SYS_STATUS, M2Value::U8(2))
            .push(SYS_ERRNO, M2Value::U32(5))
            .push(SYS_ERROR_STR, M2Value::Str("invalid value".into()));
        assert_eq!(M2Plan::trap(&trap).as_deref(), Some("invalid value"));
    }
}

/// M2 SYS_ERRNO key (error number in a response).
pub const SYS_ERRNO: M2Key = M2Key::new(NS_SYSTEM, 0x0009);
/// M2 SYS_ERROR_STR key (human-readable error).
pub const SYS_ERROR_STR: M2Key = M2Key::new(NS_SYSTEM, 0x000A);

/// RouterOS API verb mapped to M2 commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum M2Verb {
    /// List objects.
    Print,
    /// Create an object.
    Add,
    /// Modify an object.
    Set,
    /// Delete an object.
    Remove,
    /// Enable an object.
    Enable,
    /// Disable an object.
    Disable,
    /// Reorder an object.
    Move,
    /// Stream traffic counters.
    MonitorTraffic,
    /// Cancel a tagged stream.
    Cancel,
    /// Stream ping replies.
    Ping,
    /// Stream traceroute hops.
    Traceroute,
    /// Stream torch flows.
    Torch,
    /// Export configuration.
    Export,
    /// Safe Mode control.
    SafeMode,
}

impl M2Verb {
    /// Parse the final API path segment.
    pub fn parse(segment: &str) -> Option<Self> {
        Some(match segment {
            "print" => Self::Print,
            "add" => Self::Add,
            "set" => Self::Set,
            "remove" => Self::Remove,
            "enable" => Self::Enable,
            "disable" => Self::Disable,
            "move" => Self::Move,
            "monitor-traffic" => Self::MonitorTraffic,
            "cancel" => Self::Cancel,
            "ping" => Self::Ping,
            "traceroute" => Self::Traceroute,
            "torch" => Self::Torch,
            "export" => Self::Export,
            "safe-mode" => Self::SafeMode,
            _ => return None,
        })
    }

    /// Canonical API segment.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Print => "print",
            Self::Add => "add",
            Self::Set => "set",
            Self::Remove => "remove",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Move => "move",
            Self::MonitorTraffic => "monitor-traffic",
            Self::Cancel => "cancel",
            Self::Ping => "ping",
            Self::Traceroute => "traceroute",
            Self::Torch => "torch",
            Self::Export => "export",
            Self::SafeMode => "safe-mode",
        }
    }
}

/// M2 handler description for one API path/verb.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct M2HandlerSpec {
    /// `SYS_TO` handler id array.
    pub to: Vec<u32>,
    /// `SYS_CMD` command code.
    pub command: u32,
    /// TLV field id to RouterOS attribute name.
    pub fields: HashMap<u32, String>,
}

impl M2HandlerSpec {
    /// Build a handler spec.
    pub fn new(to: Vec<u32>, command: u32) -> Self {
        Self {
            to,
            command,
            fields: HashMap::new(),
        }
    }

    /// Add a field mapping.
    pub fn field(mut self, id: u32, key: &str) -> Self {
        self.fields.insert(id, key.to_string());
        self
    }

    /// Reverse lookup: attribute name to field id.
    pub fn field_id(&self, key: &str) -> Option<u32> {
        self.fields
            .iter()
            .find(|(_, name)| name.as_str() == key)
            .map(|(id, _)| *id)
    }
}

/// One translated M2 command ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M2Plan {
    /// API path.
    pub path: String,
    /// API verb.
    pub verb: M2Verb,
    /// Handler spec.
    pub handler: M2HandlerSpec,
    /// Attributes as `(field id, value)`.
    pub attributes: Vec<(u32, String)>,
}

impl M2Plan {
    /// Build the request message. `request_id` is the M2 correlation id.
    pub fn build_message(&self, request_id: u32, source: &[u32]) -> M2Message {
        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(self.handler.to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(source.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U8(request_id as u8))
            .push(
                M2Key::SYS_CMD,
                if self.handler.command <= u8::MAX as u32 {
                    M2Value::U8(self.handler.command as u8)
                } else {
                    M2Value::U32(self.handler.command)
                },
            );
        for (field_id, value) in &self.attributes {
            message.push(
                M2Key::new(NS_USER, *field_id as u16),
                M2Value::Str(value.clone()),
            );
        }
        message
    }

    /// Translate one M2 response record into API-style attributes.
    pub fn record_attributes(&self, record: &M2Message) -> HashMap<String, String> {
        let mut row = HashMap::new();
        for entry in record.entries() {
            if entry.key.namespace != NS_USER {
                continue;
            }
            if let Some(key) = self.handler.fields.get(&(entry.key.key as u32)) {
                row.insert(key.clone(), value_to_string(&entry.value));
            }
        }
        row
    }

    /// Extract a trap from a response message.
    ///
    /// Only messages that actually carry a non-zero status (or errno) are
    /// errors; plain replies without `SYS_STATUS` are data.
    pub fn trap(record: &M2Message) -> Option<String> {
        // A reply is an error only when it carries an explicit error string
        // or a non-zero SYS_ERRNO. A bare `SYS_STATUS` is not an error.
        let errno = record.get_u32(SYS_ERRNO).unwrap_or(0);
        if errno != 0 {
            let text = match record.get(SYS_ERROR_STR) {
                Some(M2Value::Str(message)) => message.clone(),
                _ => format!("M2 error errno={errno}"),
            };
            return Some(text);
        }
        match record.get(SYS_ERROR_STR) {
            Some(M2Value::Str(message)) if !message.is_empty() => Some(message.clone()),
            _ => None,
        }
    }
}

/// Errors translating API words to an M2 plan.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum M2CatalogError {
    /// Empty request.
    #[error("empty M2 request")]
    EmptyRequest,
    /// First word is not an API path.
    #[error("not a RouterOS command: {0}")]
    NotACommand(String),
    /// No catalog entry for the path/verb.
    #[error("no M2 handler for {path} ({verb:?})")]
    UnknownHandler {
        /// API path.
        path: String,
        /// API verb.
        verb: M2Verb,
    },
    /// Attribute has no field id in the handler spec.
    #[error("handler {path} has no field id for attribute {key}")]
    UnknownField {
        /// API path.
        path: String,
        /// Attribute name.
        key: String,
    },
}

/// Registry mapping RouterOS API paths/verbs to M2 handlers.
#[derive(Debug, Clone, Default)]
pub struct M2Catalog {
    handlers: HashMap<(String, M2Verb), M2HandlerSpec>,
}

impl M2Catalog {
    /// Empty catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Catalog with the handlers documented by public protocol research.
    ///
    /// This is intentionally small: Winbox's object catalog is served by the
    /// router and most handler ids are router-version specific.
    pub fn with_known_handlers() -> Self {
        let mut catalog = Self::new();
        catalog.insert(
            "/system/resource",
            M2Verb::Print,
            M2HandlerSpec::new(vec![13, 4], 7),
        );
        catalog
    }

    /// Register a handler.
    pub fn insert(&mut self, path: &str, verb: M2Verb, spec: M2HandlerSpec) {
        self.handlers.insert((path.to_string(), verb), spec);
    }

    /// Look up a handler.
    pub fn lookup(&self, path: &str, verb: M2Verb) -> Option<&M2HandlerSpec> {
        self.handlers.get(&(path.to_string(), verb))
    }

    /// Number of registered handlers.
    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    /// True when no handler is registered.
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }

    /// Translate API words into an M2 plan.
    pub fn translate(&self, words: &[Vec<u8>]) -> Result<M2Plan, M2CatalogError> {
        let first = words.first().ok_or(M2CatalogError::EmptyRequest)?;
        let command = String::from_utf8_lossy(first).into_owned();
        if !command.starts_with('/') {
            return Err(M2CatalogError::NotACommand(command));
        }

        let mut segments: Vec<&str> = command
            .trim_end_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let verb = segments
            .last()
            .and_then(|segment| M2Verb::parse(segment))
            .unwrap_or(M2Verb::Print);
        if segments
            .last()
            .and_then(|segment| M2Verb::parse(segment))
            .is_some()
        {
            segments.pop();
        }
        let path = format!("/{}", segments.join("/"));

        let handler = self
            .lookup(&path, verb)
            .ok_or_else(|| M2CatalogError::UnknownHandler {
                path: path.clone(),
                verb,
            })?
            .clone();

        let mut attributes = Vec::new();
        for word in &words[1..] {
            let Some(rest) = word.strip_prefix(b"=") else {
                continue;
            };
            let Some(eq) = rest.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let key = String::from_utf8_lossy(&rest[..eq]).into_owned();
            let value = String::from_utf8_lossy(&rest[eq + 1..]).into_owned();
            let field_id = handler
                .field_id(&key)
                .ok_or_else(|| M2CatalogError::UnknownField {
                    path: path.clone(),
                    key,
                })?;
            attributes.push((field_id, value));
        }

        Ok(M2Plan {
            path,
            verb,
            handler,
            attributes,
        })
    }
}

pub(crate) fn value_to_string(value: &M2Value) -> String {
    match value {
        M2Value::Bool(value) => value.to_string(),
        M2Value::U8(value) => value.to_string(),
        M2Value::U32(value) => value.to_string(),
        M2Value::U64(value) => value.to_string(),
        M2Value::Str(value) => value.clone(),
        M2Value::Raw(value) => format!(
            "raw:{}",
            value
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join("")
        ),
        M2Value::U32Array(values) => values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        M2Value::StrArray(values) => values.join(","),
        M2Value::Message(_) | M2Value::MessageArray(_) => String::from("<message>"),
        M2Value::BoolArray(values) => values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        M2Value::U64Array(values) => values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        M2Value::Addr6Array(values) => values
            .iter()
            .map(|bytes| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(","),
        M2Value::RawArray(values) => values
            .iter()
            .map(|bytes| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(","),
    }
}
