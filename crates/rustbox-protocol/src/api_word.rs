//! RouterOS API word codec.
//!
//! Every API word is a variable-length byte count followed by that many
//! bytes. Sentences are words terminated by a zero-length word.
//!
//! ```text
//! length < 0x80         1 byte   [length]
//! length < 0x4000       2 bytes  [0x80 | length >> 8, length]
//! length < 0x200000     3 bytes  [0xC0 | length >> 16, ...]
//! length < 0x10000000   4 bytes  [0xE0 | length >> 24, ...]
//! otherwise             5 bytes  [0xF0, u32 length big-endian]
//! ```

use thiserror::Error;

/// Errors produced while decoding API words.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WordError {
    /// The buffer ended before the length prefix was complete.
    #[error("truncated length prefix")]
    TruncatedPrefix,
    /// The first prefix byte is not a valid RouterOS length marker.
    #[error("invalid length prefix byte 0x{0:02x}")]
    InvalidPrefix(u8),
    /// The length prefix announced more bytes than the buffer holds.
    #[error("truncated word body: expected {expected} bytes, got {actual}")]
    TruncatedBody { expected: usize, actual: usize },
}

/// Encode a RouterOS API word length.
///
/// Panics only when `len` does not fit in the 32-bit length field of the
/// five-byte form, which cannot happen for real API words.
pub fn encode_length(len: usize) -> Vec<u8> {
    assert!(len <= u32::MAX as usize, "API word length exceeds u32");

    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x4000 {
        vec![0x80 | (len >> 8) as u8, len as u8]
    } else if len < 0x20_0000 {
        vec![0xC0 | (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else if len < 0x1000_0000 {
        vec![
            0xE0 | (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    } else {
        let len = len as u32;
        vec![
            0xF0,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

/// Decode a RouterOS API word length.
///
/// Returns `(length, bytes_consumed)`.
pub fn decode_length(buf: &[u8]) -> Result<(usize, usize), WordError> {
    let first = *buf.first().ok_or(WordError::TruncatedPrefix)?;

    match first {
        0x00..=0x7F => Ok((first as usize, 1)),
        0x80..=0xBF => {
            let rest = buf.get(1).ok_or(WordError::TruncatedPrefix)?;
            Ok(((((first & 0x3F) as usize) << 8) | *rest as usize, 2))
        }
        0xC0..=0xDF => {
            let rest = buf.get(1..3).ok_or(WordError::TruncatedPrefix)?;
            Ok((
                (((first & 0x1F) as usize) << 16) | ((rest[0] as usize) << 8) | rest[1] as usize,
                3,
            ))
        }
        0xE0..=0xEF => {
            let rest = buf.get(1..4).ok_or(WordError::TruncatedPrefix)?;
            Ok((
                (((first & 0x0F) as usize) << 24)
                    | ((rest[0] as usize) << 16)
                    | ((rest[1] as usize) << 8)
                    | rest[2] as usize,
                4,
            ))
        }
        0xF0..=0xF7 => {
            let rest = buf.get(1..5).ok_or(WordError::TruncatedPrefix)?;
            let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            Ok((len as usize, 5))
        }
        other => Err(WordError::InvalidPrefix(other)),
    }
}

/// Encode one word (length prefix plus payload).
pub fn encode_word(word: &[u8]) -> Vec<u8> {
    let mut out = encode_length(word.len());
    out.extend_from_slice(word);
    out
}

/// Encode a complete sentence, including the terminating empty word.
pub fn encode_sentence<'a, I>(words: I) -> Vec<u8>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut out = Vec::new();
    for word in words {
        out.extend_from_slice(&encode_word(word));
    }
    out.push(0);
    out
}

/// Decode one word.
///
/// Returns `(word, bytes_consumed)`.
pub fn decode_word(buf: &[u8]) -> Result<(Vec<u8>, usize), WordError> {
    let (len, prefix_len) = decode_length(buf)?;
    let body = buf
        .get(prefix_len..prefix_len + len)
        .ok_or(WordError::TruncatedBody {
            expected: len,
            actual: buf.len().saturating_sub(prefix_len),
        })?;
    Ok((body.to_vec(), prefix_len + len))
}

/// Decode one sentence, stopping at the terminating empty word.
///
/// Returns `(words, bytes_consumed)`; the terminator is included in the
/// consumed count. A buffer without a terminator yields every complete
/// word and consumes them, leaving the caller to wait for more data.
pub fn decode_sentence(buf: &[u8]) -> Result<(Vec<Vec<u8>>, usize), WordError> {
    let mut words = Vec::new();
    let mut offset = 0;

    while offset < buf.len() {
        let (word, used) = decode_word(&buf[offset..])?;
        offset += used;
        if word.is_empty() {
            return Ok((words, offset));
        }
        words.push(word);
    }

    Ok((words, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefix_boundaries_round_trip() {
        let lengths = [
            0usize,
            1,
            0x7F,
            0x80,
            0x3FFF,
            0x4000,
            0x1F_FFFF,
            0x20_0000,
            0x0FFF_FFFF,
            0x1000_0000,
            u32::MAX as usize,
        ];

        for len in lengths {
            let encoded = encode_length(len);
            let (decoded, used) = decode_length(&encoded).unwrap();
            assert_eq!(decoded, len, "round trip failed for {len}");
            assert_eq!(used, encoded.len(), "consumed mismatch for {len}");
        }
    }

    #[test]
    fn known_length_vectors() {
        assert_eq!(encode_length(0x00), vec![0x00]);
        assert_eq!(encode_length(0x7F), vec![0x7F]);
        assert_eq!(encode_length(0x80), vec![0x80, 0x80]);
        assert_eq!(encode_length(0x3FFF), vec![0xBF, 0xFF]);
        assert_eq!(encode_length(0x4000), vec![0xC0, 0x40, 0x00]);
        assert_eq!(encode_length(0x1F_FFFF), vec![0xDF, 0xFF, 0xFF]);
        assert_eq!(encode_length(0x20_0000), vec![0xE0, 0x20, 0x00, 0x00]);
        assert_eq!(encode_length(0x0FFF_FFFF), vec![0xEF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(
            encode_length(0x1000_0000),
            vec![0xF0, 0x10, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn sentence_round_trip() {
        let sentence = encode_sentence([
            b"/interface/print".as_slice(),
            b"=.proplist=name,type".as_slice(),
        ]);

        let (words, used) = decode_sentence(&sentence).unwrap();
        assert_eq!(used, sentence.len());
        assert_eq!(
            words,
            vec![
                b"/interface/print".to_vec(),
                b"=.proplist=name,type".to_vec()
            ]
        );
    }

    #[test]
    fn empty_word_terminates_sentence() {
        let buf = [0x03, b'a', b'b', b'c', 0x00, 0x01, b'x'];
        let (words, used) = decode_sentence(&buf).unwrap();
        assert_eq!(words, vec![b"abc".to_vec()]);
        assert_eq!(used, 5);
    }

    #[test]
    fn truncated_body_is_an_error() {
        let err = decode_word(&[0x05, b'a', b'b']).unwrap_err();
        assert_eq!(
            err,
            WordError::TruncatedBody {
                expected: 5,
                actual: 2
            }
        );
    }

    #[test]
    fn truncated_prefix_is_an_error() {
        assert_eq!(decode_length(&[]).unwrap_err(), WordError::TruncatedPrefix);
        assert_eq!(
            decode_length(&[0x80]).unwrap_err(),
            WordError::TruncatedPrefix
        );
        assert_eq!(
            decode_length(&[0xF0, 0x00]).unwrap_err(),
            WordError::TruncatedPrefix
        );
    }

    #[test]
    fn words_are_binary_safe() {
        let payload = b"=comment=\"; /system reboot] $()\n".to_vec();
        let encoded = encode_word(&payload);
        let (decoded, used) = decode_word(&encoded).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(used, encoded.len());
    }

    #[test]
    fn invalid_prefix_is_an_error() {
        assert_eq!(
            decode_length(&[0xFF, 0, 0, 0, 0]).unwrap_err(),
            WordError::InvalidPrefix(0xFF)
        );
    }
}
