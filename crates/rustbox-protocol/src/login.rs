//! RouterOS API login handshakes.
//!
//! RouterOS >= 6.43 accepts plaintext credentials inside a TLS tunnel
//! (or plain TCP when TLS is not configured):
//!
//! ```text
//! /login
//! =name=admin
//! =password=secret
//! ```
//!
//! Older RouterOS versions use an MD5 challenge:
//!
//! 1. Client sends `/login` and `=name=admin`.
//! 2. Router replies with `=ret=<hex challenge>`.
//! 3. Client sends `/login`, `=name=` and
//!    `=response=00<hex md5(0x00 || password || challenge)>`.

use md5::{Digest, Md5};
use thiserror::Error;

/// Login command word.
pub const LOGIN_COMMAND: &[u8] = b"/login";

/// Errors while building a login response.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LoginError {
    /// The challenge contains a non-hex character.
    #[error("challenge is not valid hex: {0}")]
    InvalidChallengeHex(String),
    /// The challenge has an odd number of hex digits.
    #[error("challenge must have an even number of hex digits, got {0}")]
    OddChallengeLength(usize),
}

/// Words for a post-6.43 plaintext login.
pub fn plaintext_login_words(user: &str, password: &str) -> Vec<Vec<u8>> {
    vec![
        LOGIN_COMMAND.to_vec(),
        format!("=name={user}").into_bytes(),
        format!("=password={password}").into_bytes(),
    ]
}

/// Words for the first step of the legacy MD5 challenge login.
pub fn challenge_request_words(user: &str) -> Vec<Vec<u8>> {
    vec![LOGIN_COMMAND.to_vec(), format!("=name={user}").into_bytes()]
}

/// Words answering a legacy MD5 challenge.
///
/// `challenge_hex` is the `=ret=` value from the router.
pub fn challenge_response_words(
    challenge_hex: &str,
    password: &str,
) -> Result<Vec<Vec<u8>>, LoginError> {
    let challenge = decode_hex(challenge_hex)?;
    let digest = md5_response(&challenge, password.as_bytes());
    let response = format!("00{}", encode_hex(&digest));

    Ok(vec![
        LOGIN_COMMAND.to_vec(),
        b"=name=".to_vec(),
        format!("=response={response}").into_bytes(),
    ])
}

/// Compute `md5(0x00 || password || challenge)`.
pub fn md5_response(challenge: &[u8], password: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update([0u8]);
    hasher.update(password);
    hasher.update(challenge);
    hasher.finalize().into()
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, LoginError> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 {
        return Err(LoginError::OddChallengeLength(hex.len()));
    }

    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| LoginError::InvalidChallengeHex(hex.into()))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| LoginError::InvalidChallengeHex(hex.into()))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_words_match_routeros_attributes() {
        let words = plaintext_login_words("admin", "s3cret");
        assert_eq!(
            words,
            vec![
                b"/login".to_vec(),
                b"=name=admin".to_vec(),
                b"=password=s3cret".to_vec()
            ]
        );
    }

    #[test]
    fn challenge_response_is_prefixed_with_zero_byte() {
        let words = challenge_response_words("1a2b3c4d5e6f", "secret").unwrap();
        assert_eq!(words[0], b"/login");
        assert_eq!(words[1], b"=name=");
        let response = std::str::from_utf8(&words[2]).unwrap();
        assert!(response.starts_with("=response=00"));
        // "00" + 32 hex digits of MD5.
        assert_eq!(response.len(), "=response=".len() + 2 + 32);
    }

    #[test]
    fn md5_response_matches_manual_construction() {
        let challenge = [0xAA, 0xBB];
        let password = b"hunter2";
        let mut manual = Vec::new();
        manual.push(0u8);
        manual.extend_from_slice(password);
        manual.extend_from_slice(&challenge);

        let expected: [u8; 16] = Md5::digest(&manual).into();
        assert_eq!(md5_response(&challenge, password), expected);
    }

    #[test]
    fn md5_matches_rfc_1321_vector() {
        let digest: [u8; 16] = Md5::digest(b"abc").into();
        assert_eq!(encode_hex(&digest), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn challenge_differs_per_password() {
        assert_ne!(
            md5_response(&[1, 2, 3], b"one"),
            md5_response(&[1, 2, 3], b"two")
        );
    }

    #[test]
    fn odd_challenge_length_is_rejected() {
        assert_eq!(
            challenge_response_words("abc", "x").unwrap_err(),
            LoginError::OddChallengeLength(3)
        );
    }

    #[test]
    fn non_hex_challenge_is_rejected() {
        assert_eq!(
            challenge_response_words("zz", "x").unwrap_err(),
            LoginError::InvalidChallengeHex("zz".into())
        );
    }

    #[test]
    fn uppercase_hex_is_accepted() {
        let lower = challenge_response_words("abcdef", "pw").unwrap();
        let upper = challenge_response_words("ABCDEF", "pw").unwrap();
        assert_eq!(lower, upper);
    }
}
