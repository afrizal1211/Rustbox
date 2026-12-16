//! EC-SRP5 authentication and encrypted M2 framing for Winbox port 8291.
//!
//! The elliptic-curve arithmetic is Curve25519 expressed in short
//! Weierstrass form, ported from the public Margin Research /
//! btest-rs findings (Apache-2.0). The exchange and key derivation follow
//! the documented Winbox M2 protocol.

use std::sync::LazyLock;

use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha1 = Hmac<Sha1>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// HMAC output length.
pub const HMAC_LEN: usize = 20;

/// Errors from Winbox authentication or encryption.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WinboxError {
    /// Server challenge shorter than the expected 49-byte frame.
    #[error("EC-SRP5 challenge too short: {0} bytes")]
    ChallengeTooShort(usize),
    /// Server confirmation proof did not match.
    #[error("EC-SRP5 server confirmation mismatch")]
    BadServerConfirmation,
    /// Authentication was not started before key derivation.
    #[error("EC-SRP5 handshake is incomplete")]
    Incomplete,
    /// The server public key was zero or not on the curve.
    #[error("EC-SRP5 server public key is not a valid curve point")]
    InvalidServerPoint,
    /// A frame was too short.
    #[error("encrypted M2 frame too short: {0} bytes")]
    FrameTooShort(usize),
    /// Sequence number went backwards or skipped.
    #[error("sequence mismatch: expected {expected}, got {actual}")]
    SequenceMismatch {
        /// Expected sequence.
        expected: u32,
        /// Supplied sequence.
        actual: u32,
    },
    /// HMAC verification failed (wrong key, tampered frame, or bad padding).
    #[error("HMAC verification failed")]
    BadHmac,
    /// Padding byte was invalid.
    #[error("invalid CBC padding")]
    BadPadding,
    /// Authentication chunk tag was not 0x06.
    #[error("unexpected authentication chunk tag 0x{0:02x}")]
    BadAuthTag(u8),
}

// ---------------------------------------------------------------------------
// Curve25519 in Weierstrass form
// ---------------------------------------------------------------------------

static P: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(
        b"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        16,
    )
    .expect("valid curve prime")
});

static CURVE_ORDER: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(
        b"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
        16,
    )
    .expect("valid curve order")
});

static WEIERSTRASS_A: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(
        b"2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144",
        16,
    )
    .expect("valid curve coefficient")
});

const MONT_A: u64 = 486_662;

fn modinv(a: &BigUint, modulus: &BigUint) -> BigUint {
    let exp = modulus - BigUint::from(2u32);
    a.modpow(&exp, modulus)
}

fn legendre_symbol(a: &BigUint, p: &BigUint) -> i32 {
    let exp = (p - BigUint::one()) / BigUint::from(2u32);
    let value = a.modpow(&exp, p);
    if value == p - BigUint::one() {
        -1
    } else if value.is_zero() {
        0
    } else {
        1
    }
}

fn prime_mod_sqrt(a: &BigUint, p: &BigUint) -> Option<(BigUint, BigUint)> {
    let a = a % p;
    if a.is_zero() {
        return Some((BigUint::zero(), BigUint::zero()));
    }
    if legendre_symbol(&a, p) != 1 {
        return None;
    }

    // Curve25519's p is 5 mod 8: Atkin's method.
    if p % BigUint::from(8u32) == BigUint::from(5u32) {
        let exp = (p - BigUint::from(5u32)) / BigUint::from(8u32);
        let two_a = (BigUint::from(2u32) * &a) % p;
        let v = two_a.modpow(&exp, p);
        let i_val = (BigUint::from(2u32) * &a % p * &v % p * &v) % p;
        let i_minus_1 = if i_val >= BigUint::one() {
            (&i_val - BigUint::one()) % p
        } else {
            (p - BigUint::one() + &i_val) % p
        };
        let x = (&a * &v % p * &i_minus_1) % p;
        if (&x * &x) % p == a {
            return Some((x.clone(), p - x));
        }
        return None;
    }

    // Tonelli-Shanks.
    let mut q = p - BigUint::one();
    let mut s = 0u32;
    while q.is_even() {
        s += 1;
        q >>= 1;
    }

    let mut z = BigUint::from(2u32);
    while legendre_symbol(&z, p) != -1 {
        z += BigUint::one();
    }
    let mut c = z.modpow(&q, p);
    let mut x = a.modpow(&((&q + BigUint::one()) / BigUint::from(2u32)), p);
    let mut t = a.modpow(&q, p);
    let mut m = s;

    while t != BigUint::one() {
        let mut i = 1u32;
        let mut tmp = (&t * &t) % p;
        while tmp != BigUint::one() {
            tmp = (&tmp * &tmp) % p;
            i += 1;
        }
        let b = c.modpow(&BigUint::from(1u32 << (m - i - 1)), p);
        x = (&x * &b) % p;
        t = ((&t * &b % p) * &b) % p;
        c = (&b * &b) % p;
        m = i;
    }

    Some((x.clone(), p - x))
}

#[derive(Clone, Debug)]
struct Point {
    x: BigUint,
    y: BigUint,
    infinity: bool,
}

impl Point {
    fn infinity() -> Self {
        Self {
            x: BigUint::zero(),
            y: BigUint::zero(),
            infinity: true,
        }
    }

    fn new(x: BigUint, y: BigUint) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }

    fn add(&self, other: &Point) -> Point {
        let p = &*P;
        if self.infinity {
            return other.clone();
        }
        if other.infinity {
            return self.clone();
        }
        if self.x == other.x && self.y != other.y {
            return Point::infinity();
        }

        let lambda = if self.x == other.x && self.y == other.y {
            let three_x_sq = (BigUint::from(3u32) * &self.x * &self.x + &*WEIERSTRASS_A) % p;
            let two_y = (BigUint::from(2u32) * &self.y) % p;
            (three_x_sq * modinv(&two_y, p)) % p
        } else {
            let dy = if other.y >= self.y {
                (&other.y - &self.y) % p
            } else {
                (p - (&self.y - &other.y) % p) % p
            };
            let dx = if other.x >= self.x {
                (&other.x - &self.x) % p
            } else {
                (p - (&self.x - &other.x) % p) % p
            };
            (dy * modinv(&dx, p)) % p
        };

        let x3 = {
            let lambda_sq = (&lambda * &lambda) % p;
            let sum_x = (&self.x + &other.x) % p;
            if lambda_sq >= sum_x {
                (lambda_sq - sum_x) % p
            } else {
                (p - (sum_x - lambda_sq) % p) % p
            }
        };
        let y3 = {
            let dx = if self.x >= x3 {
                (&self.x - &x3) % p
            } else {
                (p - (&x3 - &self.x) % p) % p
            };
            let prod = (&lambda * dx) % p;
            if prod >= self.y {
                (prod - &self.y) % p
            } else {
                (p - (&self.y - prod) % p) % p
            }
        };

        Point::new(x3, y3)
    }

    fn scalar_mul(&self, scalar: &BigUint) -> Point {
        let mut result = Point::infinity();
        let mut base = self.clone();
        for bit in 0..scalar.bits() {
            if scalar.bit(bit) {
                result = result.add(&base);
            }
            base = base.add(&base);
        }
        result
    }
}

struct WCurve {
    g: Point,
    conversion_from_m: BigUint,
    conversion_to_m: BigUint,
}

impl WCurve {
    fn new() -> Self {
        let p = &*P;
        let mont_a = BigUint::from(MONT_A);
        let three_inv = modinv(&BigUint::from(3u32), p);
        let conversion_from_m = (&mont_a * &three_inv) % p;
        let conversion_to_m = (p - &conversion_from_m) % p;
        let mut curve = Self {
            g: Point::infinity(),
            conversion_from_m,
            conversion_to_m,
        };
        curve.g = curve.lift_x(&BigUint::from(9u32), false);
        curve
    }

    fn to_montgomery(&self, point: &Point) -> ([u8; 32], u8) {
        let p = &*P;
        let x = (&point.x + &self.conversion_to_m) % p;
        let parity = u8::from(point.y.bit(0));
        (bigint_to_32bytes(&x), parity)
    }

    fn lift_x(&self, x_mont: &BigUint, parity: bool) -> Point {
        let p = &*P;
        let x = x_mont % p;
        let y_squared = (&x * &x * &x + BigUint::from(MONT_A) * &x * &x + &x) % p;
        let x_w = (&x + &self.conversion_from_m) % p;

        if let Some((y1, y2)) = prime_mod_sqrt(&y_squared, p) {
            let point1 = Point::new(x_w.clone(), y1);
            let point2 = Point::new(x_w, y2);
            if parity {
                if point1.y.bit(0) {
                    point1
                } else {
                    point2
                }
            } else if !point1.y.bit(0) {
                point1
            } else {
                point2
            }
        } else {
            Point::infinity()
        }
    }

    fn gen_public_key(&self, private: &[u8; 32]) -> ([u8; 32], u8) {
        let scalar = BigUint::from_bytes_be(private);
        let point = self.g.scalar_mul(&scalar);
        self.to_montgomery(&point)
    }

    fn redp1(&self, x_bytes: &[u8; 32], parity: bool) -> Point {
        let mut x = sha256_bytes(x_bytes);
        loop {
            let x2 = sha256_bytes(&x);
            let x_int = BigUint::from_bytes_be(&x2);
            let point = self.lift_x(&x_int, parity);
            if !point.infinity {
                return point;
            }
            let mut value = BigUint::from_bytes_be(&x);
            value += BigUint::one();
            x = bigint_to_32bytes(&value);
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn bigint_to_32bytes(value: &BigUint) -> [u8; 32] {
    let bytes = value.to_bytes_be();
    let mut out = [0u8; 32];
    let copy_len = bytes.len().min(32);
    out[32 - copy_len..].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    out
}

// ---------------------------------------------------------------------------
// EC-SRP5 client
// ---------------------------------------------------------------------------

/// EC-SRP5 client handshake state.
pub struct EcSrp5 {
    curve: WCurve,
    ephemeral: Zeroizing<[u8; 32]>,
    public_x: [u8; 32],
    public_parity: u8,
    username: String,
    password: Zeroizing<String>,
    secret: Option<Zeroizing<[u8; 32]>>,
    client_confirmation: Option<[u8; 32]>,
    expected_server_confirmation: Option<[u8; 32]>,
}

impl EcSrp5 {
    /// Start a handshake with a fresh ephemeral key.
    pub fn new(username: &str, password: &str) -> Self {
        let mut ephemeral = [0u8; 32];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut ephemeral);
        Self::with_ephemeral(username, password, ephemeral)
    }

    fn with_ephemeral(username: &str, password: &str, ephemeral: [u8; 32]) -> Self {
        let curve = WCurve::new();
        let (public_x, public_parity) = curve.gen_public_key(&ephemeral);
        Self {
            curve,
            ephemeral: Zeroizing::new(ephemeral),
            public_x,
            public_parity,
            username: username.to_string(),
            password: Zeroizing::new(password.to_string()),
            secret: None,
            client_confirmation: None,
            expected_server_confirmation: None,
        }
    }

    /// Phase 1 payload: `username\0 || public_x || parity`.
    pub fn initial_payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(self.username.len() + 1 + 33);
        payload.extend_from_slice(self.username.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&self.public_x);
        payload.push(self.public_parity);
        payload
    }

    /// Process the 49-byte server challenge and return the 32-byte client
    /// confirmation to send back.
    pub fn process_challenge(&mut self, challenge: &[u8]) -> Result<[u8; 32], WinboxError> {
        if challenge.len() < 49 {
            return Err(WinboxError::ChallengeTooShort(challenge.len()));
        }
        let mut server_x = [0u8; 32];
        server_x.copy_from_slice(&challenge[..32]);
        let server_parity = challenge[32] != 0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&challenge[33..49]);

        if server_x.iter().all(|byte| *byte == 0) {
            return Err(WinboxError::InvalidServerPoint);
        }

        // i = SHA256(salt || SHA256("user:password"))
        let validator = {
            let mut inner_input = Zeroizing::new(
                format!("{}:{}", self.username, self.password.as_str()).into_bytes(),
            );
            let inner = sha256_bytes(&inner_input);
            inner_input.zeroize();

            let mut input = Zeroizing::new(Vec::with_capacity(48));
            input.extend_from_slice(&salt);
            input.extend_from_slice(&inner);
            sha256_bytes(&input)
        };

        let (gamma_x, _) = self.curve.gen_public_key(&validator);
        let v = self.curve.redp1(&gamma_x, true);
        let server_point = self
            .curve
            .lift_x(&BigUint::from_bytes_be(&server_x), server_parity);
        if server_point.infinity {
            return Err(WinboxError::InvalidServerPoint);
        }
        let w_b = server_point.add(&v);
        if w_b.infinity {
            return Err(WinboxError::InvalidServerPoint);
        }

        let mut j_input = Vec::with_capacity(64);
        j_input.extend_from_slice(&self.public_x);
        j_input.extend_from_slice(&server_x);
        let j = sha256_bytes(&j_input);

        let mut scalar = BigUint::from_bytes_be(&validator) * BigUint::from_bytes_be(&j)
            + BigUint::from_bytes_be(&*self.ephemeral);
        scalar %= &*CURVE_ORDER;
        let shared_point = w_b.scalar_mul(&scalar);
        let (z, _) = self.curve.to_montgomery(&shared_point);
        let secret = sha256_bytes(&z);

        let mut cc_input = Vec::with_capacity(64);
        cc_input.extend_from_slice(&j);
        cc_input.extend_from_slice(&z);
        let client_confirmation = sha256_bytes(&cc_input);

        let mut server_input = Vec::with_capacity(96);
        server_input.extend_from_slice(&j);
        server_input.extend_from_slice(&client_confirmation);
        server_input.extend_from_slice(&z);
        let server_confirmation = sha256_bytes(&server_input);

        self.secret = Some(Zeroizing::new(secret));
        self.client_confirmation = Some(client_confirmation);
        self.expected_server_confirmation = Some(server_confirmation);

        Ok(client_confirmation)
    }

    /// Verify the server's 32-byte confirmation proof (constant-time).
    pub fn verify_server(&self, confirmation: &[u8]) -> Result<(), WinboxError> {
        let expected = self
            .expected_server_confirmation
            .ok_or(WinboxError::Incomplete)?;
        // Constant-time comparison: fold length and every byte into one
        // accumulator and branch once.
        let mut diff: u32 = (confirmation.len() ^ expected.len()) as u32;
        for (index, expected_byte) in expected.iter().enumerate() {
            let actual = confirmation.get(index).copied().unwrap_or(0);
            diff |= (actual ^ expected_byte) as u32;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(WinboxError::BadServerConfirmation)
        }
    }

    /// Derive the four directional keys after a successful handshake.
    pub fn stream_keys(&self) -> Result<StreamKeys, WinboxError> {
        let secret = self.secret.as_ref().ok_or(WinboxError::Incomplete)?;
        Ok(gen_stream_keys(false, &secret[..]))
    }

    /// Client confirmation (exposed for tests).
    pub fn client_confirmation(&self) -> Option<[u8; 32]> {
        self.client_confirmation
    }
}

// ---------------------------------------------------------------------------
// Key derivation and encrypted M2 codec
// ---------------------------------------------------------------------------

/// Directional stream keys.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct StreamKeys {
    /// Client-to-server AES key.
    pub send_aes: [u8; 16],
    /// Server-to-client AES key.
    pub receive_aes: [u8; 16],
    /// Client-to-server HMAC key.
    pub send_hmac: [u8; 20],
    /// Server-to-client HMAC key.
    pub receive_hmac: [u8; 20],
}

impl std::fmt::Debug for StreamKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamKeys")
            .field("send_aes", &"<redacted>")
            .field("receive_aes", &"<redacted>")
            .field("send_hmac", &"<redacted>")
            .field("receive_hmac", &"<redacted>")
            .finish()
    }
}

impl StreamKeys {
    /// Swap directions (for a test peer).
    pub fn flipped(&self) -> Self {
        Self {
            send_aes: self.receive_aes,
            receive_aes: self.send_aes,
            send_hmac: self.receive_hmac,
            receive_hmac: self.send_hmac,
        }
    }
}

fn hkdf_sha1(message: &[u8]) -> [u8; 0x24] {
    let mut mac = HmacSha1::new_from_slice(&[0u8; 0x40]).expect("HMAC accepts any key length");
    mac.update(&[]);
    mac.update(message);
    let h1 = mac.finalize().into_bytes();

    let mut previous = Vec::new();
    let mut result = Vec::new();
    for i in 0..2u8 {
        let mut mac = HmacSha1::new_from_slice(&h1).expect("HMAC accepts any key length");
        mac.update(&previous);
        mac.update(&[i + 1]);
        previous = mac.finalize().into_bytes().to_vec();
        result.extend_from_slice(&previous);
    }

    let mut out = [0u8; 0x24];
    out.copy_from_slice(&result[..0x24]);
    out
}

fn gen_stream_keys(server: bool, secret: &[u8]) -> StreamKeys {
    const SEND_MAGIC: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const RECEIVE_MAGIC: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";

    let (tx_magic, rx_magic) = if server {
        (RECEIVE_MAGIC, SEND_MAGIC)
    } else {
        (SEND_MAGIC, RECEIVE_MAGIC)
    };

    let mut tx_input = Zeroizing::new(Vec::new());
    tx_input.extend_from_slice(secret);
    tx_input.extend_from_slice(&[0u8; 40]);
    tx_input.extend_from_slice(tx_magic);
    tx_input.extend_from_slice(&[0xF2u8; 40]);

    let mut rx_input = Zeroizing::new(Vec::new());
    rx_input.extend_from_slice(secret);
    rx_input.extend_from_slice(&[0u8; 40]);
    rx_input.extend_from_slice(rx_magic);
    rx_input.extend_from_slice(&[0xF2u8; 40]);

    let rx_hash = Sha1::digest(&rx_input);
    let tx_hash = Sha1::digest(&tx_input);

    let send = hkdf_sha1(&tx_hash[..16]);
    let receive = hkdf_sha1(&rx_hash[..16]);

    let mut keys = StreamKeys {
        send_aes: [0u8; 16],
        receive_aes: [0u8; 16],
        send_hmac: [0u8; 20],
        receive_hmac: [0u8; 20],
    };
    keys.send_aes.copy_from_slice(&send[..16]);
    keys.send_hmac.copy_from_slice(&send[16..]);
    keys.receive_aes.copy_from_slice(&receive[..16]);
    keys.receive_hmac.copy_from_slice(&receive[16..]);
    keys
}

/// Authenticated AES-128-CBC M2 frame codec with per-direction sequences.
pub struct EncryptedStream {
    send_aes: Zeroizing<[u8; 16]>,
    receive_aes: Zeroizing<[u8; 16]>,
    send_hmac: Zeroizing<[u8; 20]>,
    receive_hmac: Zeroizing<[u8; 20]>,
    send_sequence: u32,
    receive_sequence: u32,
}

impl EncryptedStream {
    /// Build a codec from negotiated keys.
    pub fn new(keys: StreamKeys) -> Self {
        Self {
            send_aes: Zeroizing::new(keys.send_aes),
            receive_aes: Zeroizing::new(keys.receive_aes),
            send_hmac: Zeroizing::new(keys.send_hmac),
            receive_hmac: Zeroizing::new(keys.receive_hmac),
            send_sequence: 0,
            receive_sequence: 0,
        }
    }

    /// Next send sequence.
    pub fn send_sequence(&self) -> u32 {
        self.send_sequence
    }

    /// Next receive sequence.
    pub fn receive_sequence(&self) -> u32 {
        self.receive_sequence
    }

    /// Encrypt one M2 message. Output is `[len u16 BE][IV][ciphertext]`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut iv = [0u8; 16];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut iv);
        self.encrypt_with_iv(plaintext, iv)
    }

    fn encrypt_with_iv(&mut self, plaintext: &[u8], iv: [u8; 16]) -> Vec<u8> {
        self.send_sequence = self.send_sequence.wrapping_add(1);

        let mut mac =
            HmacSha1::new_from_slice(&*self.send_hmac).expect("HMAC accepts any key length");
        mac.update(plaintext);
        let tag = mac.finalize().into_bytes();

        let mut message = Zeroizing::new(Vec::with_capacity(plaintext.len() + HMAC_LEN + 16));
        message.extend_from_slice(plaintext);
        message.extend_from_slice(&tag);

        let pad = 0x0F - ((message.len() % 16) as u8);
        message.extend(std::iter::repeat_n(pad, pad as usize + 1));

        let ciphertext = Aes128CbcEnc::new((&*self.send_aes).into(), (&iv).into())
            .encrypt_padded_vec_mut::<NoPadding>(&message);

        let mut out = Vec::with_capacity(2 + 16 + ciphertext.len());
        out.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// Decrypt one M2 message with the current receive sequence.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, WinboxError> {
        let sequence = self.receive_sequence;
        self.decrypt_sequence(frame, sequence)
    }

    /// Decrypt checking an explicit sequence number.
    pub fn decrypt_sequence(
        &mut self,
        frame: &[u8],
        sequence: u32,
    ) -> Result<Vec<u8>, WinboxError> {
        if sequence != self.receive_sequence {
            return Err(WinboxError::SequenceMismatch {
                expected: self.receive_sequence,
                actual: sequence,
            });
        }
        if frame.len() < 2 + 16 {
            return Err(WinboxError::FrameTooShort(frame.len()));
        }
        let declared = u16::from_be_bytes([frame[0], frame[1]]) as usize;
        let ciphertext = frame
            .get(18..18 + declared)
            .ok_or(WinboxError::FrameTooShort(frame.len()))?;
        let iv = &frame[2..18];

        let mut decrypted = Aes128CbcDec::new((&*self.receive_aes).into(), iv.into())
            .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
            .map_err(|_| WinboxError::BadPadding)?;

        let pad = *decrypted.last().ok_or(WinboxError::BadPadding)?;
        let pad_len = pad as usize + 1;
        if decrypted.len() < pad_len + HMAC_LEN {
            return Err(WinboxError::BadPadding);
        }
        if decrypted[decrypted.len() - pad_len..]
            .iter()
            .any(|byte| *byte != pad)
        {
            return Err(WinboxError::BadPadding);
        }
        let message_len = decrypted.len() - pad_len;
        decrypted.truncate(message_len);

        let tag = decrypted.split_off(message_len - HMAC_LEN);
        let mut mac =
            HmacSha1::new_from_slice(&*self.receive_hmac).expect("HMAC accepts any key length");
        mac.update(&decrypted);
        mac.verify_slice(&tag).map_err(|_| WinboxError::BadHmac)?;

        self.receive_sequence = self.receive_sequence.wrapping_add(1);
        Ok(decrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seed: u8) -> StreamKeys {
        StreamKeys {
            send_aes: [seed; 16],
            receive_aes: [seed.wrapping_add(1); 16],
            send_hmac: [seed.wrapping_add(2); 20],
            receive_hmac: [seed.wrapping_add(3); 20],
        }
    }

    #[test]
    fn encrypted_m2_round_trip() {
        let base = keys(1);
        let peer = base.flipped();
        let mut sender = EncryptedStream::new(base);
        let mut receiver = EncryptedStream::new(peer);

        for message in [b"hello".as_slice(), b"M2\x01".as_slice(), &[0u8; 300]] {
            let frame = sender.encrypt(message);
            let plain = receiver.decrypt(&frame).unwrap();
            assert_eq!(plain, message);
        }
        assert_eq!(sender.send_sequence(), 3);
        assert_eq!(receiver.receive_sequence(), 3);
    }

    #[test]
    fn altered_iv_fails_authentication() {
        let base = keys(5);
        let peer = base.flipped();
        let mut sender = EncryptedStream::new(base);
        let mut receiver = EncryptedStream::new(peer);
        let mut frame = sender.encrypt(b"iv integrity");
        frame[2] ^= 0xAA;
        assert!(receiver.decrypt(&frame).is_err());
    }

    #[test]
    fn sequence_mismatch_is_rejected() {
        let base = keys(2);
        let peer = base.flipped();
        let mut sender = EncryptedStream::new(base);
        let mut receiver = EncryptedStream::new(peer);
        let frame = sender.encrypt(b"data");
        let err = receiver.decrypt_sequence(&frame, 7).unwrap_err();
        assert!(matches!(err, WinboxError::SequenceMismatch { .. }));
    }

    #[test]
    fn tampered_frame_fails_hmac() {
        let base = keys(3);
        let peer = base.flipped();
        let mut sender = EncryptedStream::new(base);
        let mut receiver = EncryptedStream::new(peer);
        let mut frame = sender.encrypt(b"secret data");
        let last = frame.len() - 1;
        frame[last] ^= 0xAA;
        assert!(receiver.decrypt(&frame).is_err());
    }

    fn server_challenge() -> Vec<u8> {
        let curve = WCurve::new();
        let server_private: [u8; 32] = rand::random();
        let (x, parity) = curve.gen_public_key(&server_private);
        let mut challenge = Vec::new();
        challenge.extend_from_slice(&x);
        challenge.push(parity);
        challenge.extend_from_slice(&[0x42u8; 16]);
        challenge
    }

    #[test]
    fn same_ephemeral_is_deterministic() {
        let ephemeral = [7u8; 32];
        let challenge = server_challenge();
        let mut first = EcSrp5::with_ephemeral("admin", "secret", ephemeral);
        let mut second = EcSrp5::with_ephemeral("admin", "secret", ephemeral);
        assert_eq!(
            first.process_challenge(&challenge).unwrap(),
            second.process_challenge(&challenge).unwrap()
        );
    }

    #[test]
    fn invalid_password_produces_different_confirmation() {
        let ephemeral = [9u8; 32];
        let challenge = server_challenge();
        let mut good = EcSrp5::with_ephemeral("admin", "correct", ephemeral);
        let mut bad = EcSrp5::with_ephemeral("admin", "wrong", ephemeral);
        let good_cc = good.process_challenge(&challenge).unwrap();
        let bad_cc = bad.process_challenge(&challenge).unwrap();
        assert_ne!(good_cc, bad_cc);

        // A server proof computed for one password must not verify on the other.
        assert!(good.verify_server(&bad_cc).is_err());
        assert!(bad.verify_server(&good_cc).is_err());
    }

    #[test]
    fn zero_server_point_is_rejected_without_panic() {
        let mut client = EcSrp5::new("admin", "secret");
        let challenge = [0u8; 49];
        assert_eq!(
            client.process_challenge(&challenge).unwrap_err(),
            WinboxError::InvalidServerPoint
        );
    }

    #[test]
    fn short_challenge_is_rejected() {
        let mut client = EcSrp5::new("admin", "secret");
        assert!(matches!(
            client.process_challenge(&[0u8; 10]).unwrap_err(),
            WinboxError::ChallengeTooShort(10)
        ));
    }

    #[test]
    fn stream_keys_require_handshake() {
        let client = EcSrp5::new("admin", "secret");
        assert_eq!(client.stream_keys().unwrap_err(), WinboxError::Incomplete);
    }

    #[test]
    fn crypto_matches_reference_vector() {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }

        let secret: Vec<u8> = (0..32).collect();
        let keys = gen_stream_keys(false, &secret);
        assert_eq!(hex(&keys.send_aes), "82c0a9a1d5475e1a250dd26f4c1e9c87");
        assert_eq!(hex(&keys.receive_aes), "252a7f278503a65eee25f0f9af1eb19a");
        assert_eq!(
            hex(&keys.send_hmac),
            "d8c885265ddc28b682d7d411eb3e1652f068f961"
        );
        assert_eq!(
            hex(&keys.receive_hmac),
            "7d7233c450ecdfc628385b793b497e808a415dbc"
        );

        let mut stream = EncryptedStream::new(keys);
        let message = [b'M', b'2', 0x07, 0x00, 0xFF, 0x08, 7, 0, 0, 0];
        let iv: [u8; 16] = (0..16).collect::<Vec<u8>>().try_into().unwrap();
        let frame = stream.encrypt_with_iv(&message, iv);
        assert_eq!(
            hex(&frame),
            "0020000102030405060708090a0b0c0d0e0fe67475d6f9ac011a5fef8c440cfa0dd43f430c9021d4aee0d5d78b5885acd89b"
        );
    }

    #[test]
    fn ec_srp5_matches_python_reference_vector() {
        // Generated with subixonfire/winbox-terminal-protocol (master):
        // ephemeral=0707.., server ephemeral=0909.., salt=00..0f,
        // user "admin", password "correct horse battery".
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }

        let challenge =
            unhex("24cf9aa26013596453b09d0fd9b45a4b2a892caecacb632ebd43acb6b8e28b9500000102030405060708090a0b0c0d0e0f");
        assert_eq!(challenge.len(), 49);
        let server_cc = unhex("65cfcd330dbd653261821a32a13dc5d2f176cee43342d4b35c42f17213bbc797");

        let mut client = EcSrp5::with_ephemeral("admin", "correct horse battery", [7u8; 32]);
        let payload = client.initial_payload();
        assert!(payload.windows(32).any(|window| window
            == unhex("18debf3ca6714c72423cfdfceee2ee3293c083ccbb8ae7c80424b9a2102f333a")));

        let client_cc = client.process_challenge(&challenge).unwrap();
        assert_eq!(
            hex(&client_cc),
            "ef63b99478e5e1c1d199aa9f4d723a3caa1693f3dd331cde15db3fa5f8b6cf12"
        );
        client.verify_server(&server_cc).unwrap();

        let keys = client.stream_keys().unwrap();
        assert_eq!(hex(&keys.send_aes), "7e8aa33e9edee81899fe7f36f646c207");
        assert_eq!(hex(&keys.receive_aes), "e4f1d08bf204b21e780bae8feb91b1f9");
        assert_eq!(
            hex(&keys.send_hmac),
            "a85eb6f29502205fcf00e2a7af894d2a0e588c09"
        );
        assert_eq!(
            hex(&keys.receive_hmac),
            "7642fab47e0753db1de4cab93c3cf0e22fdf670c"
        );
    }

    #[test]
    fn generator_lifts_back_to_montgomery_nine() {
        let curve = WCurve::new();
        let (x, parity) = curve.to_montgomery(&curve.g);
        assert_eq!(BigUint::from_bytes_be(&x), BigUint::from(9u32));
        assert_eq!(parity, 0);
    }
}
