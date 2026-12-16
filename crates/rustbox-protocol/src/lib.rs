//! Wire codecs shared by the RustBox crates.
//!
//! - [`api_word`]: RouterOS API length-prefixed words and sentences.
//! - [`mndp`]: MikroTik Neighbor Discovery Protocol packets.
//! - [`login`]: RouterOS API login handshakes (plaintext and MD5 challenge).

pub mod api_word;
pub mod backoff;
pub mod capsman;
pub mod commands;
pub mod config_diff;
pub mod diagnostics;
pub mod domain;
pub mod login;
pub mod m2;
pub mod m2_session;
pub mod mndp;
pub mod routing;
pub mod session;
pub mod transport;
pub mod version;
pub mod winbox;
