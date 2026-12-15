//! Tag-multiplexed RouterOS API session.
//!
//! One TCP/TLS connection carries many concurrent commands. Every command
//! gets a numeric tag, appended as a `.tag=<id>` word. A background reader
//! routes `!re` / `!done` / `!trap` / `!fatal` sentences to the matching
//! command channel.

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
};

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf},
    net::TcpStream,
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
};
use tokio_rustls::rustls;
use zeroize::Zeroize;

use crate::{
    api_word::{decode_length, encode_sentence, WordError},
    login::{self, LoginError},
};

/// RouterOS attribute map.
pub type RosAttributes = HashMap<String, String>;

/// Errors delivered on an API stream.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ProtocolError {
    /// RouterOS rejected the command with `!trap`.
    #[error("RouterOS trap: {message} (category: {category})")]
    Trap {
        /// `=message=` value.
        message: String,
        /// `=category=` value, when present.
        category: String,
    },
    /// RouterOS sent `!fatal` and closes the connection.
    #[error("RouterOS fatal error: {message}")]
    Fatal {
        /// `=message=` value.
        message: String,
    },
    /// The connection ended.
    #[error("RouterOS connection closed")]
    Closed,
    /// Reading or writing the wire failed.
    #[error("RouterOS transport error: {0}")]
    Transport(String),
}

/// One reply from RouterOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiReply {
    /// A `!re` data record.
    Record(RosAttributes),
    /// `!done`; `ret` is the `=ret=` id returned by `add` commands.
    Done {
        /// Returned object id, if any.
        ret: Option<String>,
        /// Remaining attributes.
        attributes: RosAttributes,
    },
    /// `!trap` or `!fatal`.
    Error(ProtocolError),
}

/// Errors while opening a session.
#[derive(Debug, Error)]
pub enum SessionError {
    /// Socket or stream I/O failed.
    #[error("session I/O error: {0}")]
    Io(#[from] io::Error),
    /// RouterOS rejected login or a command.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Word framing failed.
    #[error(transparent)]
    Word(#[from] WordError),
    /// Login response encoding failed.
    #[error(transparent)]
    Login(#[from] LoginError),
    /// TLS setup failed.
    #[error("TLS setup failed: {0}")]
    Tls(String),
    /// TOFU certificate decision required.
    #[error(
        "TLS certificate SHA-256 {observed} is {}",
        match expected { Some(expected) => format!("not the pinned fingerprint {expected}"), None => "not yet trusted".to_string() }
    )]
    TlsFingerprint {
        /// Fingerprint presented by the router.
        observed: String,
        /// Fingerprint already trusted for this router.
        expected: Option<String>,
    },
    /// The background writer is gone.
    #[error("RouterOS session is closed")]
    Closed,
}

/// Login credentials. Password is redacted from `Debug` output.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// API user name.
    pub username: String,
    /// API password.
    pub password: SecretString,
}

impl Credentials {
    /// Build credentials.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        let password: String = password.into();
        Self {
            username: username.into(),
            password: SecretString::new(password.into_boxed_str()),
        }
    }
}

/// TLS policy for port 8729.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Trust on first use: pin the SHA-256 certificate fingerprint.
    Tofu {
        /// Already-trusted fingerprint, if any.
        expected_fingerprint: Option<String>,
    },
}

/// A multiplexed RouterOS API session.
pub struct RouterOsSession {
    writer: mpsc::Sender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>>,
    next_tag: AtomicU32,
    shutdown: tokio::sync::watch::Sender<bool>,
    router_version: Arc<Mutex<crate::version::RouterVersion>>,
}

impl Drop for RouterOsSession {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

impl RouterOsSession {
    /// Connect over plain TCP (API port 8728).
    pub async fn connect(
        host: &str,
        port: u16,
        credentials: Credentials,
    ) -> Result<Self, SessionError> {
        let stream = TcpStream::connect((host, port)).await?;
        stream.set_nodelay(true)?;
        Self::start(Box::new(stream), credentials).await
    }

    /// Connect over TLS (API port 8729).
    pub async fn connect_tls(
        host: &str,
        port: u16,
        credentials: Credentials,
        policy: TlsPolicy,
    ) -> Result<Self, SessionError> {
        let tcp = TcpStream::connect((host, port)).await?;
        tcp.set_nodelay(true)?;

        let expected = match &policy {
            TlsPolicy::Tofu {
                expected_fingerprint,
            } => expected_fingerprint.clone(),
        };
        let (config, observed) = tls_client_config(policy)?;
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = server_name(host)?;
        let tls = match connector.connect(server_name, tcp).await {
            Ok(tls) => tls,
            Err(err) => {
                let observed = observed.lock().ok().and_then(|value| value.clone());
                return match observed {
                    Some(observed) => Err(SessionError::TlsFingerprint { observed, expected }),
                    None => Err(SessionError::Tls(err.to_string())),
                };
            }
        };

        Self::start(Box::new(tls), credentials).await
    }

    async fn start(
        stream: Box<dyn AsyncStream>,
        credentials: Credentials,
    ) -> Result<Self, SessionError> {
        let mut stream = stream;
        login(&mut stream, &credentials).await?;

        let (reader, writer) = tokio::io::split(stream);
        let pending: Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);

        tokio::spawn(reader_task(
            BufReader::new(reader),
            pending.clone(),
            shutdown_rx,
        ));

        let (writer_tx, writer_rx) = mpsc::channel(128);
        tokio::spawn(writer_task(writer, writer_rx));

        Ok(Self {
            writer: writer_tx,
            pending,
            next_tag: AtomicU32::new(1),
            shutdown,
            router_version: Arc::new(Mutex::new(crate::version::RouterVersion::Unknown)),
        })
    }

    /// Run one command and return its reply stream.
    ///
    /// The command is multiplexed on the shared connection. Streaming
    /// commands keep producing [`ApiReply::Record`] until cancelled or
    /// finished.
    pub async fn execute<I>(&self, words: I) -> Result<ApiStream, SessionError>
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        let tag = self.next_tag.fetch_add(1, Ordering::Relaxed).max(1);
        let (tx, rx) = mpsc::unbounded_channel();

        self.pending
            .lock()
            .expect("pending map poisoned")
            .insert(tag, tx);

        let mut words: Vec<Vec<u8>> = words.into_iter().collect();
        words.push(format!(".tag={tag}").into_bytes());

        let encoded = encode_sentence(words.iter().map(Vec::as_slice));
        if self.writer.send(encoded).await.is_err() {
            self.pending
                .lock()
                .expect("pending map poisoned")
                .remove(&tag);
            return Err(SessionError::Closed);
        }

        Ok(ApiStream {
            tag,
            replies: rx,
            finished: false,
            writer: self.writer.clone(),
            pending: self.pending.clone(),
        })
    }

    /// Number of commands still awaiting a final reply.
    pub fn pending_commands(&self) -> usize {
        self.pending.lock().expect("pending map poisoned").len()
    }

    /// Stop the background reader and close pending streams.
    pub fn close(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Record the RouterOS generation detected during session init.
    pub fn set_router_version(&self, version: crate::version::RouterVersion) {
        *self.router_version.lock().expect("version mutex poisoned") = version;
    }

    /// Detected RouterOS generation.
    pub fn router_version(&self) -> crate::version::RouterVersion {
        *self.router_version.lock().expect("version mutex poisoned")
    }
}

/// Reply stream for one tagged command.
pub struct ApiStream {
    tag: u32,
    replies: UnboundedReceiver<ApiReply>,
    finished: bool,
    writer: mpsc::Sender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>>,
}

impl ApiStream {
    /// Tag assigned to this command.
    pub fn tag(&self) -> u32 {
        self.tag
    }

    /// Next reply, or `None` when the command finished and the channel closed.
    pub async fn next(&mut self) -> Option<ApiReply> {
        let reply = self.replies.recv().await;
        if matches!(
            reply,
            Some(ApiReply::Done { .. }) | Some(ApiReply::Error(_)) | None
        ) {
            self.finished = true;
        }
        reply
    }

    /// Collect every record until `!done`, returning an error on `!trap`.
    pub async fn collect(&mut self) -> Result<Vec<RosAttributes>, SessionError> {
        let mut records = Vec::new();
        while let Some(reply) = self.next().await {
            match reply {
                ApiReply::Record(attributes) => records.push(attributes),
                ApiReply::Done { .. } => return Ok(records),
                ApiReply::Error(err) => return Err(err.into()),
            }
        }
        Err(SessionError::Protocol(ProtocolError::Closed))
    }

    /// Cancel this command (`/cancel` with `=tag=<id>`).
    ///
    /// Safe to call for finished commands; nothing is sent then.
    pub async fn cancel(mut self) -> Result<(), SessionError> {
        self.cancel_in_place().await
    }

    /// Cancel without consuming the stream; `Drop` stays a no-op afterwards.
    pub async fn cancel_in_place(&mut self) -> Result<(), SessionError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.pending
            .lock()
            .expect("pending map poisoned")
            .remove(&self.tag);

        let words = cancel_words(self.tag);
        self.writer
            .send(encode_sentence(words.iter().map(Vec::as_slice)))
            .await
            .map_err(|_| SessionError::Closed)
    }
}

impl Drop for ApiStream {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.pending
            .lock()
            .expect("pending map poisoned")
            .remove(&self.tag);
        let words = cancel_words(self.tag);
        let _ = self
            .writer
            .try_send(encode_sentence(words.iter().map(Vec::as_slice)));
    }
}

fn cancel_words(tag: u32) -> Vec<Vec<u8>> {
    vec![b"/cancel".to_vec(), format!("=tag={tag}").into_bytes()]
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

async fn writer_task(
    mut writer: WriteHalf<Box<dyn AsyncStream>>,
    mut commands: mpsc::Receiver<Vec<u8>>,
) {
    while let Some(bytes) = commands.recv().await {
        if writer.write_all(&bytes).await.is_err() {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
    }
}

async fn reader_task(
    mut reader: BufReader<ReadHalf<Box<dyn AsyncStream>>>,
    pending: Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    fail_all(&pending, ProtocolError::Closed);
                    break;
                }
            }
            sentence = read_sentence(&mut reader) => {
                match sentence {
                    Ok(Some(words)) => route_sentence(&pending, words),
                    Ok(None) => {
                        fail_all(&pending, ProtocolError::Closed);
                        break;
                    }
                    Err(err) => {
                        fail_all(&pending, ProtocolError::Transport(err.to_string()));
                        break;
                    }
                }
            }
        }
    }
}

fn fail_all(pending: &Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>>, error: ProtocolError) {
    let drained: Vec<_> = pending
        .lock()
        .expect("pending map poisoned")
        .drain()
        .map(|(_, sender)| sender)
        .collect();
    for sender in drained {
        let _ = sender.send(ApiReply::Error(error.clone()));
    }
}

fn route_sentence(
    pending: &Arc<Mutex<HashMap<u32, UnboundedSender<ApiReply>>>>,
    words: Vec<Vec<u8>>,
) {
    let Some(kind) = words.first().map(|word| String::from_utf8_lossy(word)) else {
        return;
    };

    let mut attributes: RosAttributes = HashMap::new();
    let mut tag = None;

    for word in &words[1..] {
        if let Some(rest) = word.strip_prefix(b".tag=") {
            tag = String::from_utf8_lossy(rest).parse::<u32>().ok();
            continue;
        }
        if let Some(rest) = word.strip_prefix(b"=") {
            if let Some(eq) = rest.iter().position(|byte| *byte == b'=') {
                let key = String::from_utf8_lossy(&rest[..eq]).into_owned();
                let value = String::from_utf8_lossy(&rest[eq + 1..]).into_owned();
                if key == "tag" {
                    tag = value.parse::<u32>().ok();
                } else {
                    attributes.insert(key, value);
                }
            }
        }
    }

    let Some(tag) = tag else {
        return;
    };

    match kind.as_ref() {
        "!re" => {
            if let Some(sender) = pending.lock().expect("pending map poisoned").get(&tag) {
                let _ = sender.send(ApiReply::Record(attributes));
            }
        }
        "!done" => {
            let sender = pending.lock().expect("pending map poisoned").remove(&tag);
            if let Some(sender) = sender {
                let ret = attributes.remove("ret");
                let _ = sender.send(ApiReply::Done { ret, attributes });
            }
        }
        "!trap" => {
            let sender = pending.lock().expect("pending map poisoned").remove(&tag);
            if let Some(sender) = sender {
                let message = attributes
                    .remove("message")
                    .unwrap_or_else(|| String::from("unspecified trap"));
                let category = attributes
                    .remove("category")
                    .unwrap_or_else(|| String::from("unspecified"));
                let _ = sender.send(ApiReply::Error(ProtocolError::Trap { message, category }));
            }
        }
        "!fatal" => {
            let message = attributes
                .remove("message")
                .unwrap_or_else(|| String::from("unspecified fatal error"));
            fail_all(pending, ProtocolError::Fatal { message });
        }
        _ => {}
    }
}

async fn login(
    stream: &mut Box<dyn AsyncStream>,
    credentials: &Credentials,
) -> Result<(), SessionError> {
    let mut words =
        login::plaintext_login_words(&credentials.username, credentials.password.expose_secret());
    let mut encoded = encode_sentence(words.iter().map(Vec::as_slice));
    stream.write_all(&encoded).await?;
    stream.flush().await?;
    encoded.zeroize();
    for word in &mut words {
        word.zeroize();
    }

    loop {
        let Some(words) = read_sentence(stream).await? else {
            return Err(SessionError::Protocol(ProtocolError::Closed));
        };
        let Some(kind) = words.first().map(|word| String::from_utf8_lossy(word)) else {
            continue;
        };

        let mut attributes = HashMap::new();
        for word in &words[1..] {
            if let Some(rest) = word.strip_prefix(b"=") {
                if let Some(eq) = rest.iter().position(|byte| *byte == b'=') {
                    attributes.insert(
                        String::from_utf8_lossy(&rest[..eq]).into_owned(),
                        String::from_utf8_lossy(&rest[eq + 1..]).into_owned(),
                    );
                }
            }
        }

        match kind.as_ref() {
            "!done" => {
                if let Some(challenge) = attributes.get("ret") {
                    let response = login::challenge_response_words(
                        challenge,
                        credentials.password.expose_secret(),
                    )?;
                    write_sentence(stream, &response).await?;
                    continue;
                }
                return Ok(());
            }
            "!trap" => {
                return Err(SessionError::Protocol(ProtocolError::Trap {
                    message: attributes
                        .remove("message")
                        .unwrap_or_else(|| String::from("login rejected")),
                    category: attributes
                        .remove("category")
                        .unwrap_or_else(|| String::from("login")),
                }));
            }
            "!fatal" => {
                return Err(SessionError::Protocol(ProtocolError::Fatal {
                    message: attributes
                        .remove("message")
                        .unwrap_or_else(|| String::from("fatal login error")),
                }));
            }
            _ => {}
        }
    }
}

async fn write_sentence<W: AsyncWrite + Unpin>(
    writer: &mut W,
    words: &[Vec<u8>],
) -> io::Result<()> {
    writer
        .write_all(&encode_sentence(words.iter().map(Vec::as_slice)))
        .await?;
    writer.flush().await
}

async fn read_sentence<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<Vec<u8>>>> {
    let mut words = Vec::new();
    loop {
        match read_word(reader).await? {
            Some(word) if word.is_empty() => return Ok(Some(words)),
            Some(word) => words.push(word),
            None if words.is_empty() => return Ok(None),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection ended mid-sentence",
                ))
            }
        }
    }
}

async fn read_word<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    match reader.read_exact(&mut first).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }

    let prefix_len = match first[0] {
        0x00..=0x7F => 1,
        0x80..=0xBF => 2,
        0xC0..=0xDF => 3,
        0xE0..=0xEF => 4,
        0xF0..=0xF7 => 5,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid API length prefix 0x{other:02x}"),
            ))
        }
    };

    let mut prefix = vec![0u8; prefix_len];
    prefix[0] = first[0];
    if prefix_len > 1 {
        reader.read_exact(&mut prefix[1..]).await?;
    }
    let (len, _) =
        decode_length(&prefix).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(Some(body))
}

fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, SessionError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|err| SessionError::Tls(format!("invalid TLS server name {host:?}: {err}")))
}

type ObservedFingerprint = Arc<Mutex<Option<String>>>;
type TlsSetup = (rustls::ClientConfig, ObservedFingerprint);

#[allow(deprecated)] // rustls 0.23 still exposes the ring provider; post-quantum suites are not needed for router TLS.
fn tls_client_config(policy: TlsPolicy) -> Result<TlsSetup, SessionError> {
    let TlsPolicy::Tofu {
        expected_fingerprint,
    } = policy;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let observed = Arc::new(Mutex::new(None));
    let verifier = Arc::new(TofuCertificate {
        provider: provider.clone(),
        expected: expected_fingerprint,
        observed: observed.clone(),
    });

    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| SessionError::Tls(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    Ok((config, observed))
}

/// SHA-256 of a DER certificate, as colon-separated uppercase hex.
pub fn certificate_fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug)]
struct TofuCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected: Option<String>,
    observed: ObservedFingerprint,
}

impl rustls::client::danger::ServerCertVerifier for TofuCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.is_empty() {
            return Err(rustls::Error::General(String::from(
                "empty server certificate",
            )));
        }

        let fingerprint = certificate_fingerprint(end_entity.as_ref());
        if let Ok(mut slot) = self.observed.lock() {
            *slot = Some(fingerprint.clone());
        }

        // An explicit pin is the user's approval and overrides expiry.
        if let Some(expected) = &self.expected {
            if expected.eq_ignore_ascii_case(&fingerprint) {
                return Ok(rustls::client::danger::ServerCertVerified::assertion());
            }
        }

        let (_, certificate) =
            x509_parser::parse_x509_certificate(end_entity.as_ref()).map_err(|err| {
                rustls::Error::General(format!("unparseable server certificate: {err}"))
            })?;
        let now_secs = now.as_secs() as i64;
        let validity = certificate.validity();
        if now_secs < validity.not_before.timestamp() {
            return Err(rustls::Error::General(format!(
                "certificate is not valid before {}",
                validity.not_before
            )));
        }
        if now_secs > validity.not_after.timestamp() {
            return Err(rustls::Error::General(format!(
                "certificate expired at {}",
                validity.not_after
            )));
        }

        match &self.expected {
            Some(expected) => Err(rustls::Error::General(format!(
                "certificate fingerprint mismatch: pinned {expected}, presented {fingerprint}"
            ))),
            None => Err(rustls::Error::General(format!(
                "certificate is not trusted yet: {fingerprint}"
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    #[test]
    fn certificate_fingerprint_is_sha256_hex() {
        assert_eq!(
            certificate_fingerprint(b""),
            "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
        );
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let credentials = Credentials::new("admin", "super-secret");
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("admin"));
    }

    #[test]
    fn tofu_pins_first_certificate_and_rejects_rotation() {
        use rustls::client::danger::ServerCertVerifier as _;

        let provider = Arc::new(
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider(),
        );
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = generated.cert.der();
        let fingerprint = certificate_fingerprint(certificate.as_ref());
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();

        // Empty certificate is rejected outright.
        let empty = Arc::new(Mutex::new(None));
        let verifier = TofuCertificate {
            provider: provider.clone(),
            expected: None,
            observed: empty.clone(),
        };
        assert!(verifier
            .verify_server_cert(
                &rustls::pki_types::CertificateDer::from(Vec::new()),
                &[],
                &name,
                &[],
                now
            )
            .is_err());
        assert!(empty.lock().unwrap().is_none());

        // First contact: rejected, but the presented fingerprint is recorded.
        let observed = Arc::new(Mutex::new(None));
        let verifier = TofuCertificate {
            provider: provider.clone(),
            expected: None,
            observed: observed.clone(),
        };
        assert!(verifier
            .verify_server_cert(certificate, &[], &name, &[], now)
            .is_err());
        assert_eq!(
            observed.lock().unwrap().as_deref(),
            Some(fingerprint.as_str())
        );

        // Pinned certificate: accepted.
        let verifier = TofuCertificate {
            provider: provider.clone(),
            expected: Some(fingerprint.clone()),
            observed: Arc::new(Mutex::new(None)),
        };
        assert!(verifier
            .verify_server_cert(certificate, &[], &name, &[], now)
            .is_ok());

        // Rotated certificate: rejected even though the pin is well formed.
        let rotated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .unwrap()
            .cert
            .der()
            .clone();
        let observed = Arc::new(Mutex::new(None));
        let verifier = TofuCertificate {
            provider,
            expected: Some(fingerprint),
            observed: observed.clone(),
        };
        assert!(verifier
            .verify_server_cert(&rotated, &[], &name, &[], now)
            .is_err());
        assert_eq!(
            observed.lock().unwrap().as_deref(),
            Some(certificate_fingerprint(rotated.as_ref()).as_str())
        );
    }

    async fn mock_login(server: &mut DuplexStream) {
        let sentence = read_sentence(server).await.unwrap().unwrap();
        assert_eq!(sentence[0], b"/login");
        write_sentence(server, &[b"!done".to_vec()]).await.unwrap();
    }

    fn tag_of(words: &[Vec<u8>]) -> u32 {
        words
            .iter()
            .find_map(|word| {
                word.strip_prefix(b".tag=")
                    .and_then(|rest| String::from_utf8_lossy(rest).parse().ok())
            })
            .expect("sentence has a tag")
    }

    async fn reply(server: &mut DuplexStream, words: &[&[u8]]) {
        let words: Vec<Vec<u8>> = words.iter().map(|word| word.to_vec()).collect();
        write_sentence(server, &words).await.unwrap();
    }

    async fn session_with_mock() -> (RouterOsSession, DuplexStream) {
        let (client, mut server) = tokio::io::duplex(8192);
        let login_task = tokio::spawn(async move {
            mock_login(&mut server).await;
            server
        });
        let session = RouterOsSession::start(Box::new(client), Credentials::new("admin", "secret"))
            .await
            .unwrap();
        let server = login_task.await.unwrap();
        (session, server)
    }

    #[tokio::test]
    async fn concurrent_tagged_queries_route_out_of_order() {
        let (session, mut server) = session_with_mock().await;

        let mut first = session
            .execute([b"/interface/print".to_vec()])
            .await
            .unwrap();
        let mut second = session
            .execute([b"/ip/address/print".to_vec()])
            .await
            .unwrap();

        let sentence_a = read_sentence(&mut server).await.unwrap().unwrap();
        let sentence_b = read_sentence(&mut server).await.unwrap().unwrap();
        let tag_a = tag_of(&sentence_a);
        let tag_b = tag_of(&sentence_b);
        assert_ne!(tag_a, tag_b);

        // Answer the second command first.
        reply(
            &mut server,
            &[b"!re", b"=name=ether1", format!(".tag={tag_b}").as_bytes()],
        )
        .await;
        reply(&mut server, &[b"!done", format!(".tag={tag_b}").as_bytes()]).await;

        assert_eq!(
            second.next().await,
            Some(ApiReply::Record(HashMap::from([(
                "name".into(),
                "ether1".into()
            )])))
        );
        assert!(matches!(second.next().await, Some(ApiReply::Done { .. })));

        reply(
            &mut server,
            &[
                b"!re",
                b"=address=192.168.88.1/24",
                format!(".tag={tag_a}").as_bytes(),
            ],
        )
        .await;
        reply(&mut server, &[b"!done", format!(".tag={tag_a}").as_bytes()]).await;

        let records = first.collect().await.unwrap();
        assert_eq!(
            records[0].get("address").map(String::as_str),
            Some("192.168.88.1/24")
        );
        assert_eq!(session.pending_commands(), 0);
    }

    #[tokio::test]
    async fn trap_becomes_typed_protocol_error() {
        let (session, mut server) = session_with_mock().await;
        let mut stream = session
            .execute([b"/ip/address/add".to_vec()])
            .await
            .unwrap();
        let sentence = read_sentence(&mut server).await.unwrap().unwrap();
        let tag = tag_of(&sentence);

        reply(
            &mut server,
            &[
                b"!trap",
                b"=message=invalid value",
                b"=category=error",
                format!(".tag={tag}").as_bytes(),
            ],
        )
        .await;

        let err = stream.collect().await.unwrap_err();
        match err {
            SessionError::Protocol(ProtocolError::Trap { message, category }) => {
                assert_eq!(message, "invalid value");
                assert_eq!(category, "error");
            }
            other => panic!("expected trap, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cancel_tears_down_streaming_command() {
        let (session, mut server) = session_with_mock().await;
        let mut stream = session
            .execute([
                b"/interface/monitor-traffic".to_vec(),
                b"=interface=ether1".to_vec(),
            ])
            .await
            .unwrap();
        let sentence = read_sentence(&mut server).await.unwrap().unwrap();
        let tag = tag_of(&sentence);

        reply(
            &mut server,
            &[
                b"!re",
                b"=name=ether1",
                b"=rx-bits-per-second=1000",
                format!(".tag={tag}").as_bytes(),
            ],
        )
        .await;

        assert!(matches!(stream.next().await, Some(ApiReply::Record(_))));

        stream.cancel().await.unwrap();

        let cancel = read_sentence(&mut server).await.unwrap().unwrap();
        assert_eq!(cancel[0], b"/cancel");
        assert_eq!(cancel[1], format!("=tag={tag}").into_bytes());
        assert_eq!(session.pending_commands(), 0);
    }

    #[tokio::test]
    async fn fatal_error_fails_every_pending_command() {
        let (session, mut server) = session_with_mock().await;
        let mut first = session
            .execute([b"/interface/print".to_vec()])
            .await
            .unwrap();
        let mut second = session
            .execute([b"/ip/route/print".to_vec()])
            .await
            .unwrap();

        read_sentence(&mut server).await.unwrap().unwrap();
        let sentence = read_sentence(&mut server).await.unwrap().unwrap();
        let tag = tag_of(&sentence);

        reply(
            &mut server,
            &[
                b"!fatal",
                b"=message=connection lost",
                format!(".tag={tag}").as_bytes(),
            ],
        )
        .await;

        assert!(matches!(
            first.next().await,
            Some(ApiReply::Error(ProtocolError::Fatal { .. }))
        ));
        assert!(matches!(
            second.next().await,
            Some(ApiReply::Error(ProtocolError::Fatal { .. }))
        ));
    }

    #[tokio::test]
    async fn done_ret_is_captured_for_add_commands() {
        let (session, mut server) = session_with_mock().await;
        let mut stream = session
            .execute([b"/ip/address/add".to_vec()])
            .await
            .unwrap();
        let sentence = read_sentence(&mut server).await.unwrap().unwrap();
        let tag = tag_of(&sentence);

        reply(
            &mut server,
            &[b"!done", b"=ret=*1", format!(".tag={tag}").as_bytes()],
        )
        .await;

        match stream.next().await {
            Some(ApiReply::Done { ret, .. }) => assert_eq!(ret.as_deref(), Some("*1")),
            other => panic!("expected done with ret, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn legacy_md5_challenge_is_answered() {
        let (client, mut server) = tokio::io::duplex(8192);

        let server_task = tokio::spawn(async move {
            let sentence = read_sentence(&mut server).await.unwrap().unwrap();
            assert_eq!(sentence[0], b"/login");
            write_sentence(
                &mut server,
                &[
                    b"!done".to_vec(),
                    b"=ret=00112233445566778899aabbccddeeff".to_vec(),
                ],
            )
            .await
            .unwrap();

            let response = read_sentence(&mut server).await.unwrap().unwrap();
            assert_eq!(response[0], b"/login");
            assert!(response[2].starts_with(b"=response=00"));
            write_sentence(&mut server, &[b"!done".to_vec()])
                .await
                .unwrap();
        });

        let session = RouterOsSession::start(Box::new(client), Credentials::new("admin", "secret"))
            .await
            .unwrap();
        server_task.await.unwrap();
        assert_eq!(session.pending_commands(), 0);
    }

    #[tokio::test]
    async fn dropping_session_closes_pending_streams() {
        let (session, _server) = session_with_mock().await;
        let mut stream = session
            .execute([b"/interface/monitor-traffic".to_vec()])
            .await
            .unwrap();

        drop(session);

        assert!(matches!(
            stream.next().await,
            Some(ApiReply::Error(ProtocolError::Closed))
        ));
    }
}
