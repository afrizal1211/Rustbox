//! Unified router transport abstraction and Winbox M2 framing transport.

use async_trait::async_trait;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    m2::{decode_chunks_with_used, encode_chunks, M2Error, M2Message, TAG_ENCRYPTED, TAG_PLAIN},
    session::{ApiReply, ApiStream, RouterOsSession, SessionError},
    winbox::{EcSrp5, EncryptedStream, StreamKeys, WinboxError},
};

/// Errors from a router backend.
#[derive(Debug, Error)]
pub enum BackendError {
    /// RouterOS API error.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// M2 framing error.
    #[error(transparent)]
    M2(#[from] M2Error),
    /// Socket I/O error.
    #[error("backend I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The backend is closed.
    #[error("backend closed")]
    Closed,
    /// Winbox authentication or encryption failed.
    #[error(transparent)]
    Winbox(#[from] WinboxError),
    /// Command has no M2 handler and no script fallback.
    #[error("unsupported RouterOS command for this backend")]
    UnsupportedCommand,
    /// mepty terminal did not answer in time.
    #[error("mepty terminal timed out")]
    TerminalTimeout,
    /// mepty output exceeded the safety limit.
    #[error("mepty terminal output exceeded 4 MiB")]
    TerminalOutputTooLarge,
    /// A JG read failed after some pages were decoded.
    #[error("partial JG read after {pages} page(s), {records} record(s): {reason}")]
    JgReadPartial {
        /// Pages received.
        pages: usize,
        /// Records decoded before the failure.
        records: usize,
        /// Underlying reason.
        reason: String,
    },
}

/// Reply stream produced by a backend.
#[async_trait]
pub trait BackendStream: Send {
    /// Next reply.
    async fn next(&mut self) -> Option<ApiReply>;
    /// Cancel the command.
    async fn cancel(&mut self) -> Result<(), BackendError>;
}

/// A router connection backend (RouterOS API today, Winbox M2 transport below).
#[async_trait]
pub trait RouterBackend: Send + Sync {
    /// Run one command.
    async fn execute(&self, words: Vec<Vec<u8>>) -> Result<Box<dyn BackendStream>, BackendError>;
    /// Close the backend.
    async fn close(&self);
    /// RouterOS generation detected during session init.
    fn router_version(&self) -> crate::version::RouterVersion {
        crate::version::RouterVersion::Unknown
    }
    /// Native typed domain listing (JG-catalog resolved, read-only).
    /// Transports without a JG engine return `UnsupportedCommand`.
    async fn list_domain_records(
        &self,
        _path: &str,
        _max_records: usize,
    ) -> Result<crate::domain::DomainResult<crate::domain::DomainRecord>, BackendError> {
        Err(BackendError::UnsupportedCommand)
    }
    /// Whether this backend executes the native JG domain engine
    /// (Winbox/M2). API-only sessions return false and keep the
    /// word-query path; a domain `UnsupportedCommand` on a capable
    /// backend is a real catalog gap, not a transport fallback cue.
    fn supports_domain_engine(&self) -> bool {
        false
    }
    /// Typed interface listing through the domain engine.
    async fn list_interfaces_domain(
        &self,
    ) -> Result<crate::domain::DomainResult<crate::domain::InterfaceRecord>, BackendError> {
        Err(BackendError::UnsupportedCommand)
    }
}

#[async_trait]
impl RouterBackend for RouterOsSession {
    async fn execute(&self, words: Vec<Vec<u8>>) -> Result<Box<dyn BackendStream>, BackendError> {
        let stream = RouterOsSession::execute(self, words).await?;
        Ok(Box::new(stream))
    }

    async fn close(&self) {
        RouterOsSession::close(self);
    }

    fn router_version(&self) -> crate::version::RouterVersion {
        RouterOsSession::router_version(self)
    }
}

#[async_trait]
impl BackendStream for ApiStream {
    async fn next(&mut self) -> Option<ApiReply> {
        ApiStream::next(self).await
    }

    async fn cancel(&mut self) -> Result<(), BackendError> {
        self.cancel_in_place().await?;
        Ok(())
    }
}

/// Chunked M2 transport over any async byte stream.
pub struct M2Transport<S> {
    stream: S,
    buffer: Vec<u8>,
    crypto: std::sync::Mutex<Option<EncryptedStream>>,
    auth_password: Option<secrecy::SecretString>,
}

impl M2Transport<TcpStream> {
    /// Connect to a Winbox service (TCP 8291).
    pub async fn connect(address: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(Self::new(stream))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> M2Transport<S> {
    /// Wrap a byte stream.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            crypto: std::sync::Mutex::new(None),
            auth_password: None,
        }
    }

    /// Enable encrypted framing after a successful EC-SRP5 handshake.
    pub fn enable_encryption(&mut self, keys: StreamKeys) {
        *self.crypto.lock().expect("crypto mutex poisoned") = Some(EncryptedStream::new(keys));
    }

    /// True when frames are encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.crypto.lock().expect("crypto mutex poisoned").is_some()
    }

    /// Consume the transport into `(stream, leftover buffer, crypto)` for
    /// handing the connection to [`crate::m2_session::M2Multiplexer`].
    pub(crate) fn into_parts(
        self,
    ) -> (
        S,
        Vec<u8>,
        Option<EncryptedStream>,
        Option<secrecy::SecretString>,
    ) {
        (
            self.stream,
            self.buffer,
            self.crypto.into_inner().expect("crypto mutex poisoned"),
            self.auth_password,
        )
    }

    /// Run the EC-SRP5 login exchange and install the derived encryption keys.
    pub async fn login(&mut self, username: &str, password: &str) -> Result<(), BackendError> {
        self.auth_password = Some(secrecy::SecretString::new(
            password.to_string().into_boxed_str(),
        ));
        let mut client = EcSrp5::new(username, password);

        self.write_auth_chunk(&client.initial_payload()).await?;
        let challenge = self.read_auth_chunk().await?;
        let client_confirmation = client.process_challenge(&challenge)?;
        self.write_auth_chunk(&client_confirmation).await?;
        let server_confirmation = self.read_auth_chunk().await?;
        client.verify_server(&server_confirmation)?;

        self.enable_encryption(client.stream_keys()?);
        Ok(())
    }

    async fn write_auth_chunk(&mut self, payload: &[u8]) -> Result<(), BackendError> {
        let len =
            u8::try_from(payload.len()).map_err(|_| BackendError::M2(M2Error::LengthOverflow))?;
        let mut frame = Vec::with_capacity(payload.len() + 2);
        frame.push(len);
        frame.push(TAG_ENCRYPTED);
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Read one authentication chunk group: first tag `0x06`, continuation
    /// tag `0xFF` for full 255-byte chunks. Assembles multi-chunk payloads
    /// so a fragmented server reply cannot truncate the challenge or the
    /// server confirmation.
    async fn read_auth_chunk(&mut self) -> Result<Vec<u8>, BackendError> {
        const MAX_AUTH_PAYLOAD: usize = 1024;
        let mut payload = Vec::new();
        let mut first = true;
        loop {
            let mut header = [0u8; 2];
            self.stream.read_exact(&mut header).await?;
            let expected_tag = if first {
                TAG_ENCRYPTED
            } else {
                crate::m2::TAG_CONTINUATION
            };
            if header[1] != expected_tag {
                return Err(BackendError::Winbox(WinboxError::BadAuthTag(header[1])));
            }
            if payload.len() + header[0] as usize > MAX_AUTH_PAYLOAD {
                return Err(BackendError::M2(M2Error::LengthOverflow));
            }
            let mut part = vec![0u8; header[0] as usize];
            self.stream.read_exact(&mut part).await?;
            let last = header[0] < crate::m2::CHUNK_FULL;
            payload.extend_from_slice(&part);
            first = false;
            if last {
                return Ok(payload);
            }
        }
    }

    /// Send one M2 message, encrypting it when a session key is installed.
    pub async fn send_message(&mut self, message: &M2Message) -> Result<(), BackendError> {
        write_m2_frame(&mut self.stream, message, &self.crypto).await
    }

    /// Receive one M2 message, or `None` at EOF.
    pub async fn recv_message(&mut self) -> Result<Option<M2Message>, BackendError> {
        read_m2_frame(&mut self.stream, &mut self.buffer, &self.crypto).await
    }
}

/// Write one M2 frame, encrypting when a session key is installed.
pub(crate) async fn write_m2_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &M2Message,
    crypto: &std::sync::Mutex<Option<EncryptedStream>>,
) -> Result<(), BackendError> {
    let body = message.encode();
    let (tag, payload) = {
        let mut guard = crypto.lock().expect("crypto mutex poisoned");
        if let Some(crypto) = guard.as_mut() {
            (TAG_ENCRYPTED, crypto.encrypt(&body))
        } else {
            let len =
                u16::try_from(body.len()).map_err(|_| BackendError::M2(M2Error::LengthOverflow))?;
            let mut assembled = Vec::with_capacity(body.len() + 2);
            assembled.extend_from_slice(&len.to_be_bytes());
            assembled.extend_from_slice(&body);
            (TAG_PLAIN, assembled)
        }
    };

    let chunks = encode_chunks(tag, &payload);
    writer.write_all(&chunks).await?;
    writer.flush().await?;
    Ok(())
}

/// Maximum bytes buffered while awaiting one complete M2 frame.
/// Encrypted frames carry a u16 ciphertext length, so a single frame
/// cannot legitimately approach this bound.
pub const MAX_FRAME_BUFFER: usize = 1024 * 1024;

/// Read one M2 frame, decrypting when a session key is installed.
pub(crate) async fn read_m2_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    crypto: &std::sync::Mutex<Option<EncryptedStream>>,
) -> Result<Option<M2Message>, BackendError> {
    loop {
        if let Some((tag, payload, used)) = decode_chunks_with_used(buffer)? {
            buffer.drain(..used);
            if tag == TAG_ENCRYPTED {
                let plaintext = {
                    let mut guard = crypto.lock().expect("crypto mutex poisoned");
                    let crypto = guard.as_mut().ok_or(BackendError::Closed)?;
                    crypto.decrypt(&payload)?
                };
                return Ok(Some(M2Message::decode(&plaintext)?));
            }
            if payload.len() < 2 {
                return Err(BackendError::M2(M2Error::Truncated {
                    offset: 0,
                    needed: 2,
                    available: payload.len(),
                }));
            }
            let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            let body = &payload[2..];
            if body.len() < len {
                return Err(BackendError::M2(M2Error::Truncated {
                    offset: 2,
                    needed: len,
                    available: body.len(),
                }));
            }
            return Ok(Some(M2Message::decode(&body[..len])?));
        }

        let mut chunk = [0u8; 4096];
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        if buffer.len() + read > MAX_FRAME_BUFFER {
            return Err(BackendError::M2(M2Error::LengthOverflow));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m2::{M2Key, M2Value};

    fn sample_message() -> M2Message {
        let mut message = M2Message::new();
        message.push(M2Key::SYS_CMD, M2Value::U32(7));
        message.push(M2Key::SYS_TO, M2Value::U32Array(vec![13, 4]));
        message.push(M2Key::new(0x00, 1), M2Value::Str("admin".into()));
        message
    }

    #[tokio::test]
    async fn m2_message_round_trips_over_stream() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut transport = M2Transport::new(client);
        let message = sample_message();
        let expected = message.clone();

        let writer = tokio::spawn(async move {
            transport.send_message(&message).await.unwrap();
        });
        writer.await.unwrap();

        // Server side: read chunks, strip the u16 length, decode M2.
        let mut buffer = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = server.read(&mut chunk).await.unwrap();
            buffer.extend_from_slice(&chunk[..read]);
            if let Some((tag, payload, _)) = decode_chunks_with_used(&buffer).unwrap() {
                assert_eq!(tag, TAG_PLAIN);
                let len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let decoded = M2Message::decode(&payload[2..2 + len]).unwrap();
                assert_eq!(decoded, expected);
                break;
            }
        }
    }

    #[tokio::test]
    async fn recv_message_reassembles_split_chunks() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut transport = M2Transport::new(client);
        let message = sample_message();
        let body = message.encode();
        let mut assembled = Vec::new();
        assembled.extend_from_slice(&(body.len() as u16).to_be_bytes());
        assembled.extend_from_slice(&body);
        let chunks = encode_chunks(TAG_PLAIN, &assembled);

        let writer = tokio::spawn(async move {
            for piece in chunks.chunks(3) {
                server.write_all(piece).await.unwrap();
                server.flush().await.unwrap();
            }
        });

        let received = transport.recv_message().await.unwrap().unwrap();
        assert_eq!(received, message);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn auth_chunk_reassembles_continuation_and_partial_reads() {
        use tokio::io::AsyncWriteExt;

        let (client, mut server) = tokio::io::duplex(8192);
        let mut transport = M2Transport::new(client);
        // 300-byte payload delivered as 255-byte first chunk (tag 0x06)
        // plus a 45-byte continuation (tag 0xFF), in tiny writes.
        let payload: Vec<u8> = (0..300).map(|value| (value % 251) as u8).collect();
        let mut wire = vec![0xFFu8, TAG_ENCRYPTED];
        wire.extend_from_slice(&payload[..255]);
        wire.push(45);
        wire.push(crate::m2::TAG_CONTINUATION);
        wire.extend_from_slice(&payload[255..]);

        let writer = tokio::spawn(async move {
            for piece in wire.chunks(7) {
                server.write_all(piece).await.unwrap();
                server.flush().await.unwrap();
            }
        });
        let read = transport.read_auth_chunk().await.unwrap();
        assert_eq!(read, payload);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn auth_chunk_rejects_bad_continuation_tag() {
        use tokio::io::AsyncWriteExt;

        let (client, mut server) = tokio::io::duplex(8192);
        let mut transport = M2Transport::new(client);
        let mut wire = vec![0xFFu8, TAG_ENCRYPTED];
        wire.extend(std::iter::repeat_n(0xAAu8, 255));
        wire.extend([1u8, 0x42, 0xBB]);
        server.write_all(&wire).await.unwrap();
        server.flush().await.unwrap();
        assert!(transport.read_auth_chunk().await.is_err());
    }

    #[tokio::test]
    async fn eof_returns_none() {
        let (client, server) = tokio::io::duplex(64);
        drop(server);
        let mut transport = M2Transport::new(client);
        assert_eq!(transport.recv_message().await.unwrap(), None);
    }

    #[tokio::test]
    async fn encrypted_m2_round_trip_over_stream() {
        let (client, server) = tokio::io::duplex(8192);
        let mut sender = M2Transport::new(client);
        let mut receiver = M2Transport::new(server);

        let base = StreamKeys {
            send_aes: [1; 16],
            receive_aes: [2; 16],
            send_hmac: [3; 20],
            receive_hmac: [4; 20],
        };
        let peer = base.flipped();
        sender.enable_encryption(base);
        receiver.enable_encryption(peer);

        let message = sample_message();
        let expected = message.clone();
        sender.send_message(&message).await.unwrap();
        let received = receiver.recv_message().await.unwrap().unwrap();
        assert_eq!(received, expected);
    }
}
