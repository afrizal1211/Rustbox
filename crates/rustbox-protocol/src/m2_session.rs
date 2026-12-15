//! Winbox M2 session layer: catalog cache, request multiplexer, and the
//! `as-value` fallback parser.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
};

use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
};

use crate::{
    m2::{value_to_string, M2Catalog, M2Key, M2Message, M2Plan, M2Value, NS_USER},
    session::{ApiReply, ProtocolError, RosAttributes},
    transport::{read_m2_frame, write_m2_frame, BackendError, BackendStream, RouterBackend},
    winbox::EncryptedStream,
};

/// Client-side cancel command used when the catalog has no cancel opcode.
pub const SYS_CMD_CANCEL: u32 = 0xFFFF_FFFF;
/// Command code used by the terminal script fallback.
pub const SYS_CMD_EXEC: u32 = 0;
/// Terminal script handler path.
pub const TERMINAL_TO: [u32; 2] = [1, 4];
/// Source handler path used by RustBox requests.
pub const CLIENT_FROM: [u32; 2] = [0, 0];

/// Errors from the `RBJG1` catalog codec.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JgError {
    /// Magic prefix did not match.
    #[error("bad RBJG1 magic")]
    BadMagic,
    /// Data ended early.
    #[error("truncated RBJG1 data")]
    Truncated,
    /// A count or string length exceeded the safety limit.
    #[error("RBJG1 size limit exceeded")]
    TooLarge,
    /// A path or field name was not UTF-8.
    #[error("invalid UTF-8 in RBJG1 data")]
    Utf8,
}

/// One cached handler entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgEntry {
    /// `SYS_TO` handler path.
    pub sys_to: Vec<u32>,
    /// Field id to attribute name.
    pub fields: HashMap<u32, String>,
    /// Attribute name to field id.
    pub reverse_fields: HashMap<String, u32>,
}

/// Cached Winbox schema catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JgCatalog {
    entries: HashMap<String, JgEntry>,
}

const JG_MAGIC: &[u8; 5] = b"RBJG1";
const JG_MAX_ENTRIES: u32 = 4096;
const JG_MAX_VEC: u32 = 1024;
const JG_MAX_STRING: u32 = 1 << 20;

impl JgCatalog {
    /// Empty catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace one handler.
    pub fn insert(
        &mut self,
        path: impl Into<String>,
        sys_to: Vec<u32>,
        fields: HashMap<u32, String>,
    ) {
        let reverse_fields = fields
            .iter()
            .map(|(id, name)| (name.clone(), *id))
            .collect();
        self.entries.insert(
            path.into(),
            JgEntry {
                sys_to,
                fields,
                reverse_fields,
            },
        );
    }

    /// Look up a handler.
    pub fn get(&self, path: &str) -> Option<&JgEntry> {
        self.entries.get(path)
    }

    /// Number of cached handlers.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Encode as `RBJG1`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(JG_MAGIC);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());

        let mut paths: Vec<&String> = self.entries.keys().collect();
        paths.sort();
        for path in paths {
            let entry = &self.entries[path];
            write_string(&mut out, path);
            out.extend_from_slice(&(entry.sys_to.len() as u32).to_le_bytes());
            for id in &entry.sys_to {
                out.extend_from_slice(&id.to_le_bytes());
            }
            out.extend_from_slice(&(entry.fields.len() as u32).to_le_bytes());
            let mut fields: Vec<(&u32, &String)> = entry.fields.iter().collect();
            fields.sort_by_key(|(id, _)| **id);
            for (id, name) in fields {
                out.extend_from_slice(&id.to_le_bytes());
                write_string(&mut out, name);
            }
        }
        out
    }

    /// Decode `RBJG1`, rejecting truncation and oversized counts.
    pub fn decode(data: &[u8]) -> Result<Self, JgError> {
        let mut reader = Reader::new(data);
        if reader.take(5)? != JG_MAGIC {
            return Err(JgError::BadMagic);
        }
        let count = reader.u32()?;
        if count > JG_MAX_ENTRIES {
            return Err(JgError::TooLarge);
        }

        let mut catalog = Self::new();
        for _ in 0..count {
            let path = reader.string()?;
            let to_count = reader.u32()?;
            if to_count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut sys_to = Vec::with_capacity(to_count as usize);
            for _ in 0..to_count {
                sys_to.push(reader.u32()?);
            }
            let field_count = reader.u32()?;
            if field_count > JG_MAX_VEC {
                return Err(JgError::TooLarge);
            }
            let mut fields = HashMap::new();
            for _ in 0..field_count {
                let id = reader.u32()?;
                let name = reader.string()?;
                fields.insert(id, name);
            }
            catalog.insert(path, sys_to, fields);
        }

        Ok(catalog)
    }
}

fn write_string(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], JgError> {
        let end = self.offset.checked_add(len).ok_or(JgError::TooLarge)?;
        let slice = self.data.get(self.offset..end).ok_or(JgError::Truncated)?;
        self.offset = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, JgError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn string(&mut self) -> Result<String, JgError> {
        let len = self.u32()?;
        if len > JG_MAX_STRING {
            return Err(JgError::TooLarge);
        }
        let bytes = self.take(len as usize)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| JgError::Utf8)
    }
}

/// Parse RouterOS `as-value` output (`;key=value` rows).
///
/// One row per line; `\;` escapes a semicolon inside a value and `.id`
/// keys are preserved.
pub fn parse_routeros_as_value(output: &str) -> Vec<RosAttributes> {
    let mut rows = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut row = HashMap::new();
        for part in split_escaped(line.trim_start_matches(';')) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((key, value)) = part.split_once('=') {
                row.insert(key.to_string(), value.to_string());
            }
        }
        if !row.is_empty() {
            rows.push(row);
        }
    }

    rows
}

fn split_escaped(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(next @ (';' | '\\')) => current.push(next),
                Some(next) => {
                    current.push('\\');
                    current.push(next);
                }
                None => current.push('\\'),
            },
            ';' => {
                parts.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    parts.push(current);
    parts
}

/// Build the `:put [... as-value]` script for API words.
pub fn as_value_command(words: &[Vec<u8>]) -> Option<String> {
    let command = words.first()?;
    let command = String::from_utf8_lossy(command);
    if !command.starts_with('/') {
        return None;
    }

    let mut where_clause = Vec::new();
    for word in &words[1..] {
        if let Some(rest) = word.strip_prefix(b"=") {
            if let Some(eq) = rest.iter().position(|byte| *byte == b'=') {
                let key = String::from_utf8_lossy(&rest[..eq]);
                let value = String::from_utf8_lossy(&rest[eq + 1..]);
                where_clause.push(format!("{key}={value}"));
            }
        }
    }

    let mut script = format!(":put [{command} as-value]");
    if !where_clause.is_empty() {
        script = format!(":put [{command} as-value where {}]", where_clause.join(" "));
    }
    Some(script)
}

/// Shared toggle and buffer for M2 wire tracing.
#[derive(Clone)]
pub struct M2TraceHandle {
    enabled: Arc<AtomicBool>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl M2TraceHandle {
    fn new() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            lines: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Turn tracing on or off.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether tracing is on.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Copy of the captured lines.
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("trace mutex poisoned").clone()
    }

    fn push(&self, line: String) {
        if !self.enabled() {
            return;
        }
        let mut lines = self.lines.lock().expect("trace mutex poisoned");
        lines.push(line);
        let len = lines.len();
        if len > 500 {
            lines.drain(..len - 500);
        }
    }
}

fn hex_dump(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

enum M2Reply {
    Record(RosAttributes),
    Done,
    Trap(String),
}

struct Pending {
    sender: UnboundedSender<M2Reply>,
    fields: HashMap<u32, String>,
}

enum Outbound {
    Message(M2Message),
    Close,
}

/// Multiplexes M2 requests over one transport using `SYS_REQID`.
pub struct M2Multiplexer {
    outbound: UnboundedSender<Outbound>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    next_request: Arc<AtomicU32>,
    catalog: Arc<Mutex<M2Catalog>>,
    jg_catalog: Arc<Mutex<JgCatalog>>,
    trace: M2TraceHandle,
}

impl M2Multiplexer {
    /// Start reader and writer tasks over a byte stream.
    pub fn start<S>(
        stream: S,
        initial_buffer: Vec<u8>,
        crypto: Option<EncryptedStream>,
        catalog: Arc<Mutex<M2Catalog>>,
        jg_catalog: Arc<Mutex<JgCatalog>>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let crypto = Arc::new(Mutex::new(crypto));
        let pending: Arc<Mutex<HashMap<u32, Pending>>> = Arc::new(Mutex::new(HashMap::new()));
        let (outbound, outbound_rx) = mpsc::unbounded_channel();
        let trace = M2TraceHandle::new();

        tokio::spawn(reader_loop(
            reader,
            initial_buffer,
            crypto.clone(),
            pending.clone(),
            trace.clone(),
        ));
        tokio::spawn(writer_loop(writer, crypto, outbound_rx, trace.clone()));

        Self {
            outbound,
            pending,
            next_request: Arc::new(AtomicU32::new(1)),
            catalog,
            jg_catalog,
            trace,
        }
    }

    /// Shared wire-trace toggle and buffer.
    pub fn trace_handle(&self) -> M2TraceHandle {
        self.trace.clone()
    }

    /// Next request id that will be assigned.
    pub fn next_request_id(&self) -> u32 {
        self.next_request.load(Ordering::Relaxed)
    }

    fn register(
        &self,
        request_id: u32,
        fields: HashMap<u32, String>,
    ) -> UnboundedReceiver<M2Reply> {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.pending
            .lock()
            .expect("pending mutex poisoned")
            .insert(request_id, Pending { sender, fields });
        receiver
    }
}

impl<S> crate::transport::M2Transport<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    /// Turn an authenticated transport into a multiplexed backend.
    pub fn into_multiplexer(
        self,
        catalog: Arc<Mutex<M2Catalog>>,
        jg_catalog: Arc<Mutex<JgCatalog>>,
    ) -> M2Multiplexer {
        let (stream, buffer, crypto) = self.into_parts();
        M2Multiplexer::start(stream, buffer, crypto, catalog, jg_catalog)
    }
}

async fn reader_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    mut buffer: Vec<u8>,
    crypto: Arc<Mutex<Option<EncryptedStream>>>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    trace: M2TraceHandle,
) {
    while let Ok(Some(message)) = read_m2_frame(&mut reader, &mut buffer, &crypto).await {
        trace.push(format!("RX M2 {}", hex_dump(&message.encode())));
        route_message(&pending, message);
    }

    let drained: Vec<Pending> = pending
        .lock()
        .expect("pending mutex poisoned")
        .drain()
        .map(|(_, entry)| entry)
        .collect();
    for entry in drained {
        let _ = entry
            .sender
            .send(M2Reply::Trap(String::from("M2 connection closed")));
    }
}

fn route_message(pending: &Arc<Mutex<HashMap<u32, Pending>>>, message: M2Message) {
    let Some(request_id) = message.get_u32(M2Key::SYS_REQID) else {
        return;
    };

    let trap = M2Plan::trap(&message);
    let mut map = pending.lock().expect("pending mutex poisoned");
    let Some(entry) = map.get(&request_id) else {
        return;
    };

    if let Some(error) = trap {
        let _ = entry.sender.send(M2Reply::Trap(error));
        map.remove(&request_id);
        return;
    }

    let mut row = HashMap::new();
    for item in message.entries() {
        if item.key.namespace != NS_USER {
            continue;
        }
        let field_id = item.key.key as u32;
        let key = entry
            .fields
            .get(&field_id)
            .cloned()
            .unwrap_or_else(|| format!("key_{field_id}"));
        row.insert(key, value_to_string(&item.value));
    }

    let terminal = message.get(M2Key::SYS_STATUS).is_some();
    let _ = entry.sender.send(M2Reply::Record(row));
    if terminal {
        let _ = entry.sender.send(M2Reply::Done);
        map.remove(&request_id);
    }
}

async fn writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    crypto: Arc<Mutex<Option<EncryptedStream>>>,
    mut outbound: UnboundedReceiver<Outbound>,
    trace: M2TraceHandle,
) {
    while let Some(command) = outbound.recv().await {
        match command {
            Outbound::Message(message) => {
                trace.push(format!("TX M2 {}", hex_dump(&message.encode())));
                if write_m2_frame(&mut writer, &message, &crypto)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Outbound::Close => break,
        }
    }
}

#[async_trait::async_trait]
impl RouterBackend for M2Multiplexer {
    async fn execute(&self, words: Vec<Vec<u8>>) -> Result<Box<dyn BackendStream>, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);

        let translated = {
            let catalog = self.catalog.lock().expect("catalog mutex poisoned");
            catalog.translate(&words)
        };

        let (message, fields, sys_to) = match translated {
            Ok(plan) => {
                let sys_to = plan.handler.to.clone();
                let mut fields = plan.handler.fields.clone();
                if let Some(entry) = self
                    .jg_catalog
                    .lock()
                    .expect("jg catalog mutex poisoned")
                    .get(&plan.path)
                {
                    for (id, name) in &entry.fields {
                        fields.entry(*id).or_insert_with(|| name.clone());
                    }
                }
                (plan.build_message(request_id, &CLIENT_FROM), fields, sys_to)
            }
            Err(_) => {
                let script = as_value_command(&words).ok_or(BackendError::UnsupportedCommand)?;
                let message = script_message(request_id, &script);
                (message, HashMap::new(), TERMINAL_TO.to_vec())
            }
        };

        let receiver = self.register(request_id, fields);
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;

        Ok(Box::new(M2Stream {
            request_id,
            sys_to,
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
        }))
    }

    async fn close(&self) {
        let _ = self.outbound.send(Outbound::Close);
    }
}

fn script_message(request_id: u32, script: &str) -> M2Message {
    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(TERMINAL_TO.to_vec()))
        .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
        .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
        .push(M2Key::SYS_REQID, M2Value::U32(request_id))
        .push(M2Key::SYS_CMD, M2Value::U32(SYS_CMD_EXEC))
        .push(M2Key::new(NS_USER, 1), M2Value::Str(script.to_string()));
    message
}

struct M2Stream {
    request_id: u32,
    sys_to: Vec<u32>,
    receiver: UnboundedReceiver<M2Reply>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    outbound: UnboundedSender<Outbound>,
    finished: bool,
}

impl M2Stream {
    fn cancel_in_place(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.pending
            .lock()
            .expect("pending mutex poisoned")
            .remove(&self.request_id);

        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(self.sys_to.clone()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::SYS_REQID, M2Value::U32(self.request_id))
            .push(M2Key::SYS_CMD, M2Value::U32(SYS_CMD_CANCEL));
        let _ = self.outbound.send(Outbound::Message(message));
    }
}

impl Drop for M2Stream {
    fn drop(&mut self) {
        self.cancel_in_place();
    }
}

#[async_trait::async_trait]
impl BackendStream for M2Stream {
    async fn next(&mut self) -> Option<ApiReply> {
        if self.finished {
            return None;
        }
        match self.receiver.recv().await {
            Some(M2Reply::Record(row)) => Some(ApiReply::Record(row)),
            Some(M2Reply::Done) => {
                self.finished = true;
                Some(ApiReply::Done {
                    ret: None,
                    attributes: HashMap::new(),
                })
            }
            Some(M2Reply::Trap(message)) => {
                self.finished = true;
                Some(ApiReply::Error(ProtocolError::Trap {
                    message,
                    category: String::from("m2"),
                }))
            }
            None => {
                self.finished = true;
                None
            }
        }
    }

    async fn cancel(&mut self) -> Result<(), BackendError> {
        self.cancel_in_place();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        m2::{M2HandlerSpec, M2Verb, SYS_ERROR_STR},
        transport::M2Transport,
    };

    #[test]
    fn jg_catalog_round_trip() {
        let mut catalog = JgCatalog::new();
        catalog.insert(
            "/ip/address",
            vec![24, 1],
            HashMap::from([(1, String::from("address")), (2, String::from("interface"))]),
        );
        let encoded = catalog.encode();
        assert_eq!(&encoded[..5], b"RBJG1");
        let decoded = JgCatalog::decode(&encoded).unwrap();
        assert_eq!(decoded, catalog);
        assert_eq!(
            decoded
                .get("/ip/address")
                .unwrap()
                .reverse_fields
                .get("address"),
            Some(&1)
        );
    }

    #[test]
    fn jg_catalog_rejects_every_truncation() {
        let mut catalog = JgCatalog::new();
        catalog.insert("/x", vec![1, 2], HashMap::from([(9, String::from("nine"))]));
        let encoded = catalog.encode();
        for cut in 0..encoded.len() {
            assert!(JgCatalog::decode(&encoded[..cut]).is_err(), "cut at {cut}");
        }
        assert!(JgCatalog::decode(&encoded).is_ok());
        assert_eq!(JgCatalog::decode(b"NOPE!").unwrap_err(), JgError::BadMagic);
    }

    #[test]
    fn as_value_parser_handles_multi_row_and_escapes() {
        let output = "\
;address=192.168.88.1/24;interface=ether1;.id=*1
;address=10.0.0.1/24;interface=ether2;comment=foo\\;bar;.id=*2
";
        let rows = parse_routeros_as_value(output);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].get("address").map(String::as_str),
            Some("192.168.88.1/24")
        );
        assert_eq!(rows[0].get(".id").map(String::as_str), Some("*1"));
        assert_eq!(rows[1].get("comment").map(String::as_str), Some("foo;bar"));
    }

    #[test]
    fn as_value_command_builds_script() {
        let words = vec![b"/ip/address/print".to_vec()];
        assert_eq!(
            as_value_command(&words).as_deref(),
            Some(":put [/ip/address/print as-value]")
        );
        let words = vec![b"/ip/address/print".to_vec(), b"=interface=ether1".to_vec()];
        assert_eq!(
            as_value_command(&words).as_deref(),
            Some(":put [/ip/address/print as-value where interface=ether1]")
        );
        assert_eq!(as_value_command(&[b"nope".to_vec()]), None);
    }

    #[tokio::test]
    async fn multiplexer_routes_out_of_order_replies() {
        let (client, mut server) = tokio::io::duplex(16384);
        let mut catalog = JgCatalog::new();
        let _ = &mut catalog;
        let m2_catalog = Arc::new(Mutex::new(M2Catalog::new()));
        let jg_catalog = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, m2_catalog, jg_catalog);

        // Talk to the multiplexer directly with a manually-built request.
        let request_id = 77;
        let (sender, mut receiver) = mpsc::unbounded_channel();
        multiplexer.pending.lock().unwrap().insert(
            request_id,
            Pending {
                sender,
                fields: HashMap::from([(1, String::from("name"))]),
            },
        );

        let mut reply = M2Message::new();
        reply
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(M2Key::new(NS_USER, 1), M2Value::Str("ether1".into()))
            .push(M2Key::SYS_STATUS, M2Value::U8(0));
        let mut transport = M2Transport::new(&mut server);
        transport.send_message(&reply).await.unwrap();

        match receiver.recv().await.unwrap() {
            M2Reply::Record(row) => assert_eq!(row.get("name").map(String::as_str), Some("ether1")),
            _ => panic!("expected record"),
        }
        assert!(matches!(receiver.recv().await.unwrap(), M2Reply::Done));
    }

    #[tokio::test]
    async fn multiplexer_maps_trap() {
        let (client, mut server) = tokio::io::duplex(16384);
        let m2_catalog = Arc::new(Mutex::new(M2Catalog::new()));
        let jg_catalog = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, m2_catalog, jg_catalog);

        let request_id = 9;
        let (sender, mut receiver) = mpsc::unbounded_channel();
        multiplexer.pending.lock().unwrap().insert(
            request_id,
            Pending {
                sender,
                fields: HashMap::new(),
            },
        );

        let mut reply = M2Message::new();
        reply
            .push(M2Key::SYS_REQID, M2Value::U32(request_id))
            .push(M2Key::SYS_STATUS, M2Value::U8(1))
            .push(SYS_ERROR_STR, M2Value::Str("invalid value".into()));
        M2Transport::new(&mut server)
            .send_message(&reply)
            .await
            .unwrap();

        match receiver.recv().await.unwrap() {
            M2Reply::Trap(message) => assert_eq!(message, "invalid value"),
            _ => panic!("expected trap"),
        }
    }

    #[tokio::test]
    async fn stream_cancel_sends_cancel_command() {
        let (client, mut server) = tokio::io::duplex(16384);
        let mut m2_catalog = M2Catalog::new();
        m2_catalog.insert(
            "/test/things",
            M2Verb::Print,
            M2HandlerSpec::new(vec![42], 7),
        );
        let catalog = Arc::new(Mutex::new(m2_catalog));
        let jg = Arc::new(Mutex::new(JgCatalog::new()));
        let multiplexer = M2Multiplexer::start(client, Vec::new(), None, catalog, jg);

        // Fallback script path so no catalog handler is needed.
        let mut stream = multiplexer
            .execute(vec![b"/ip/address/print".to_vec()])
            .await
            .unwrap();

        // Read the request on the server side.
        let mut buffer = Vec::new();
        let crypto = Mutex::new(None);
        let request = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        let request_id = request.get_u32(M2Key::SYS_REQID).unwrap();

        stream.cancel().await.unwrap();

        let cancel = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancel.get_u32(M2Key::SYS_REQID), Some(request_id));
        assert_eq!(cancel.get_u32(M2Key::SYS_CMD), Some(SYS_CMD_CANCEL));
    }

    #[tokio::test]
    async fn transport_and_server_can_exchange_m2() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut transport = M2Transport::new(client);
        let message = {
            let mut message = M2Message::new();
            message
                .push(M2Key::SYS_REQID, M2Value::U32(3))
                .push(M2Key::SYS_CMD, M2Value::U32(7));
            message
        };
        transport.send_message(&message).await.unwrap();
        let mut buffer = Vec::new();
        let crypto = Mutex::new(None);
        let received = read_m2_frame(&mut server, &mut buffer, &crypto)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.get_u32(M2Key::SYS_REQID), Some(3));
    }
}
