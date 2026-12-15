//! Winbox M2 session layer: catalog cache, request multiplexer, and the
//! `as-value` fallback parser.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
};

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::Duration,
};

use crate::{
    m2::{value_to_string, M2Catalog, M2Key, M2Message, M2Plan, M2Value, M2Verb, NS_USER},
    session::{ApiReply, ProtocolError, RosAttributes, SessionError},
    transport::{read_m2_frame, write_m2_frame, BackendError, BackendStream, RouterBackend},
    version::RouterVersion,
    winbox::EncryptedStream,
};

/// Client-side cancel command used when the catalog has no cancel opcode.
pub const SYS_CMD_CANCEL: u32 = 0xFFFF_FFFF;
/// Command code used by the terminal script fallback.
pub const SYS_CMD_EXEC: u32 = 0;
/// Terminal script handler path.
pub const TERMINAL_TO: [u32; 2] = [1, 4];
/// mepty terminal handler.
pub const MEPTY_TO: [u32; 1] = [76];
/// mepty open/login command.
pub const MEPTY_LOGIN: u32 = 0x000A_0065;
/// mepty data/ACK command.
pub const MEPTY_DATA: u32 = 0x000A_0067;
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
                // RouterOS concatenates array elements: `.id=*1;...;.id=*2;...`.
                if key == ".id" && row.contains_key(".id") {
                    rows.push(std::mem::take(&mut row));
                }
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
///
/// Returns `None` for a non-command path or an attribute value containing
/// characters that cannot be safely quoted for the RouterOS CLI.
pub fn as_value_command(words: &[Vec<u8>]) -> Option<String> {
    let command = words.first()?;
    let command = String::from_utf8_lossy(command);
    if !command.starts_with('/')
        || !command
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.'))
    {
        return None;
    }

    let mut where_clause = Vec::new();
    for word in &words[1..] {
        let Some(rest) = word.strip_prefix(b"=") else {
            continue;
        };
        let Some(eq) = rest.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let key = String::from_utf8_lossy(&rest[..eq]).into_owned();
        if !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return None;
        }
        let value = String::from_utf8_lossy(&rest[eq + 1..]);
        where_clause.push(format!("{key}={}", ros_cli_literal(&value)?));
    }

    let mut script = format!(":put [{command} as-value]");
    if !where_clause.is_empty() {
        script = format!(":put [{command} as-value where {}]", where_clause.join(" "));
    }
    Some(script)
}

/// Quote a value for a RouterOS CLI expression.
///
/// Rejects newlines, NULs, brackets and semicolons, which cannot be made
/// inert reliably across RouterOS versions. Quotes, backslashes and dollar
/// signs are escaped.
fn ros_cli_literal(value: &str) -> Option<String> {
    if value
        .chars()
        .any(|ch| matches!(ch, '\n' | '\r' | '\0' | '[' | ']' | ';'))
    {
        return None;
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    Some(out)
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

/// Hex trace with password/terminal-data TLVs redacted.
fn trace_message(prefix: &str, message: &M2Message) -> String {
    let mut out = format!("{prefix} M2");
    for entry in message.entries() {
        let mut single = M2Message::new();
        single.push(entry.key, entry.value.clone());
        let encoded = single.encode();
        out.push(' ');
        out.push_str(&hex_dump(&encoded[2..6]));
        if entry.key == M2Key::new(NS_USER, 1) || entry.key == M2Key::new(NS_USER, 2) {
            let len = match &entry.value {
                M2Value::Str(value) => value.len(),
                M2Value::Raw(value) => value.len(),
                _ => 0,
            };
            out.push_str(&format!(" 21 <redacted {len} bytes>"));
        } else {
            out.push_str(&hex_dump(&encoded[6..]));
        }
    }
    out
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
    router_version: Arc<Mutex<RouterVersion>>,
    terminal: tokio::sync::Mutex<TerminalChannel>,
    terminal_exec: tokio::sync::Mutex<()>,
    auth_password: std::sync::Mutex<Option<SecretString>>,
}

struct TerminalChannel {
    session_id: Option<u8>,
    send_counter: u32,
    recv_counter: u32,
    receiver: Option<UnboundedReceiver<Vec<u8>>>,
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
        let (terminal_tx, terminal_rx) = mpsc::unbounded_channel();

        tokio::spawn(reader_loop(
            reader,
            initial_buffer,
            crypto.clone(),
            pending.clone(),
            trace.clone(),
            terminal_tx,
        ));
        tokio::spawn(writer_loop(writer, crypto, outbound_rx, trace.clone()));

        Self {
            outbound,
            pending,
            next_request: Arc::new(AtomicU32::new(1)),
            catalog,
            jg_catalog,
            trace,
            router_version: Arc::new(Mutex::new(RouterVersion::Unknown)),
            terminal: tokio::sync::Mutex::new(TerminalChannel {
                session_id: None,
                send_counter: 0,
                recv_counter: 0,
                receiver: Some(terminal_rx),
            }),
            terminal_exec: tokio::sync::Mutex::new(()),
            auth_password: std::sync::Mutex::new(None),
        }
    }

    /// Shared wire-trace toggle and buffer.
    pub fn trace_handle(&self) -> M2TraceHandle {
        self.trace.clone()
    }

    /// Send a raw M2 message (a request id is appended) and return its stream.
    pub async fn execute_raw(
        &self,
        mut message: M2Message,
    ) -> Result<Box<dyn BackendStream>, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let sys_to = match message.get(M2Key::SYS_TO) {
            Some(M2Value::U32Array(values)) => values.clone(),
            _ => Vec::new(),
        };
        message.push(M2Key::SYS_REQID, M2Value::U8(request_id as u8));
        let receiver = self.register(request_id, HashMap::new());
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
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        }))
    }

    /// Shared RouterOS version slot.
    pub fn version_handle(&self) -> Arc<Mutex<RouterVersion>> {
        self.router_version.clone()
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

    /// Retain the password for the mepty terminal login.
    pub fn set_auth_password(&self, password: SecretString) {
        *self.auth_password.lock().expect("password mutex poisoned") = Some(password);
    }

    async fn request_message(
        &self,
        message: M2Message,
        fields: HashMap<u32, String>,
    ) -> Result<M2Stream, BackendError> {
        let request_id = message
            .get_u32(M2Key::SYS_REQID)
            .ok_or(BackendError::Closed)?;
        let receiver = self.register(request_id, fields);
        self.outbound
            .send(Outbound::Message(message))
            .map_err(|_| BackendError::Closed)?;
        Ok(M2Stream {
            request_id,
            sys_to: Vec::new(),
            receiver,
            pending: self.pending.clone(),
            outbound: self.outbound.clone(),
            finished: false,
            cancel_on_drop: true,
            idle_complete: true,
            saw_record: false,
        })
    }

    async fn ensure_terminal(&self) -> Result<(), BackendError> {
        if self.terminal.lock().await.session_id.is_some() {
            return Ok(());
        }

        let password = self
            .auth_password
            .lock()
            .expect("password mutex poisoned")
            .clone()
            .ok_or(BackendError::Closed)?;
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);

        let mut inner = M2Message::new();
        inner.push(M2Key::new(NS_USER, 1), M2Value::U8(0));

        let mut message = M2Message::new();
        message
            .push(M2Key::SYS_TO, M2Value::U32Array(MEPTY_TO.to_vec()))
            .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
            .push(M2Key::SYS_REQUEST, M2Value::Bool(true))
            .push(M2Key::new(NS_USER, 5), M2Value::U32(512))
            .push(M2Key::new(NS_USER, 6), M2Value::U32(64))
            .push(M2Key::new(NS_USER, 8), M2Value::U8(0))
            .push(M2Key::SYS_REQID, M2Value::U8(request_id as u8))
            .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_LOGIN))
            .push(M2Key::new(NS_USER, 11), M2Value::Message(inner))
            .push(M2Key::new(NS_USER, 7), M2Value::Str(String::from("vt102")))
            .push(
                M2Key::new(NS_USER, 1),
                M2Value::Str(password.expose_secret().to_string()),
            );

        let mut stream = self.request_message(message, HashMap::new()).await?;
        let mut session_id = None;
        while let Some(reply) = stream.next().await {
            match reply {
                ApiReply::Record(row) => {
                    if let Some(id) = row.get("session_id").and_then(|id| id.parse::<u8>().ok()) {
                        session_id = Some(id);
                    }
                }
                ApiReply::Done { .. } => break,
                ApiReply::Error(err) => {
                    return Err(BackendError::Session(SessionError::Protocol(err)));
                }
            }
        }

        let session_id = session_id.ok_or(BackendError::Closed)?;
        self.terminal.lock().await.session_id = Some(session_id);
        Ok(())
    }

    /// Run one CLI command through mepty and return its raw terminal output.
    pub async fn terminal_exec(&self, command: &str) -> Result<String, BackendError> {
        let _exec = self.terminal_exec.lock().await;
        self.ensure_terminal().await?;

        let mut terminal = self.terminal.lock().await;
        let session_id = terminal.session_id.ok_or(BackendError::Closed)?;
        let counter = terminal.send_counter;
        let bytes = format!("{command}\n").into_bytes();
        terminal.send_counter = terminal.send_counter.wrapping_add(bytes.len() as u32);

        let data = mepty_data_message(session_id, counter, Some(bytes));
        let _ = self.outbound.send(Outbound::Message(data));

        let mut raw = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(BackendError::TerminalTimeout);
            }
            let receiver = terminal.receiver.as_mut().ok_or(BackendError::Closed)?;
            let chunk = tokio::time::timeout(remaining, receiver.recv())
                .await
                .map_err(|_| BackendError::TerminalTimeout)?
                .ok_or(BackendError::Closed)?;
            terminal.recv_counter = terminal.recv_counter.wrapping_add(chunk.len() as u32);

            let ack = mepty_data_message(session_id, terminal.recv_counter, None);
            let _ = self.outbound.send(Outbound::Message(ack));

            raw.push_str(&String::from_utf8_lossy(&chunk));
            if raw.len() > 4 * 1024 * 1024 {
                return Err(BackendError::TerminalOutputTooLarge);
            }
            if raw.contains("<<<RB_END>>>") {
                break;
            }
        }

        self.trace.push(format!(
            "terminal raw: {}",
            raw.replace('\n', "\\n").replace('\r', "\\r")
        ));
        Ok(extract_sentinel(&strip_ansi(&raw)))
    }
    /// Execute an as-value expression over mepty and parse its rows.
    pub async fn terminal_as_value(
        &self,
        script: &str,
    ) -> Result<Vec<RosAttributes>, BackendError> {
        let output = self.terminal_exec(script).await?;
        let rows = parse_routeros_as_value(&output);
        self.trace.push(format!(
            "terminal rows: {} from {} bytes",
            rows.len(),
            output.len()
        ));
        Ok(rows)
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
        let (stream, buffer, crypto, auth_password) = self.into_parts();
        let multiplexer = M2Multiplexer::start(stream, buffer, crypto, catalog, jg_catalog);
        if let Some(password) = auth_password {
            multiplexer.set_auth_password(password);
        }
        multiplexer
    }
}

async fn reader_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    mut buffer: Vec<u8>,
    crypto: Arc<Mutex<Option<EncryptedStream>>>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    trace: M2TraceHandle,
    terminal_tx: UnboundedSender<Vec<u8>>,
) {
    loop {
        match read_m2_frame(&mut reader, &mut buffer, &crypto).await {
            Ok(Some(message)) => {
                trace.push(trace_message("RX", &message));
                route_message(&pending, &terminal_tx, message);
            }
            Ok(None) => break,
            Err(err) => {
                trace.push(format!("read error: {err}"));
                break;
            }
        }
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

fn route_message(
    pending: &Arc<Mutex<HashMap<u32, Pending>>>,
    terminal_tx: &UnboundedSender<Vec<u8>>,
    message: M2Message,
) {
    if message.get_u32(M2Key::SYS_CMD) == Some(MEPTY_DATA) {
        if let Some(M2Value::Raw(data)) = message.get(M2Key::new(NS_USER, 2)) {
            let _ = terminal_tx.send(data.clone());
        }
    }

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
        if item.key == M2Key::SESSION_ID {
            row.insert(String::from("session_id"), value_to_string(&item.value));
            continue;
        }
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
                trace.push(trace_message("TX", &message));
                if let Err(err) = write_m2_frame(&mut writer, &message, &crypto).await {
                    trace.push(format!("write error: {err}"));
                    break;
                }
            }
            Outbound::Close => {
                trace.push(String::from("writer: close requested"));
                break;
            }
        }
    }
    trace.push(String::from("writer: loop ended"));
}

#[async_trait::async_trait]
impl RouterBackend for M2Multiplexer {
    async fn execute(&self, words: Vec<Vec<u8>>) -> Result<Box<dyn BackendStream>, BackendError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);

        let translated = {
            let catalog = self.catalog.lock().expect("catalog mutex poisoned");
            catalog.translate(&words)
        };

        let (message, fields, sys_to, streaming) = match translated {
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
                let streaming = matches!(
                    plan.verb,
                    M2Verb::MonitorTraffic
                        | M2Verb::Ping
                        | M2Verb::Traceroute
                        | M2Verb::Torch
                        | M2Verb::Cancel
                        | M2Verb::SafeMode
                );
                (
                    plan.build_message(request_id, &CLIENT_FROM),
                    fields,
                    sys_to,
                    streaming,
                )
            }
            Err(_) => {
                let script =
                    sentinel_as_value_command(&words).ok_or(BackendError::UnsupportedCommand)?;
                let rows = self.terminal_as_value(&script).await?;
                let (sender, receiver) = mpsc::unbounded_channel();
                for row in rows {
                    let _ = sender.send(M2Reply::Record(row));
                }
                let _ = sender.send(M2Reply::Done);
                return Ok(Box::new(M2Stream {
                    request_id: 0,
                    sys_to: Vec::new(),
                    receiver,
                    pending: self.pending.clone(),
                    outbound: self.outbound.clone(),
                    finished: false,
                    cancel_on_drop: false,
                    idle_complete: false,
                    saw_record: false,
                }));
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
            cancel_on_drop: true,
            idle_complete: !streaming,
            saw_record: false,
        }))
    }

    async fn close(&self) {
        self.trace.push(String::from("backend close() called"));
        let _ = self.outbound.send(Outbound::Close);
    }

    fn router_version(&self) -> RouterVersion {
        *self.router_version.lock().expect("version mutex poisoned")
    }
}

fn mepty_data_message(session_id: u8, counter: u32, data: Option<Vec<u8>>) -> M2Message {
    let mut message = M2Message::new();
    message
        .push(M2Key::SYS_TO, M2Value::U32Array(MEPTY_TO.to_vec()))
        .push(M2Key::SYS_FROM, M2Value::U32Array(CLIENT_FROM.to_vec()))
        .push(M2Key::new(NS_USER, 3), M2Value::U32(counter))
        .push(M2Key::SESSION_ID, M2Value::U8(session_id))
        .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_DATA));
    if let Some(data) = data {
        message.push(M2Key::new(NS_USER, 2), M2Value::Raw(data));
    }
    message
}

fn sentinel_as_value_command(words: &[Vec<u8>]) -> Option<String> {
    let command = as_value_command(words)?;
    let expression = command.strip_prefix(":put ")?;
    Some(format!(
        ":put (\"<<<RB_BE\" . \"GIN>>>\" . [:tostr {expression}] . \"<<<RB_E\" . \"ND>>>\")"
    ))
}

fn extract_sentinel(output: &str) -> String {
    const BEGIN: &str = "<<<RB_BEGIN>>>";
    const END: &str = "<<<RB_END>>>";
    match (output.find(BEGIN), output.find(END)) {
        (Some(begin), Some(end)) if end > begin => output[begin + BEGIN.len()..end].to_string(),
        _ => output.to_string(),
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.peek() {
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        chars.next();
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{7}' {
                            break;
                        }
                        if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\u{8}' => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

struct M2Stream {
    request_id: u32,
    sys_to: Vec<u32>,
    receiver: UnboundedReceiver<M2Reply>,
    pending: Arc<Mutex<HashMap<u32, Pending>>>,
    outbound: UnboundedSender<Outbound>,
    finished: bool,
    cancel_on_drop: bool,
    idle_complete: bool,
    saw_record: bool,
}

impl M2Stream {
    fn cancel_in_place(&mut self) {
        if self.finished {
            return;
        }
        if !self.cancel_on_drop {
            self.finished = true;
            return;
        }
        // A terminal reply may already be queued; do not cancel a finished
        // request just because the caller dropped the stream early.
        while let Ok(reply) = self.receiver.try_recv() {
            if matches!(reply, M2Reply::Done | M2Reply::Trap(_)) {
                self.finished = true;
                return;
            }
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
            .push(M2Key::SYS_REQID, M2Value::U8(self.request_id as u8))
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
        let reply = if self.idle_complete && self.saw_record {
            match tokio::time::timeout(Duration::from_secs(2), self.receiver.recv()).await {
                Ok(reply) => reply,
                Err(_) => {
                    self.finished = true;
                    return Some(ApiReply::Done {
                        ret: None,
                        attributes: HashMap::new(),
                    });
                }
            }
        } else {
            self.receiver.recv().await
        };
        match reply {
            Some(M2Reply::Record(row)) => {
                self.saw_record = true;
                Some(ApiReply::Record(row))
            }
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
    fn trace_redacts_password_and_terminal_data() {
        let mut message = M2Message::new();
        message
            .push(
                M2Key::new(NS_USER, 1),
                M2Value::Str(String::from("hunter2")),
            )
            .push(
                M2Key::new(NS_USER, 2),
                M2Value::Raw(b"secret terminal".to_vec()),
            )
            .push(M2Key::SYS_CMD, M2Value::U32(MEPTY_LOGIN));
        let line = trace_message("TX", &message);
        assert!(!line.contains("hunter2"));
        assert!(!line.contains("secret terminal"));
        assert!(line.contains("redacted"));
    }

    #[test]
    fn as_value_parser_splits_concatenated_objects() {
        let rows = parse_routeros_as_value(
            ".id=*1;name=ether1;disabled=false;.id=*2;name=ether2;disabled=true",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get(".id").map(String::as_str), Some("*1"));
        assert_eq!(rows[0].get("name").map(String::as_str), Some("ether1"));
        assert_eq!(rows[1].get(".id").map(String::as_str), Some("*2"));
        assert_eq!(rows[1].get("disabled").map(String::as_str), Some("true"));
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
            Some(":put [/ip/address/print as-value where interface=\"ether1\"]")
        );
        assert_eq!(as_value_command(&[b"nope".to_vec()]), None);
    }

    #[test]
    fn as_value_command_rejects_or_escapes_injection() {
        assert_eq!(
            as_value_command(&[
                b"/ip/address/print".to_vec(),
                b"=comment=\"; /system reboot".to_vec()
            ]),
            None
        );
        assert_eq!(
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=]".to_vec()]),
            None
        );
        assert_eq!(
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=a\nb".to_vec()]),
            None
        );
        let escaped =
            as_value_command(&[b"/ip/address/print".to_vec(), b"=comment=$()".to_vec()]).unwrap();
        assert!(escaped.contains("\\$"), "{escaped}");
        assert!(!escaped.contains("\"$"), "{escaped}");

        let bad_path = as_value_command(&[b"/ip/address/print\n/system reboot".to_vec()]);
        assert_eq!(bad_path, None);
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

        // Catalog path so the stream stays pending until cancelled.
        let mut stream = multiplexer
            .execute(vec![b"/test/things/print".to_vec()])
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
