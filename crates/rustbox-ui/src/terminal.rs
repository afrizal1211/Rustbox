//! Embedded terminal transports.
//!
//! Two backends implement [`TerminalTransport`]: SSH (L3, via russh) and
//! MAC-Telnet (L2, via [`rustbox_discovery::MacTelnetSession`]).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use russh::{client, ChannelMsg};
use rustbox_discovery::MacTelnetSession;
use secrecy::{ExposeSecret, SecretString};
use tokio::{
    runtime::Handle,
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
};

/// Events produced by an SSH terminal task.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminalEvent {
    Output(String),
    Closed(String),
}

/// Input accepted by an SSH terminal task.
#[derive(Debug, Clone)]
enum TerminalInput {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Common terminal interface used by the MDI terminal window.
#[async_trait]
pub trait TerminalTransport: Send {
    /// Send raw bytes to the remote shell.
    async fn send_bytes(&mut self, bytes: Vec<u8>) -> anyhow::Result<()>;
    /// Inform the remote shell of a new window size.
    async fn resize(&mut self, columns: u32, rows: u32) -> anyhow::Result<()>;
    /// Receive the next output chunk. `None` means the transport closed.
    #[allow(dead_code)] // egui uses try_recv; async callers use this.
    async fn recv(&mut self) -> Option<Vec<u8>>;
    /// Close the transport.
    async fn close(&mut self);
    /// Non-blocking receive for the egui render loop.
    fn try_recv(&mut self) -> Option<Vec<u8>>;
    /// True once the transport closed.
    fn is_closed(&self) -> bool;
}

/// SSH terminal transport.
pub struct SshTransport {
    input: UnboundedSender<TerminalInput>,
    output: UnboundedReceiver<TerminalEvent>,
    closed: bool,
}

impl SshTransport {
    fn handle_event(&mut self, event: TerminalEvent) -> Option<Vec<u8>> {
        match event {
            TerminalEvent::Output(text) => Some(text.into_bytes()),
            TerminalEvent::Closed(reason) => {
                self.closed = true;
                Some(format!("\r\n[{reason}]\r\n").into_bytes())
            }
        }
    }
}

#[async_trait]
impl TerminalTransport for SshTransport {
    async fn send_bytes(&mut self, bytes: Vec<u8>) -> anyhow::Result<()> {
        self.input
            .send(TerminalInput::Data(bytes))
            .map_err(|_| anyhow::anyhow!("SSH terminal is closed"))
    }

    async fn resize(&mut self, columns: u32, rows: u32) -> anyhow::Result<()> {
        self.input
            .send(TerminalInput::Resize(columns, rows))
            .map_err(|_| anyhow::anyhow!("SSH terminal is closed"))
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        let event = self.output.recv().await?;
        self.handle_event(event)
    }

    async fn close(&mut self) {
        self.closed = true;
        let _ = self.input.send(TerminalInput::Close);
    }

    fn try_recv(&mut self) -> Option<Vec<u8>> {
        match self.output.try_recv() {
            Ok(event) => self.handle_event(event),
            Err(mpsc::error::TryRecvError::Empty) => None,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                self.closed = true;
                None
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}

#[async_trait]
impl TerminalTransport for MacTelnetSession {
    async fn send_bytes(&mut self, bytes: Vec<u8>) -> anyhow::Result<()> {
        self.send(&bytes).await?;
        Ok(())
    }

    async fn resize(&mut self, columns: u32, rows: u32) -> anyhow::Result<()> {
        self.resize(columns, rows).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        MacTelnetSession::recv(self).await
    }

    async fn close(&mut self) {
        MacTelnetSession::close(self).await;
    }

    fn try_recv(&mut self) -> Option<Vec<u8>> {
        MacTelnetSession::try_recv(self)
    }

    fn is_closed(&self) -> bool {
        MacTelnetSession::is_closed(self)
    }
}

struct ClientHandler;

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // RouterOS host keys are usually self-signed and change on reset;
        // the user already trusts the router address they typed in.
        Ok(true)
    }
}

/// Start an SSH shell task and return its transport.
pub fn spawn_ssh_terminal(
    runtime: &Handle,
    host: String,
    port: u16,
    username: String,
    password: SecretString,
    initial_command: Option<String>,
) -> SshTransport {
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let (output_tx, output_rx) = mpsc::unbounded_channel();

    runtime.spawn(async move {
        let reason = match run_shell(
            host,
            port,
            username,
            password,
            input_rx,
            output_tx.clone(),
            initial_command,
        )
        .await
        {
            Ok(()) => String::from("terminal closed"),
            Err(err) => format!("terminal error: {err}"),
        };
        let _ = output_tx.send(TerminalEvent::Closed(reason));
    });

    SshTransport {
        input: input_tx,
        output: output_rx,
        closed: false,
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn run_shell(
    host: String,
    port: u16,
    username: String,
    password: SecretString,
    mut input: mpsc::UnboundedReceiver<TerminalInput>,
    output: UnboundedSender<TerminalEvent>,
    initial_command: Option<String>,
) -> Result<(), BoxError> {
    let password = password.expose_secret().to_string();
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        ..Default::default()
    });

    let mut session = client::connect(config, (host.as_str(), port), ClientHandler).await?;
    let auth = session.authenticate_password(username, password).await?;
    if !auth.success() {
        return Err("SSH authentication failed".into());
    }

    let mut channel = session.channel_open_session().await?;
    channel
        .request_pty(false, "xterm", 100, 30, 0, 0, &[])
        .await?;
    channel.request_shell(true).await?;
    if let Some(command) = initial_command {
        channel.data_bytes(command.into_bytes()).await?;
    }

    loop {
        tokio::select! {
            message = channel.wait() => {
                match message {
                    Some(ChannelMsg::Data { data }) => {
                        let text = sanitize_output(&data);
                        if !text.is_empty() {
                            let _ = output.send(TerminalEvent::Output(text));
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let text = sanitize_output(&data);
                        if !text.is_empty() {
                            let _ = output.send(TerminalEvent::Output(text));
                        }
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => return Ok(()),
                    _ => {}
                }
            }
            command = input.recv() => {
                match command {
                    Some(TerminalInput::Data(bytes)) => channel.data_bytes(bytes).await?,
                    Some(TerminalInput::Resize(columns, rows)) => {
                        channel.window_change(columns, rows, 0, 0).await?;
                    }
                    Some(TerminalInput::Close) | None => {
                        let _ = channel.eof().await;
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Remove ANSI escape sequences and normalize carriage returns.
pub fn sanitize_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\u{1b}' => match chars.peek() {
                // CSI: ESC [ ... final byte in 0x40..=0x7e
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        chars.next();
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... BEL or ST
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
                // Two-byte escape.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_csi_sequences() {
        assert_eq!(
            sanitize_output(b"\x1b[32mhello\x1b[0m world"),
            "hello world"
        );
    }

    #[test]
    fn strips_osc_sequences() {
        assert_eq!(sanitize_output(b"\x1b]0;title\x07prompt$ "), "prompt$ ");
    }

    #[test]
    fn normalizes_carriage_returns() {
        assert_eq!(sanitize_output(b"one\rtwo\r\n"), "one\ntwo\n");
    }

    #[test]
    fn handles_backspace() {
        assert_eq!(sanitize_output(b"abc\x08d"), "abd");
    }

    #[test]
    fn keeps_utf8_text() {
        assert_eq!(sanitize_output("mü".as_bytes()), "mü");
    }
}
