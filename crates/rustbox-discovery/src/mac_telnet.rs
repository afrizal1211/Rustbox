//! MAC-Telnet session engine.
//!
//! Frames use the 22-byte MAC-Telnet header from [`crate::l2`]. The primary
//! transport is UDP (port 20561, broadcast by default); raw Ethernet
//! injection is an optional enhancement when the process has `CAP_NET_RAW`.
//!
//! Reliability follows the MAC-Telnet reference implementation: a
//! cumulative byte counter per direction, `Ack` packets, 300 ms
//! retransmission with five retries, and a five-second empty-data keepalive.

use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(feature = "packet")]
use std::net::IpAddr;

use crate::MacAddr;
use rustbox_protocol::login::md5_response;
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::{
        mpsc::{self, UnboundedReceiver, UnboundedSender},
        Mutex,
    },
    time::timeout,
};

use crate::{
    l2::{L2Access, MacTelnetFrame, MtControl, MtDirection, MT_CLIENT_TYPE, MT_CONTROL_MAGIC},
    raw_l2::{build_udp_ip_packet, parse_udp_ip_packet, IPV4_ETHERTYPE},
};

/// UDP port used by MAC-Telnet sessions.
pub const MAC_TELNET_PORT: u16 = 20561;

/// Session-start packet type.
pub const MT_PTYPE_SESSIONSTART: u8 = 0;
/// Data packet type.
pub const MT_PTYPE_DATA: u8 = 1;
/// Ack packet type.
pub const MT_PTYPE_ACK: u8 = 2;
/// End-session packet type.
pub const MT_PTYPE_END: u8 = 255;

/// Begin authentication control type.
pub const MT_CPTYPE_BEGINAUTH: u8 = 0;
/// 16-byte password salt.
pub const MT_CPTYPE_PASSSALT: u8 = 1;
/// Password challenge response.
pub const MT_CPTYPE_PASSWORD: u8 = 2;
/// User name.
pub const MT_CPTYPE_USERNAME: u8 = 3;
/// Terminal type.
pub const MT_CPTYPE_TERM_TYPE: u8 = 4;
/// Terminal width (little-endian u16).
pub const MT_CPTYPE_TERM_WIDTH: u8 = 5;
/// Terminal height (little-endian u16).
pub const MT_CPTYPE_TERM_HEIGHT: u8 = 6;
/// Authentication finished.
pub const MT_CPTYPE_END_AUTH: u8 = 9;

/// Retransmission delay.
pub const RETRY_DELAY: Duration = Duration::from_millis(300);
/// Maximum retransmissions per data packet.
pub const MAX_RETRIES: u8 = 5;
/// Empty-data keepalive interval.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Errors from a MAC-Telnet session.
#[derive(Debug, Error)]
pub enum MacTelnetError {
    /// UDP or interface I/O failed.
    #[error("MAC-Telnet I/O error: {0}")]
    Io(#[from] io::Error),
    /// No interface with a MAC address is available.
    #[error("no network interface with a MAC address")]
    NoInterface,
    /// A frame was malformed.
    #[error("malformed MAC-Telnet frame: {0}")]
    Malformed(String),
    /// Authentication was rejected or interrupted.
    #[error("MAC-Telnet authentication failed: {0}")]
    Auth(String),
    /// The router did not answer.
    #[error("MAC-Telnet handshake timed out")]
    Timeout,
    /// The session task is gone.
    #[error("MAC-Telnet session is closed")]
    Closed,
}

impl From<crate::l2::L2Error> for MacTelnetError {
    fn from(err: crate::l2::L2Error) -> Self {
        MacTelnetError::Malformed(err.to_string())
    }
}

/// Commands accepted by the session driver.
#[derive(Debug)]
enum MacCommand {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

/// Datagram transport used by the handshake and driver.
#[async_trait::async_trait]
trait DatagramIo: Send + Sync {
    async fn send(&self, payload: &[u8]) -> io::Result<()>;
    async fn recv(&self, wait: Duration) -> io::Result<Option<Vec<u8>>>;
}

/// Standard UDP broadcast transport.
struct UdpIo {
    socket: UdpSocket,
    peer: SocketAddr,
}

impl UdpIo {
    async fn new(peer: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.set_broadcast(true)?;
        Ok(Self { socket, peer })
    }
}

#[async_trait::async_trait]
impl DatagramIo for UdpIo {
    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.socket.send_to(payload, self.peer).await.map(|_| ())
    }

    async fn recv(&self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut buffer = vec![0u8; 4096];
        match timeout(wait, self.socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, _))) => {
                buffer.truncate(len);
                Ok(Some(buffer))
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Ok(None),
        }
    }
}

/// Raw Ethernet transport bound to one NIC (needs CAP_NET_RAW).
struct RawIo {
    outbound: UnboundedSender<Vec<u8>>,
    inbound: Mutex<UnboundedReceiver<Vec<u8>>>,
    stop: Arc<AtomicBool>,
}

impl RawIo {
    fn open(interface: &str, router_mac: MacAddr) -> Result<Self, crate::l2::L2Error> {
        let access = L2Access::open(interface)?;
        let local_ip = interface_ipv4(interface).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let (outbound, mut out_rx): (UnboundedSender<Vec<u8>>, UnboundedReceiver<Vec<u8>>) =
            mpsc::unbounded_channel();
        let (in_tx, inbound): (UnboundedSender<Vec<u8>>, UnboundedReceiver<Vec<u8>>) =
            mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();

        std::thread::Builder::new()
            .name("rustbox-raw-l2".into())
            .spawn(move || {
                let mut access = access;
                while !thread_stop.load(Ordering::Relaxed) {
                    while let Ok(payload) = out_rx.try_recv() {
                        let packet = build_udp_ip_packet(
                            local_ip,
                            Ipv4Addr::BROADCAST,
                            MAC_TELNET_PORT,
                            MAC_TELNET_PORT,
                            &payload,
                        );
                        let _ = access.send_frame(router_mac, IPV4_ETHERTYPE, &packet);
                    }

                    match access.recv_frame() {
                        Ok(Some(frame)) if frame.ethertype == IPV4_ETHERTYPE => {
                            if let Some(datagram) = parse_udp_ip_packet(&frame.payload) {
                                if datagram.destination_port == MAC_TELNET_PORT {
                                    let _ = in_tx.send(datagram.payload);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            })
            .map_err(crate::l2::L2Error::DataLink)?;

        Ok(Self {
            outbound,
            inbound: Mutex::new(inbound),
            stop,
        })
    }
}

impl Drop for RawIo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl DatagramIo for RawIo {
    async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.outbound
            .send(payload.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "raw L2 transport closed"))
    }

    async fn recv(&self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut inbound = self.inbound.lock().await;
        match timeout(wait, inbound.recv()).await {
            Ok(Some(payload)) => Ok(Some(payload)),
            Ok(None) => Ok(None),
            Err(_) => Ok(None),
        }
    }
}

fn interface_ipv4(interface: &str) -> Option<Ipv4Addr> {
    #[cfg(feature = "packet")]
    {
        pnet_datalink::interfaces()
            .into_iter()
            .find(|candidate| candidate.name == interface)?
            .ips
            .iter()
            .find_map(|network| match network.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
    }
    #[cfg(not(feature = "packet"))]
    {
        let _ = interface;
        None
    }
}

/// Authenticated MAC-Telnet terminal session.
pub struct MacTelnetSession {
    commands: UnboundedSender<MacCommand>,
    output: UnboundedReceiver<Vec<u8>>,
    closed: bool,
}

impl MacTelnetSession {
    /// Connect to a router MAC on the local broadcast domain.
    pub async fn connect(
        router_mac: MacAddr,
        username: &str,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<Self, MacTelnetError> {
        let peer = SocketAddr::from(([255, 255, 255, 255], MAC_TELNET_PORT));
        Self::connect_to(peer, router_mac, username, password, width, height).await
    }

    /// Connect bound to one NIC, using raw Ethernet when permitted and
    /// falling back to the UDP broadcast socket otherwise.
    pub async fn connect_on_interface(
        interface: &str,
        router_mac: MacAddr,
        username: &str,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<Self, MacTelnetError> {
        let local_mac = interface_mac(interface)
            .or_else(local_mac)
            .ok_or(MacTelnetError::NoInterface)?;
        let io: Arc<dyn DatagramIo> = match RawIo::open(interface, router_mac) {
            Ok(raw) => Arc::new(raw),
            Err(_) => {
                let peer = SocketAddr::from(([255, 255, 255, 255], MAC_TELNET_PORT));
                Arc::new(UdpIo::new(peer).await?)
            }
        };
        Self::connect_with_io(io, local_mac, router_mac, username, password, width, height).await
    }

    /// Connect to an explicit peer address (used by tests and routed setups).
    pub async fn connect_to(
        peer: SocketAddr,
        router_mac: MacAddr,
        username: &str,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<Self, MacTelnetError> {
        let local_mac = local_mac().ok_or(MacTelnetError::NoInterface)?;
        let io = Arc::new(UdpIo::new(peer).await?);
        Self::connect_with_io(io, local_mac, router_mac, username, password, width, height).await
    }

    async fn connect_with_io(
        io: Arc<dyn DatagramIo>,
        local_mac: MacAddr,
        router_mac: MacAddr,
        username: &str,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<Self, MacTelnetError> {
        let session_key = random_session_key();
        let mut auth =
            AuthHandshake::new(username.to_string(), password.to_string(), width, height);

        // 1. StartSession, retried until the router answers.
        let start = build_frame(
            local_mac,
            router_mac,
            session_key,
            MT_PTYPE_SESSIONSTART,
            0,
            &[],
        );
        let mut start_retries = 0;
        loop {
            io.send(&start).await?;
            let mut answered = false;
            for _ in 0..2 {
                match recv_frame(io.as_ref(), Duration::from_millis(300)).await? {
                    Some(frame) if frame.packet_type == MT_PTYPE_SESSIONSTART => {
                        answered = true;
                        break;
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
            if answered {
                break;
            }
            start_retries += 1;
            if start_retries >= MAX_RETRIES {
                return Err(MacTelnetError::Timeout);
            }
        }

        // 2. BeginAuth.
        let mut tx_counter = 0u32;
        let mut rx_counter = 0u32;
        let begin = MtControl {
            kind: MT_CPTYPE_BEGINAUTH,
            data: Vec::new(),
        }
        .encode();
        let mut last_frame = build_frame(
            local_mac,
            router_mac,
            session_key,
            MT_PTYPE_DATA,
            tx_counter,
            &begin,
        );
        tx_counter += begin.len() as u32;
        io.send(&last_frame).await?;
        let mut retries = 0u8;

        // 3. Salt, credentials, EndAuth.
        loop {
            match recv_frame(io.as_ref(), Duration::from_millis(500)).await? {
                Some(frame) => {
                    retries = 0;
                    match frame.packet_type {
                        MT_PTYPE_DATA => {
                            let payload_len = frame.payload.len() as u32;
                            if frame.counter == rx_counter {
                                rx_counter = rx_counter.wrapping_add(payload_len);
                            }
                            let ack = build_frame(
                                local_mac,
                                router_mac,
                                session_key,
                                MT_PTYPE_ACK,
                                rx_counter,
                                &[],
                            );
                            io.send(&ack).await?;

                            for control in decode_controls(&frame.payload) {
                                let outgoing = auth.on_control(&control)?;
                                if outgoing.is_empty() {
                                    continue;
                                }
                                let payload: Vec<u8> =
                                    outgoing.iter().flat_map(MtControl::encode).collect();
                                last_frame = build_frame(
                                    local_mac,
                                    router_mac,
                                    session_key,
                                    MT_PTYPE_DATA,
                                    tx_counter,
                                    &payload,
                                );
                                tx_counter = tx_counter.wrapping_add(payload.len() as u32);
                                io.send(&last_frame).await?;
                            }

                            if auth.is_done() {
                                break;
                            }
                        }
                        MT_PTYPE_ACK => {}
                        MT_PTYPE_END => {
                            return Err(MacTelnetError::Auth(
                                "router ended the session during login".into(),
                            ))
                        }
                        _ => {}
                    }
                }
                None => {
                    if retries >= MAX_RETRIES {
                        return Err(MacTelnetError::Timeout);
                    }
                    retries += 1;
                    io.send(&last_frame).await?;
                }
            }
        }

        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (output_tx, output_rx) = mpsc::unbounded_channel();

        let mut driver = Driver {
            io,
            local_mac,
            router_mac,
            session_key,
            reliable: ReliableState::new(),
        };
        driver.reliable.tx_counter = tx_counter;
        driver.reliable.rx_counter = rx_counter;
        tokio::spawn(driver.run(command_rx, output_tx));

        Ok(Self {
            commands: command_tx,
            output: output_rx,
            closed: false,
        })
    }

    /// Send terminal input.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), MacTelnetError> {
        self.commands
            .send(MacCommand::Data(bytes.to_vec()))
            .map_err(|_| MacTelnetError::Closed)
    }

    /// Resize the remote pseudo-terminal.
    pub async fn resize(&mut self, columns: u32, rows: u32) -> Result<(), MacTelnetError> {
        self.commands
            .send(MacCommand::Resize(columns, rows))
            .map_err(|_| MacTelnetError::Closed)
    }

    /// Next terminal output chunk.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.output.recv().await
    }

    /// Non-blocking output chunk for the egui loop.
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        match self.output.try_recv() {
            Ok(chunk) => Some(chunk),
            Err(mpsc::error::TryRecvError::Empty) => None,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                self.closed = true;
                None
            }
        }
    }

    /// True after the driver stopped.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Close the session. The driver sends `EndSession`.
    pub async fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.commands.send(MacCommand::Close);
        }
    }
}

impl Drop for MacTelnetSession {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.commands.send(MacCommand::Close);
        }
    }
}

struct Driver {
    io: Arc<dyn DatagramIo>,
    local_mac: MacAddr,
    router_mac: MacAddr,
    session_key: u16,
    reliable: ReliableState,
}

impl Driver {
    async fn run(
        mut self,
        mut commands: UnboundedReceiver<MacCommand>,
        output: UnboundedSender<Vec<u8>>,
    ) {
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await; // first tick is immediate; skip it

        loop {
            let deadline = self.reliable.next_deadline();
            let retransmit = async {
                match deadline {
                    Some(deadline) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
                    }
                    None => std::future::pending().await,
                }
            };

            tokio::select! {
                command = commands.recv() => {
                    match command {
                        Some(MacCommand::Data(bytes)) => {
                            for chunk in bytes.chunks(1200) {
                                self.send_reliable(chunk).await;
                            }
                        }
                        Some(MacCommand::Resize(columns, rows)) => {
                            let mut payload = Vec::new();
                            payload.extend(MtControl { kind: MT_CPTYPE_TERM_WIDTH, data: (columns as u16).to_le_bytes().to_vec() }.encode());
                            payload.extend(MtControl { kind: MT_CPTYPE_TERM_HEIGHT, data: (rows as u16).to_le_bytes().to_vec() }.encode());
                            self.send_reliable(&payload).await;
                        }
                        Some(MacCommand::Close) | None => {
                            let end = build_frame(self.local_mac, self.router_mac, self.session_key, MT_PTYPE_END, 0, &[]);
                            let _ = self.io.send(&end).await;
                            break;
                        }
                    }
                }
                received = self.io.recv(Duration::from_secs(1)) => {
                    match received {
                        Ok(Some(payload)) => {
                            let Ok(frame) = MacTelnetFrame::decode(&payload, MtDirection::ServerToClient) else { continue };
                            match frame.packet_type {
                                MT_PTYPE_DATA => {
                                    let payload_len = frame.payload.len() as u32;
                                    if frame.counter == self.reliable.rx_counter {
                                        self.reliable.rx_counter = self.reliable.rx_counter.wrapping_add(payload_len);
                                    }
                                    let ack = self.ack_frame();
                                    let _ = self.io.send(&ack).await;

                                    if !frame.payload.is_empty()
                                        && !frame.payload.starts_with(&MT_CONTROL_MAGIC)
                                        && output.send(frame.payload).is_err()
                                    {
                                        break;
                                    }
                                }
                                MT_PTYPE_ACK => self.reliable.on_ack(frame.counter),
                                MT_PTYPE_END => break,
                                _ => {}
                            }
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
                _ = retransmit => {
                    for frame in self.reliable.due(Instant::now()) {
                        let _ = self.io.send(&frame).await;
                    }
                }
                _ = keepalive.tick() => {
                    let frame = build_frame(self.local_mac, self.router_mac, self.session_key, MT_PTYPE_DATA, self.reliable.tx_counter, &[]);
                    let _ = self.io.send(&frame).await;
                }
            }
        }
    }

    async fn send_reliable(&mut self, payload: &[u8]) {
        let frame = build_frame(
            self.local_mac,
            self.router_mac,
            self.session_key,
            MT_PTYPE_DATA,
            self.reliable.tx_counter,
            payload,
        );
        self.reliable
            .queue(frame.clone(), payload.len(), Instant::now());
        let _ = self.io.send(&frame).await;
    }

    fn ack_frame(&self) -> Vec<u8> {
        build_frame(
            self.local_mac,
            self.router_mac,
            self.session_key,
            MT_PTYPE_ACK,
            self.reliable.rx_counter,
            &[],
        )
    }
}

#[derive(Debug)]
struct PendingFrame {
    frame: Vec<u8>,
    retries: u8,
    deadline: Instant,
}

/// Cumulative-counter reliability state, independent of I/O.
#[derive(Debug)]
struct ReliableState {
    tx_counter: u32,
    rx_counter: u32,
    pending: BTreeMap<u32, PendingFrame>,
}

impl ReliableState {
    fn new() -> Self {
        Self {
            tx_counter: 0,
            rx_counter: 0,
            pending: BTreeMap::new(),
        }
    }

    /// Track a frame just sent. Returns its end counter.
    fn queue(&mut self, frame: Vec<u8>, payload_len: usize, now: Instant) -> u32 {
        let end_counter = self.tx_counter.wrapping_add(payload_len as u32);
        self.tx_counter = end_counter;
        self.pending.insert(
            end_counter,
            PendingFrame {
                frame,
                retries: 0,
                deadline: now + RETRY_DELAY,
            },
        );
        end_counter
    }

    /// Acknowledge everything up to `counter`.
    fn on_ack(&mut self, counter: u32) {
        self.pending.retain(|end, _| *end > counter);
    }

    /// Retransmit frames whose 300 ms deadline passed. Gives up after five retries.
    fn due(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut resend = Vec::new();
        let mut expired = Vec::new();

        for (end, pending) in &mut self.pending {
            if pending.deadline > now {
                continue;
            }
            if pending.retries >= MAX_RETRIES {
                expired.push(*end);
                continue;
            }
            pending.retries += 1;
            pending.deadline = now + RETRY_DELAY;
            resend.push(pending.frame.clone());
        }

        for end in expired {
            self.pending.remove(&end);
        }
        resend
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }
}

/// Authentication exchange state machine (pure, no I/O).
#[derive(Debug)]
struct AuthHandshake {
    username: String,
    password: String,
    width: u16,
    height: u16,
    done: bool,
}

impl AuthHandshake {
    fn new(username: String, password: String, width: u32, height: u32) -> Self {
        Self {
            username,
            password,
            width: width.min(u16::MAX as u32) as u16,
            height: height.min(u16::MAX as u32) as u16,
            done: false,
        }
    }

    fn is_done(&self) -> bool {
        self.done
    }

    /// Process one control packet and return controls to send back.
    fn on_control(&mut self, control: &MtControl) -> Result<Vec<MtControl>, MacTelnetError> {
        match control.kind {
            MT_CPTYPE_PASSSALT => {
                if control.data.len() != 16 {
                    return Err(MacTelnetError::Auth(format!(
                        "expected a 16-byte salt, got {}",
                        control.data.len()
                    )));
                }
                let digest = md5_response(&control.data, self.password.as_bytes());
                let mut response = Vec::with_capacity(17);
                response.push(0u8);
                response.extend_from_slice(&digest);

                Ok(vec![
                    MtControl {
                        kind: MT_CPTYPE_PASSWORD,
                        data: response,
                    },
                    MtControl {
                        kind: MT_CPTYPE_USERNAME,
                        data: self.username.clone().into_bytes(),
                    },
                    MtControl {
                        kind: MT_CPTYPE_TERM_TYPE,
                        data: b"xterm".to_vec(),
                    },
                    MtControl {
                        kind: MT_CPTYPE_TERM_WIDTH,
                        data: self.width.to_le_bytes().to_vec(),
                    },
                    MtControl {
                        kind: MT_CPTYPE_TERM_HEIGHT,
                        data: self.height.to_le_bytes().to_vec(),
                    },
                ])
            }
            MT_CPTYPE_END_AUTH => {
                self.done = true;
                Ok(Vec::new())
            }
            _ => Ok(Vec::new()),
        }
    }
}

fn decode_controls(payload: &[u8]) -> Vec<MtControl> {
    let mut controls = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        match MtControl::decode(&payload[offset..]) {
            Ok((control, used)) => {
                controls.push(control);
                offset += used;
            }
            Err(_) => break,
        }
    }
    controls
}

fn build_frame(
    source: MacAddr,
    destination: MacAddr,
    session_key: u16,
    packet_type: u8,
    counter: u32,
    payload: &[u8],
) -> Vec<u8> {
    MacTelnetFrame {
        version: 1,
        packet_type,
        source,
        destination,
        client_type: MT_CLIENT_TYPE,
        session_key,
        counter,
        payload: payload.to_vec(),
    }
    .encode(MtDirection::ClientToServer)
}

async fn recv_frame(
    io: &dyn DatagramIo,
    wait: Duration,
) -> Result<Option<MacTelnetFrame>, MacTelnetError> {
    match io.recv(wait).await? {
        Some(payload) => MacTelnetFrame::decode(&payload, MtDirection::ServerToClient)
            .map(Some)
            .map_err(MacTelnetError::from),
        None => Ok(None),
    }
}

fn local_mac() -> Option<MacAddr> {
    #[cfg(feature = "packet")]
    {
        pnet_datalink::interfaces()
            .into_iter()
            .find(|interface| !interface.is_loopback() && interface.is_up())
            .and_then(|interface| interface.mac)
    }
    #[cfg(not(feature = "packet"))]
    {
        None
    }
}

fn interface_mac(name: &str) -> Option<MacAddr> {
    #[cfg(feature = "packet")]
    {
        pnet_datalink::interfaces()
            .into_iter()
            .find(|interface| interface.name == name)
            .and_then(|interface| interface.mac)
    }
    #[cfg(not(feature = "packet"))]
    {
        let _ = name;
        None
    }
}

fn random_session_key() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    ((std::process::id() as u16)
        .wrapping_mul(31)
        .wrapping_add((nanos & 0xFFFF) as u16))
        | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> MacAddr {
        MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, last)
    }

    #[test]
    fn auth_handshake_produces_routeros_controls() {
        let mut auth = AuthHandshake::new("admin".into(), "secret".into(), 120, 40);
        let salt = [0x11u8; 16];

        let controls = auth
            .on_control(&MtControl {
                kind: MT_CPTYPE_PASSSALT,
                data: salt.to_vec(),
            })
            .unwrap();

        assert_eq!(controls.len(), 5);
        assert_eq!(controls[0].kind, MT_CPTYPE_PASSWORD);
        assert_eq!(controls[0].data.len(), 17);
        assert_eq!(controls[0].data[0], 0);
        assert_eq!(&controls[0].data[1..], &md5_response(&salt, b"secret"));
        assert_eq!(controls[1].kind, MT_CPTYPE_USERNAME);
        assert_eq!(controls[1].data, b"admin");
        assert_eq!(controls[2].kind, MT_CPTYPE_TERM_TYPE);
        assert_eq!(controls[2].data, b"xterm");
        assert_eq!(controls[3].kind, MT_CPTYPE_TERM_WIDTH);
        assert_eq!(controls[3].data, 120u16.to_le_bytes());
        assert_eq!(controls[4].kind, MT_CPTYPE_TERM_HEIGHT);
        assert_eq!(controls[4].data, 40u16.to_le_bytes());

        assert!(!auth.is_done());
        auth.on_control(&MtControl {
            kind: MT_CPTYPE_END_AUTH,
            data: Vec::new(),
        })
        .unwrap();
        assert!(auth.is_done());
    }

    #[test]
    fn auth_rejects_wrong_salt_length() {
        let mut auth = AuthHandshake::new("admin".into(), "secret".into(), 80, 24);
        let err = auth
            .on_control(&MtControl {
                kind: MT_CPTYPE_PASSSALT,
                data: vec![0; 8],
            })
            .unwrap_err();
        assert!(matches!(err, MacTelnetError::Auth(_)));
    }

    #[test]
    fn cumulative_ack_removes_covered_frames() {
        let now = Instant::now();
        let mut state = ReliableState::new();
        let first = state.queue(vec![1], 10, now);
        let second = state.queue(vec![2], 5, now);
        assert_eq!(first, 10);
        assert_eq!(second, 15);
        assert_eq!(state.tx_counter, 15);

        state.on_ack(10);
        assert_eq!(state.pending.len(), 1);
        assert!(state.pending.contains_key(&15));

        state.on_ack(15);
        assert!(state.pending.is_empty());
    }

    #[test]
    fn retransmits_after_timeout_then_gives_up() {
        let now = Instant::now();
        let mut state = ReliableState::new();
        state.queue(vec![0xAA], 4, now);

        assert!(state.due(now).is_empty());
        for attempt in 1..=MAX_RETRIES {
            let resent = state.due(now + RETRY_DELAY * attempt as u32);
            assert_eq!(resent, vec![vec![0xAA]], "attempt {attempt}");
        }
        assert!(state
            .due(now + RETRY_DELAY * (MAX_RETRIES as u32 + 1))
            .is_empty());
        assert!(state.pending.is_empty());
    }

    #[test]
    fn ack_is_cumulative_received_bytes() {
        let mut rx = 0u32;
        let mut acks = Vec::new();
        for (counter, len) in [(0u32, 7u32), (7, 3), (0, 7), (10, 2)] {
            if counter == rx {
                rx = rx.wrapping_add(len);
            }
            // Duplicates and gaps always acknowledge the current position.
            acks.push(rx);
        }
        assert_eq!(acks, vec![7, 10, 10, 12]);
    }

    #[test]
    fn end_session_frame_has_type_255() {
        let frame = build_frame(mac(1), mac(2), 7, MT_PTYPE_END, 0, &[]);
        let decoded = MacTelnetFrame::decode(&frame, MtDirection::ClientToServer).unwrap();
        assert_eq!(decoded.packet_type, MT_PTYPE_END);
        assert_eq!(decoded.session_key, 7);
    }

    #[test]
    fn drop_requests_end_session() {
        let (commands, mut command_rx) = mpsc::unbounded_channel();
        let (_output_tx, output) = mpsc::unbounded_channel();
        let session = MacTelnetSession {
            commands,
            output,
            closed: false,
        };
        drop(session);
        assert!(matches!(command_rx.try_recv(), Ok(MacCommand::Close)));
    }

    #[test]
    fn control_payload_decodes_multiple_packets() {
        let payload: Vec<u8> = [
            MtControl {
                kind: MT_CPTYPE_USERNAME,
                data: b"admin".to_vec(),
            },
            MtControl {
                kind: MT_CPTYPE_TERM_TYPE,
                data: b"xterm".to_vec(),
            },
        ]
        .iter()
        .flat_map(MtControl::encode)
        .collect();

        let controls = decode_controls(&payload);
        assert_eq!(controls.len(), 2);
        assert_eq!(controls[0].data, b"admin");
        assert_eq!(controls[1].data, b"xterm");
    }

    // Needs a real local interface MAC (packet feature enumerates
    // interfaces); UDP-only builds cannot run it.
    #[cfg(feature = "packet")]
    #[tokio::test]
    async fn udp_handshake_and_end_session() {
        let mock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = mock.local_addr().unwrap();
        let router_mac = mac(2);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];

            let (len, addr) = mock.recv_from(&mut buffer).await.unwrap();
            let start =
                MacTelnetFrame::decode(&buffer[..len], MtDirection::ClientToServer).unwrap();
            assert_eq!(start.packet_type, MT_PTYPE_SESSIONSTART);
            let key = start.session_key;
            let local = start.source;
            let router = start.destination;
            let reply = MacTelnetFrame {
                version: 1,
                packet_type: MT_PTYPE_SESSIONSTART,
                source: router,
                destination: local,
                client_type: MT_CLIENT_TYPE,
                session_key: key,
                counter: 0,
                payload: Vec::new(),
            }
            .encode(MtDirection::ServerToClient);
            mock.send_to(&reply, addr).await.unwrap();

            let (len, addr) = mock.recv_from(&mut buffer).await.unwrap();
            let frame =
                MacTelnetFrame::decode(&buffer[..len], MtDirection::ClientToServer).unwrap();
            assert_eq!(frame.packet_type, MT_PTYPE_DATA);
            let controls = decode_controls(&frame.payload);
            assert_eq!(controls[0].kind, MT_CPTYPE_BEGINAUTH);

            let salt = [0x42u8; 16];
            let payload = MtControl {
                kind: MT_CPTYPE_PASSSALT,
                data: salt.to_vec(),
            }
            .encode();
            let salt_len = payload.len() as u32;
            let reply = MacTelnetFrame {
                version: 1,
                packet_type: MT_PTYPE_DATA,
                source: router,
                destination: local,
                client_type: MT_CLIENT_TYPE,
                session_key: key,
                counter: 0,
                payload,
            }
            .encode(MtDirection::ServerToClient);
            mock.send_to(&reply, addr).await.unwrap();

            let mut password_seen = false;
            while !password_seen {
                let (len, _) = mock.recv_from(&mut buffer).await.unwrap();
                let frame =
                    MacTelnetFrame::decode(&buffer[..len], MtDirection::ClientToServer).unwrap();
                match frame.packet_type {
                    MT_PTYPE_ACK => {}
                    MT_PTYPE_DATA => {
                        for control in decode_controls(&frame.payload) {
                            if control.kind == MT_CPTYPE_PASSWORD {
                                assert_eq!(control.data.len(), 17);
                                assert_eq!(control.data[0], 0);
                                password_seen = true;
                            }
                        }
                    }
                    other => panic!("unexpected packet type {other}"),
                }
            }

            let payload = MtControl {
                kind: MT_CPTYPE_END_AUTH,
                data: Vec::new(),
            }
            .encode();
            let reply = MacTelnetFrame {
                version: 1,
                packet_type: MT_PTYPE_DATA,
                source: router,
                destination: local,
                client_type: MT_CLIENT_TYPE,
                session_key: key,
                counter: salt_len,
                payload,
            }
            .encode(MtDirection::ServerToClient);
            mock.send_to(&reply, addr).await.unwrap();

            loop {
                let (len, _) = mock.recv_from(&mut buffer).await.unwrap();
                let frame =
                    MacTelnetFrame::decode(&buffer[..len], MtDirection::ClientToServer).unwrap();
                if frame.packet_type == MT_PTYPE_END {
                    let _ = done_tx.send(());
                    break;
                }
            }
        });

        let mut session = MacTelnetSession::connect_to(peer, router_mac, "admin", "secret", 80, 24)
            .await
            .unwrap();
        session.close().await;

        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
    }
}
