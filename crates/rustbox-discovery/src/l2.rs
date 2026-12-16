//! Layer 2 access for MAC-Telnet / MAC-Winbox style connectivity.
//!
//! Raw Ethernet frames use EtherType `0x8822`. Sending them requires
//! root, `CAP_NET_RAW`, or Administrator; when the OS refuses, [`L2Error::NoPrivilege`]
//! is returned so the UI can fall back to IP-only mode with a warning.
//!
//! The MAC-Telnet payload format implemented here is the publicly documented
//! one from the MAC-Telnet project. MAC-Winbox uses the same EtherType but a
//! proprietary handshake on top.

#[cfg(feature = "packet")]
use std::time::Instant;
use std::{io, time::Duration};

use crate::MacAddr;
#[cfg(feature = "packet")]
use pnet_datalink::{Channel, Config, DataLinkReceiver, DataLinkSender};
use thiserror::Error;

/// Error for entry points compiled without packet capture: the
/// capability is unavailable (not a privilege problem), so the UI
/// keeps IP-only mode without prompting for Npcap/root.
#[cfg(not(feature = "packet"))]
fn packet_unavailable() -> L2Error {
    L2Error::DataLink(io::Error::new(
        io::ErrorKind::Unsupported,
        "packet capture is not available in this build (Npcap-free Windows build)",
    ))
}

/// EtherType shared by MAC-Telnet and MAC-Winbox.
pub const MAC_TELNET_ETHERTYPE: u16 = 0x8822;

/// Length of the MAC-Telnet payload header.
pub const MT_HEADER_LEN: usize = 22;

/// Length of a MAC-Telnet control header (magic + type + length).
pub const MT_CONTROL_HEADER_LEN: usize = 9;

/// Magic prefix of MAC-Telnet control packets.
pub const MT_CONTROL_MAGIC: [u8; 4] = [0x56, 0x34, 0x12, 0xFF];

/// Client type announced by MAC-Telnet clients.
pub const MT_CLIENT_TYPE: [u8; 2] = [0x00, 0x15];

/// Direction of a MAC-Telnet frame; the server swaps two header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtDirection {
    /// Frames sent by the client.
    ClientToServer,
    /// Frames sent by the router.
    ServerToClient,
}

/// MAC-Telnet packet types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MtPacketType {
    /// Open a session.
    SessionStart = 0,
    /// Carry data.
    Data = 1,
    /// Acknowledge data.
    Ack = 2,
    /// Keepalive probe.
    Ping = 4,
    /// Keepalive reply.
    Pong = 5,
    /// Close the session.
    End = 255,
}

/// Errors from raw Layer 2 access and frame codecs.
#[derive(Debug, Error)]
pub enum L2Error {
    /// No interface with the requested name exists.
    #[error("network interface {0:?} not found")]
    InterfaceNotFound(String),
    /// The OS denied raw socket access.
    #[error(
        "raw socket access denied (run as root, grant CAP_NET_RAW, or run as Administrator): {0}"
    )]
    NoPrivilege(#[source] io::Error),
    /// Any other data-link failure.
    #[error("data-link error: {0}")]
    DataLink(#[source] io::Error),
    /// No usable interface was found.
    #[error("no usable network interface with a MAC address")]
    NoInterface,
    /// A frame is shorter than its fixed header.
    #[error("frame too short: {0} bytes")]
    ShortFrame(usize),
    /// A field or magic value did not match the protocol.
    #[error("malformed {what}")]
    Malformed { what: &'static str },
    /// The transmit buffer was full.
    #[error("transmit buffer full")]
    WouldBlock,
}

impl L2Error {
    /// True when the error means the process lacks raw-socket privileges.
    pub fn is_privilege_denied(&self) -> bool {
        matches!(self, L2Error::NoPrivilege(_))
    }

    /// Short message suitable for a UI warning banner.
    pub fn ui_hint(&self) -> Option<&'static str> {
        if self.is_privilege_denied() {
            if cfg!(windows) {
                Some(
                    "Layer 2 discovery unavailable: install Npcap and run RustBox as Administrator. \
                     Running in IP-only mode.",
                )
            } else {
                Some(
                    "Layer 2 discovery unavailable: raw socket permission denied. \
                     Running in IP-only mode. Grant CAP_NET_RAW or run as root.",
                )
            }
        } else {
            None
        }
    }
}

#[cfg(feature = "packet")]
fn is_privilege_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }

    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(1) | Some(13)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(5)) {
        return true;
    }

    false
}

/// A parsed Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2Frame {
    /// Destination MAC.
    pub destination: MacAddr,
    /// Source MAC.
    pub source: MacAddr,
    /// EtherType.
    pub ethertype: u16,
    /// Payload after the Ethernet header.
    pub payload: Vec<u8>,
}

impl L2Frame {
    /// True for MAC-Telnet/MAC-Winbox frames.
    pub fn is_mac_telnet(&self) -> bool {
        self.ethertype == MAC_TELNET_ETHERTYPE
    }
}

/// Build a complete Ethernet frame: destination MAC, source MAC,
/// big-endian EtherType, then payload. Byte-identical to the
/// pnet packet layout, without depending on pnet types (so the
/// codec also works in packet-capture-free builds).
pub fn build_ethernet_frame(
    source: MacAddr,
    destination: MacAddr,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut buffer = vec![0u8; 14 + payload.len()];
    buffer[0..6].copy_from_slice(&destination.octets());
    buffer[6..12].copy_from_slice(&source.octets());
    buffer[12..14].copy_from_slice(&ethertype.to_be_bytes());
    buffer[14..].copy_from_slice(payload);
    buffer
}

/// Parse a complete Ethernet frame.
pub fn parse_ethernet_frame(bytes: &[u8]) -> Result<L2Frame, L2Error> {
    if bytes.len() < 14 {
        return Err(L2Error::ShortFrame(bytes.len()));
    }
    let mac_at = |offset: usize| {
        MacAddr::new(
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
        )
    };
    Ok(L2Frame {
        destination: mac_at(0),
        source: mac_at(6),
        ethertype: u16::from_be_bytes([bytes[12], bytes[13]]),
        payload: bytes[14..].to_vec(),
    })
}

/// One MAC-Telnet payload frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacTelnetFrame {
    /// Protocol version (1).
    pub version: u8,
    /// Raw packet type, kept raw so unknown values survive.
    pub packet_type: u8,
    /// Source MAC.
    pub source: MacAddr,
    /// Destination MAC.
    pub destination: MacAddr,
    /// Two-byte client type.
    pub client_type: [u8; 2],
    /// Session key.
    pub session_key: u16,
    /// Sequence counter.
    pub counter: u32,
    /// Control packets or terminal data.
    pub payload: Vec<u8>,
}

impl MacTelnetFrame {
    /// Build a session-start frame.
    pub fn session_start(source: MacAddr, destination: MacAddr, session_key: u16) -> Self {
        Self {
            version: 1,
            packet_type: MtPacketType::SessionStart as u8,
            source,
            destination,
            client_type: MT_CLIENT_TYPE,
            session_key,
            counter: 0,
            payload: Vec::new(),
        }
    }

    /// Encode the 22-byte header plus payload.
    pub fn encode(&self, direction: MtDirection) -> Vec<u8> {
        let mut out = vec![0u8; MT_HEADER_LEN + self.payload.len()];
        out[0] = self.version;
        out[1] = self.packet_type;
        out[2..8].copy_from_slice(&self.source.octets());
        out[8..14].copy_from_slice(&self.destination.octets());

        let (key_offset, client_offset) = match direction {
            MtDirection::ClientToServer => (14, 16),
            MtDirection::ServerToClient => (16, 14),
        };
        out[key_offset..key_offset + 2].copy_from_slice(&self.session_key.to_be_bytes());
        out[client_offset..client_offset + 2].copy_from_slice(&self.client_type);
        out[18..22].copy_from_slice(&self.counter.to_be_bytes());
        out[MT_HEADER_LEN..].copy_from_slice(&self.payload);
        out
    }

    /// Decode a payload in the given direction.
    pub fn decode(data: &[u8], direction: MtDirection) -> Result<Self, L2Error> {
        if data.len() < MT_HEADER_LEN {
            return Err(L2Error::ShortFrame(data.len()));
        }

        let mut source = [0u8; 6];
        let mut destination = [0u8; 6];
        source.copy_from_slice(&data[2..8]);
        destination.copy_from_slice(&data[8..14]);

        let (key_offset, client_offset) = match direction {
            MtDirection::ClientToServer => (14, 16),
            MtDirection::ServerToClient => (16, 14),
        };
        let session_key = u16::from_be_bytes([data[key_offset], data[key_offset + 1]]);
        let client_type = [data[client_offset], data[client_offset + 1]];
        let counter = u32::from_be_bytes([data[18], data[19], data[20], data[21]]);

        Ok(Self {
            version: data[0],
            packet_type: data[1],
            source: MacAddr::new(
                source[0], source[1], source[2], source[3], source[4], source[5],
            ),
            destination: MacAddr::new(
                destination[0],
                destination[1],
                destination[2],
                destination[3],
                destination[4],
                destination[5],
            ),
            client_type,
            session_key,
            counter,
            payload: data[MT_HEADER_LEN..].to_vec(),
        })
    }
}

/// MAC-Telnet control packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtControl {
    /// Control type (0 begin-auth, 2 password, 3 username, ...).
    pub kind: u8,
    /// Control payload.
    pub data: Vec<u8>,
}

impl MtControl {
    /// Encode `magic || kind || u32 length || data`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MT_CONTROL_HEADER_LEN + self.data.len());
        out.extend_from_slice(&MT_CONTROL_MAGIC);
        out.push(self.kind);
        out.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode a control packet, returning it and the bytes consumed.
    pub fn decode(data: &[u8]) -> Result<(Self, usize), L2Error> {
        if data.len() < MT_CONTROL_HEADER_LEN {
            return Err(L2Error::ShortFrame(data.len()));
        }
        if data[..4] != MT_CONTROL_MAGIC {
            return Err(L2Error::Malformed {
                what: "MAC-Telnet control magic",
            });
        }

        let kind = data[4];
        let len = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as usize;
        let payload = data
            .get(MT_CONTROL_HEADER_LEN..MT_CONTROL_HEADER_LEN + len)
            .ok_or(L2Error::Malformed {
                what: "MAC-Telnet control payload",
            })?;

        Ok((
            Self {
                kind,
                data: payload.to_vec(),
            },
            MT_CONTROL_HEADER_LEN + len,
        ))
    }
}

/// An open raw Ethernet channel.
pub struct L2Access {
    interface_name: String,
    mac: MacAddr,
    #[cfg(feature = "packet")]
    sender: Box<dyn DataLinkSender>,
    #[cfg(feature = "packet")]
    receiver: Box<dyn DataLinkReceiver>,
    #[cfg_attr(not(feature = "packet"), allow(dead_code))]
    read_timeout: Duration,
}

impl L2Access {
    /// Open a raw Ethernet channel on `interface`.
    ///
    /// Returns [`L2Error::NoPrivilege`] when the OS denies raw socket access.
    #[cfg(feature = "packet")]
    pub fn open(interface: &str) -> Result<Self, L2Error> {
        let interfaces = pnet_datalink::interfaces();
        let iface = interfaces
            .into_iter()
            .find(|candidate| candidate.name == interface)
            .ok_or_else(|| L2Error::InterfaceNotFound(interface.to_string()))?;
        let mac = iface.mac.ok_or(L2Error::NoInterface)?;
        let name = iface.name.clone();

        let config = Config {
            read_timeout: Some(Duration::from_millis(250)),
            write_timeout: Some(Duration::from_millis(250)),
            promiscuous: false,
            ..Default::default()
        };

        match pnet_datalink::channel(&iface, config) {
            Ok(Channel::Ethernet(sender, receiver)) => Ok(Self {
                interface_name: name,
                mac,
                sender,
                receiver,
                read_timeout: Duration::from_millis(250),
            }),
            Ok(_) => Err(L2Error::Malformed {
                what: "unsupported data-link channel",
            }),
            Err(err) if is_privilege_error(&err) => Err(L2Error::NoPrivilege(err)),
            Err(err) => Err(L2Error::DataLink(err)),
        }
    }

    /// Open a raw Ethernet channel on `interface` (packet capture
    /// not compiled in: always unavailable, IP mode unaffected).
    #[cfg(not(feature = "packet"))]
    pub fn open(_interface: &str) -> Result<Self, L2Error> {
        Err(packet_unavailable())
    }

    /// Open the first usable non-loopback interface.
    #[cfg(feature = "packet")]
    pub fn open_default() -> Result<Self, L2Error> {
        let name = default_interface_name()?;
        Self::open(&name)
    }

    /// Open the first usable non-loopback interface.
    #[cfg(not(feature = "packet"))]
    pub fn open_default() -> Result<Self, L2Error> {
        Err(packet_unavailable())
    }

    /// Interface name.
    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }

    /// Local MAC address.
    pub fn mac(&self) -> MacAddr {
        self.mac
    }

    /// Send one MAC-Telnet payload to `destination`.
    #[cfg(feature = "packet")]
    pub fn send_mac_telnet(&mut self, destination: MacAddr, payload: &[u8]) -> Result<(), L2Error> {
        let frame = build_ethernet_frame(self.mac, destination, MAC_TELNET_ETHERTYPE, payload);
        match self.sender.send_to(&frame, None) {
            Some(Ok(())) => Ok(()),
            Some(Err(err)) => Err(L2Error::DataLink(err)),
            None => Err(L2Error::WouldBlock),
        }
    }

    /// Send one MAC-Telnet payload to `destination`.
    #[cfg(not(feature = "packet"))]
    pub fn send_mac_telnet(
        &mut self,
        _destination: MacAddr,
        _payload: &[u8],
    ) -> Result<(), L2Error> {
        Err(packet_unavailable())
    }

    /// Send an arbitrary Ethernet frame.
    #[cfg(feature = "packet")]
    pub fn send_frame(
        &mut self,
        destination: MacAddr,
        ethertype: u16,
        payload: &[u8],
    ) -> Result<(), L2Error> {
        let frame = build_ethernet_frame(self.mac, destination, ethertype, payload);
        match self.sender.send_to(&frame, None) {
            Some(Ok(())) => Ok(()),
            Some(Err(err)) => Err(L2Error::DataLink(err)),
            None => Err(L2Error::WouldBlock),
        }
    }

    /// Send an arbitrary Ethernet frame.
    #[cfg(not(feature = "packet"))]
    pub fn send_frame(
        &mut self,
        _destination: MacAddr,
        _ethertype: u16,
        _payload: &[u8],
    ) -> Result<(), L2Error> {
        Err(packet_unavailable())
    }

    /// Receive the next frame, or `None` on read timeout.
    #[cfg(feature = "packet")]
    pub fn recv_frame(&mut self) -> Result<Option<L2Frame>, L2Error> {
        let started = Instant::now();
        match self.receiver.next() {
            Ok(bytes) => parse_ethernet_frame(bytes).map(Some),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) || started.elapsed() >= self.read_timeout =>
            {
                Ok(None)
            }
            Err(err) => Err(L2Error::DataLink(err)),
        }
    }

    /// Receive the next frame (packet capture not compiled in).
    #[cfg(not(feature = "packet"))]
    pub fn recv_frame(&mut self) -> Result<Option<L2Frame>, L2Error> {
        Err(packet_unavailable())
    }
}

/// Name of the first usable non-loopback interface.
#[cfg(not(feature = "packet"))]
pub fn default_interface_name() -> Result<String, L2Error> {
    Err(packet_unavailable())
}

/// Name of the first usable non-loopback interface.
#[cfg(feature = "packet")]
pub fn default_interface_name() -> Result<String, L2Error> {
    pnet_datalink::interfaces()
        .into_iter()
        .find(|iface| !iface.is_loopback() && iface.is_up() && iface.mac.is_some())
        .map(|iface| iface.name)
        .ok_or(L2Error::NoInterface)
}

/// Human-readable NIC name. On Windows the raw Npcap name
/// (`\\Device\\NPF_{GUID}`) is replaced with the interface description.
pub fn nic_display_name(raw: &str) -> String {
    #[cfg(not(feature = "packet"))]
    {
        raw.to_string()
    }
    #[cfg(feature = "packet")]
    {
        let Some(interface) = pnet_datalink::interfaces()
            .into_iter()
            .find(|interface| interface.name == raw)
        else {
            return raw.to_string();
        };

        #[cfg(windows)]
        if !interface.description.is_empty() {
            return interface.description;
        }

        interface.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> MacAddr {
        MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, last)
    }

    #[test]
    fn ethernet_frame_round_trip() {
        let payload = [1u8, 2, 3, 4, 5];
        let bytes = build_ethernet_frame(mac(1), mac(2), MAC_TELNET_ETHERTYPE, &payload);
        let frame = parse_ethernet_frame(&bytes).unwrap();

        assert_eq!(frame.source, mac(1));
        assert_eq!(frame.destination, mac(2));
        assert_eq!(frame.ethertype, MAC_TELNET_ETHERTYPE);
        assert_eq!(frame.payload, payload);
        assert!(frame.is_mac_telnet());
    }

    #[test]
    fn short_ethernet_frame_is_rejected() {
        assert!(matches!(
            parse_ethernet_frame(&[0u8; 10]),
            Err(L2Error::ShortFrame(10))
        ));
    }

    #[test]
    fn mac_telnet_frame_round_trip() {
        let mut frame = MacTelnetFrame::session_start(mac(1), mac(2), 0xBEEF);
        frame.counter = 7;
        frame.payload = MtControl {
            kind: 3,
            data: b"admin".to_vec(),
        }
        .encode();

        let bytes = frame.encode(MtDirection::ClientToServer);
        assert_eq!(bytes.len(), MT_HEADER_LEN + MT_CONTROL_HEADER_LEN + 5);

        let decoded = MacTelnetFrame::decode(&bytes, MtDirection::ClientToServer).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.session_key, 0xBEEF);
        assert_eq!(decoded.client_type, MT_CLIENT_TYPE);
    }

    #[test]
    fn server_direction_swaps_key_and_client_type() {
        let mut frame = MacTelnetFrame::session_start(mac(1), mac(2), 0x1234);
        frame.client_type = [0xAA, 0xBB];

        let client = frame.encode(MtDirection::ClientToServer);
        let server = frame.encode(MtDirection::ServerToClient);

        // Same bytes except the swapped 4-byte region.
        assert_eq!(&client[14..18], &[0x12, 0x34, 0xAA, 0xBB]);
        assert_eq!(&server[14..18], &[0xAA, 0xBB, 0x12, 0x34]);

        let decoded = MacTelnetFrame::decode(&server, MtDirection::ServerToClient).unwrap();
        assert_eq!(decoded.session_key, 0x1234);
        assert_eq!(decoded.client_type, [0xAA, 0xBB]);
    }

    #[test]
    fn short_mac_telnet_frame_is_rejected() {
        assert!(matches!(
            MacTelnetFrame::decode(&[0u8; 10], MtDirection::ClientToServer),
            Err(L2Error::ShortFrame(10))
        ));
    }

    #[test]
    fn control_packet_round_trip() {
        let control = MtControl {
            kind: 2,
            data: b"secret".to_vec(),
        };
        let bytes = control.encode();
        assert_eq!(&bytes[..4], &MT_CONTROL_MAGIC);

        let (decoded, used) = MtControl::decode(&bytes).unwrap();
        assert_eq!(decoded, control);
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn control_packet_bad_magic_is_rejected() {
        let mut bytes = MtControl {
            kind: 1,
            data: Vec::new(),
        }
        .encode();
        bytes[0] = 0xFF;
        assert!(matches!(
            MtControl::decode(&bytes),
            Err(L2Error::Malformed { .. })
        ));
    }

    #[test]
    fn control_packet_truncated_payload_is_rejected() {
        let mut bytes = MtControl {
            kind: 1,
            data: vec![1, 2, 3],
        }
        .encode();
        bytes.pop();
        assert!(matches!(
            MtControl::decode(&bytes),
            Err(L2Error::Malformed { .. })
        ));
    }
}
