//! RoMON (Router Management Overlay Network) frame codec.
//!
//! RoMON uses EtherType `0x88BF` with destination multicast MAC
//! `01:80:C2:00:88:BF`. Packets start with
//! `[version: u8][command: u8][length: u16 BE][body; length bytes]`.

use std::{fmt, str::FromStr};

use pnet_datalink::MacAddr;
use thiserror::Error;

/// RoMON EtherType.
pub const ROMON_ETHERTYPE: u16 = 0x88BF;
/// RoMON destination multicast MAC octets.
pub const ROMON_MULTICAST_MAC_OCTETS: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x88, 0xBF];

/// RoMON destination multicast MAC.
pub fn romon_multicast_mac() -> MacAddr {
    let o = ROMON_MULTICAST_MAC_OCTETS;
    MacAddr::new(o[0], o[1], o[2], o[3], o[4], o[5])
}
/// RoMON protocol version seen in the wild.
pub const ROMON_VERSION: u8 = 5;

/// A RoMON router id, displayed as a MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RomonId(pub [u8; 6]);

impl RomonId {
    /// Bytes of the id.
    pub fn octets(self) -> [u8; 6] {
        self.0
    }

    /// As a pnet MAC address.
    pub fn to_mac(self) -> MacAddr {
        MacAddr::new(
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        )
    }
}

impl fmt::Display for RomonId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.to_mac())
    }
}

impl FromStr for RomonId {
    type Err = RomonError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mac = text
            .trim()
            .parse::<MacAddr>()
            .map_err(|_| RomonError::BadId(text.to_string()))?;
        Ok(Self(mac.octets()))
    }
}

/// Errors from RoMON framing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RomonError {
    /// Packet shorter than the four-byte header.
    #[error("RoMON packet too short: {0} bytes")]
    TooShort(usize),
    /// Declared body length exceeds the packet.
    #[error("RoMON body truncated: declared {declared}, available {available}")]
    Truncated {
        /// Declared length.
        declared: usize,
        /// Available bytes.
        available: usize,
    },
    /// Bad RoMON id text.
    #[error("invalid RoMON id {0:?}")]
    BadId(String),
}

/// One RoMON packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomonPacket {
    /// Protocol version.
    pub version: u8,
    /// Command byte.
    pub command: u8,
    /// Command body.
    pub body: Vec<u8>,
}

impl RomonPacket {
    /// Build a packet.
    pub fn new(command: u8, body: Vec<u8>) -> Self {
        Self {
            version: ROMON_VERSION,
            command,
            body,
        }
    }

    /// Encode the RoMON payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.body.len());
        out.push(self.version);
        out.push(self.command);
        out.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// Parse the RoMON payload.
    pub fn parse(data: &[u8]) -> Result<Self, RomonError> {
        if data.len() < 4 {
            return Err(RomonError::TooShort(data.len()));
        }
        let declared = u16::from_be_bytes([data[2], data[3]]) as usize;
        let available = data.len() - 4;
        if declared > available {
            return Err(RomonError::Truncated {
                declared,
                available,
            });
        }
        Ok(Self {
            version: data[0],
            command: data[1],
            body: data[4..4 + declared].to_vec(),
        })
    }

    /// Build a complete Ethernet frame to the RoMON multicast MAC.
    pub fn to_ethernet_frame(&self, source: MacAddr) -> Vec<u8> {
        crate::l2::build_ethernet_frame(
            source,
            romon_multicast_mac(),
            ROMON_ETHERTYPE,
            &self.encode(),
        )
    }

    /// Parse a complete Ethernet frame into `(source, destination, packet)`.
    pub fn from_ethernet_frame(frame: &[u8]) -> Option<(MacAddr, MacAddr, Self)> {
        let parsed = crate::l2::parse_ethernet_frame(frame).ok()?;
        if parsed.ethertype != ROMON_ETHERTYPE {
            return None;
        }
        let packet = Self::parse(&parsed.payload).ok()?;
        Some((parsed.source, parsed.destination, packet))
    }
}

/// Parsed RoMON Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRomonFrame {
    /// Ethernet source.
    pub source: MacAddr,
    /// Ethernet destination.
    pub destination: MacAddr,
    /// RoMON version/command header.
    pub packet: RomonPacket,
    /// Multi-hop source route, when the payload is a mesh frame.
    pub multi_hop: Option<crate::romon_mesh::MultiHopRomonFrame>,
}

/// Parse an Ethernet frame carrying RoMON (`0x88BF`).
///
/// Returns `None` for non-RoMON EtherTypes, truncated Ethernet headers, or
/// malformed RoMON payloads. Never panics on arbitrary input.
pub fn parse_romon_frame(frame: &[u8]) -> Option<ParsedRomonFrame> {
    let parsed = crate::l2::parse_ethernet_frame(frame).ok()?;
    if parsed.ethertype != ROMON_ETHERTYPE {
        return None;
    }
    let packet = RomonPacket::parse(&parsed.payload).ok()?;
    let multi_hop = crate::romon_mesh::MultiHopRomonFrame::decode(&parsed.payload).ok();
    Some(ParsedRomonFrame {
        source: parsed.source,
        destination: parsed.destination,
        packet,
        multi_hop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip() {
        let packet = RomonPacket::new(1, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        let encoded = packet.encode();
        assert_eq!(&encoded[..4], &[5, 1, 0, 4]);
        assert_eq!(RomonPacket::parse(&encoded).unwrap(), packet);
    }

    #[test]
    fn parses_captured_header_shape() {
        // Captured RoMON payload begins 05 01 00 3a.
        let mut data = vec![0x05, 0x01, 0x00, 0x3A];
        data.extend(std::iter::repeat_n(0xAA, 0x3A));
        let packet = RomonPacket::parse(&data).unwrap();
        assert_eq!(packet.version, 5);
        assert_eq!(packet.command, 1);
        assert_eq!(packet.body.len(), 0x3A);
    }

    #[test]
    fn short_and_truncated_packets_are_rejected() {
        assert_eq!(
            RomonPacket::parse(&[5, 1]).unwrap_err(),
            RomonError::TooShort(2)
        );
        assert_eq!(
            RomonPacket::parse(&[5, 1, 0, 10, 1, 2]).unwrap_err(),
            RomonError::Truncated {
                declared: 10,
                available: 2
            }
        );
    }

    #[test]
    fn ethernet_round_trip_uses_multicast_mac() {
        let source = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let packet = RomonPacket::new(3, vec![1, 2, 3]);
        let frame = packet.to_ethernet_frame(source);
        let (src, dst, decoded) = RomonPacket::from_ethernet_frame(&frame).unwrap();
        assert_eq!(src, source);
        assert_eq!(dst, romon_multicast_mac());
        assert_eq!(decoded, packet);
    }

    #[test]
    fn romon_id_parses_and_formats() {
        let id: RomonId = "AA:BB:CC:DD:EE:FF".parse().unwrap();
        assert_eq!(id.0, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(id.to_string(), "aa:bb:cc:dd:ee:ff");
        assert!("nope".parse::<RomonId>().is_err());
    }

    #[test]
    fn parse_romon_frame_round_trip() {
        let source = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let packet = RomonPacket::new(1, vec![1, 2, 3]);
        let ethernet = packet.to_ethernet_frame(source);
        let parsed = parse_romon_frame(&ethernet).unwrap();
        assert_eq!(parsed.source, source);
        assert_eq!(parsed.destination, romon_multicast_mac());
        assert_eq!(parsed.packet, packet);
        assert!(parsed.multi_hop.is_none());
        assert!(parse_romon_frame(&[0u8; 5]).is_none());
    }

    #[test]
    fn non_romon_ethernet_frame_is_ignored() {
        let frame = crate::l2::build_ethernet_frame(
            MacAddr::new(2, 0, 0, 0, 0, 1),
            MacAddr::new(2, 0, 0, 0, 0, 2),
            0x0800,
            &[0; 20],
        );
        assert!(RomonPacket::from_ethernet_frame(&frame).is_none());
    }
}
