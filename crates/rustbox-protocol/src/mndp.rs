//! MikroTik Neighbor Discovery Protocol (MNDP) codec.
//!
//! MNDP announces over UDP port 5678. A datagram starts with a four-byte
//! announcement counter (sender byte order, treated as opaque), followed
//! by big-endian TLVs: `u16 type`, `u16 length`, value bytes.
//!
//! TLV order changes between RouterOS versions, so fields are matched by
//! type, never by position. Unknown types are preserved and skipped.

use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// UDP port used by MNDP.
pub const MNDP_PORT: u16 = 5678;

/// Length of the opaque announcement header.
pub const MNDP_HEADER_LEN: usize = 4;

/// TLV type requesting an immediate announcement.
pub const TLV_REQUEST: u16 = 6;

/// One raw TLV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    /// TLV type.
    pub kind: u16,
    /// Raw value bytes.
    pub value: Vec<u8>,
}

/// Decoded neighbor fields from an MNDP announcement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MndpInfo {
    /// Interface MAC address (TLV 1).
    pub mac: Option<[u8; 6]>,
    /// Router identity / hostname (TLV 5).
    pub identity: Option<String>,
    /// RouterOS version string (TLV 7).
    pub version: Option<String>,
    /// Platform, usually `MikroTik` (TLV 8).
    pub platform: Option<String>,
    /// Board name (TLV 12).
    pub board: Option<String>,
    /// Software ID (TLV 11).
    pub software_id: Option<String>,
    /// Sending interface name (TLV 16).
    pub interface_name: Option<String>,
    /// Uptime in seconds (TLV 10, little-endian on every CPU).
    pub uptime_secs: Option<u32>,
    /// IPv4 addresses (TLV 17), in packet order.
    pub ipv4: Vec<Ipv4Addr>,
    /// IPv6 addresses (TLV 15), in packet order.
    pub ipv6: Vec<Ipv6Addr>,
}

/// A parsed MNDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MndpPacket {
    /// The four opaque header bytes.
    pub header: [u8; 4],
    /// Every TLV in packet order, including unknown types.
    pub tlvs: Vec<Tlv>,
    /// Decoded known fields.
    pub info: MndpInfo,
    /// True for a discovery request (zero header or TLV 6).
    pub request: bool,
}

/// Errors produced while parsing MNDP.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MndpError {
    /// Datagram shorter than the four-byte header.
    #[error("MNDP packet too short: {0} bytes, need at least {MNDP_HEADER_LEN}")]
    TooShort(usize),
    /// A TLV header was cut off.
    #[error("truncated TLV header at offset {offset}: {remaining} bytes left")]
    TruncatedTlvHeader { offset: usize, remaining: usize },
    /// A TLV value was shorter than its declared length.
    #[error(
        "truncated TLV at offset {offset}: type 0x{kind:04x} declares {declared} bytes, only {remaining} remain"
    )]
    TruncatedTlvValue {
        offset: usize,
        kind: u16,
        declared: usize,
        remaining: usize,
    },
}

/// Parse an MNDP datagram.
///
/// Alias for [`parse_mndp`] used by embedders and fuzz targets.
pub fn parse_mndp_packet(data: &[u8]) -> Result<MndpPacket, MndpError> {
    parse_mndp(data)
}

/// Parse an MNDP datagram.
///
/// Unknown TLV types are kept in [`MndpPacket::tlvs`] and never panic.
/// A TLV with a bogus length returns an error for the whole datagram,
/// matching RouterOS, which drops malformed announcements.
pub fn parse_mndp(data: &[u8]) -> Result<MndpPacket, MndpError> {
    if data.len() < MNDP_HEADER_LEN {
        return Err(MndpError::TooShort(data.len()));
    }

    let header = [data[0], data[1], data[2], data[3]];
    let mut tlvs = Vec::new();
    let mut info = MndpInfo::default();
    let mut offset = MNDP_HEADER_LEN;

    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining < 4 {
            return Err(MndpError::TruncatedTlvHeader { offset, remaining });
        }

        let kind = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let value_start = offset + 4;

        let value =
            data.get(value_start..value_start + len)
                .ok_or(MndpError::TruncatedTlvValue {
                    offset,
                    kind,
                    declared: len,
                    remaining: remaining - 4,
                })?;

        apply_tlv(&mut info, kind, value);
        tlvs.push(Tlv {
            kind,
            value: value.to_vec(),
        });
        offset = value_start + len;
    }

    let request = header == [0; 4] || tlvs.iter().any(|tlv| tlv.kind == TLV_REQUEST);

    Ok(MndpPacket {
        header,
        tlvs,
        info,
        request,
    })
}

fn apply_tlv(info: &mut MndpInfo, kind: u16, value: &[u8]) {
    match kind {
        1 if value.len() == 6 => {
            info.mac = Some([value[0], value[1], value[2], value[3], value[4], value[5]]);
        }
        5 => info.identity = Some(text(value)),
        7 => info.version = Some(text(value)),
        8 => info.platform = Some(text(value)),
        10 if value.len() == 4 => {
            // Uptime is little-endian on every RouterOS CPU.
            info.uptime_secs = Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
        }
        11 => info.software_id = Some(text(value)),
        12 => info.board = Some(text(value)),
        15 if value.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(value);
            info.ipv6.push(Ipv6Addr::from(octets));
        }
        16 => info.interface_name = Some(text(value)),
        17 if value.len() == 4 => info
            .ipv4
            .push(Ipv4Addr::new(value[0], value[1], value[2], value[3])),
        _ => {}
    }
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

/// Encode a discovery request: zero header plus an empty TLV 6.
pub fn encode_request() -> Vec<u8> {
    vec![0, 0, 0, 0, 0, TLV_REQUEST as u8, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn announcement() -> Vec<u8> {
        let mut packet = vec![0x20, 0x7C, 0x01, 0x00];
        packet.extend(tlv(1, &[0x48, 0xA9, 0x8B, 0x00, 0x11, 0x22]));
        packet.extend(tlv(5, b"core-router"));
        packet.extend(tlv(7, b"7.20.8 (stable) 2026-09-01 10:00:00"));
        packet.extend(tlv(8, b"MikroTik"));
        packet.extend(tlv(10, &[0x02, 0x01, 0x00, 0x00])); // 258 seconds, LE
        packet.extend(tlv(11, b"RouterOS"));
        packet.extend(tlv(12, b"RB4011iGS+5HacQ2HnD"));
        packet.extend(tlv(
            15,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        packet.extend(tlv(
            15,
            &[
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x48, 0xa9, 0x8b, 0xff, 0xfe, 0x00, 0x11, 0x22,
            ],
        ));
        packet.extend(tlv(16, b"bridge/ether1"));
        packet.extend(tlv(17, &[192, 168, 88, 1]));
        packet.extend(tlv(17, &[10, 0, 0, 1]));
        packet.extend(tlv(0x7777, b"vendor-specific"));
        packet
    }

    #[test]
    fn parses_all_known_fields_and_keeps_unknown_tlv() {
        let packet = parse_mndp(&announcement()).unwrap();

        assert_eq!(packet.header, [0x20, 0x7C, 0x01, 0x00]);
        assert!(!packet.request);
        assert_eq!(packet.info.mac, Some([0x48, 0xA9, 0x8B, 0x00, 0x11, 0x22]));
        assert_eq!(packet.info.identity.as_deref(), Some("core-router"));
        assert_eq!(packet.info.platform.as_deref(), Some("MikroTik"));
        assert_eq!(packet.info.board.as_deref(), Some("RB4011iGS+5HacQ2HnD"));
        assert_eq!(packet.info.software_id.as_deref(), Some("RouterOS"));
        assert_eq!(packet.info.interface_name.as_deref(), Some("bridge/ether1"));
        assert_eq!(packet.info.uptime_secs, Some(258));
        assert_eq!(
            packet.info.ipv4,
            vec![Ipv4Addr::new(192, 168, 88, 1), Ipv4Addr::new(10, 0, 0, 1)]
        );
        assert_eq!(packet.info.ipv6.len(), 2);
        assert_eq!(
            packet.info.ipv6[0],
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            packet.info.ipv6[1],
            "fe80::48a9:8bff:fe00:1122".parse::<Ipv6Addr>().unwrap()
        );
        assert!(packet.tlvs.iter().any(|t| t.kind == 0x7777));
    }

    #[test]
    fn zero_header_marks_request() {
        let packet = parse_mndp(&[0, 0, 0, 0]).unwrap();
        assert!(packet.request);
        assert!(packet.tlvs.is_empty());
    }

    #[test]
    fn empty_request_tlv_marks_request() {
        let mut data = vec![1, 2, 3, 4];
        data.extend(tlv(6, &[]));
        let packet = parse_mndp(&data).unwrap();
        assert!(packet.request);
    }

    #[test]
    fn encoded_request_parses_as_request() {
        let packet = parse_mndp(&encode_request()).unwrap();
        assert!(packet.request);
        assert_eq!(packet.header, [0; 4]);
    }

    #[test]
    fn unknown_tlv_does_not_panic() {
        let mut data = vec![0, 0, 0, 1];
        data.extend(tlv(13, &[0xde, 0xad, 0xbe, 0xef]));
        data.extend(tlv(19, &[60]));
        data.extend(tlv(5, b"r1"));
        let packet = parse_mndp(&data).unwrap();
        assert_eq!(packet.info.identity.as_deref(), Some("r1"));
        assert_eq!(packet.tlvs.len(), 3);
    }

    #[test]
    fn truncated_value_is_an_error() {
        let data = [0, 0, 0, 1, 0, 5, 0, 10, b'a', b'b'];
        assert_eq!(
            parse_mndp(&data).unwrap_err(),
            MndpError::TruncatedTlvValue {
                offset: 4,
                kind: 5,
                declared: 10,
                remaining: 2
            }
        );
    }

    #[test]
    fn truncated_tlv_header_is_an_error() {
        let data = [0, 0, 0, 1, 0, 5, 0];
        assert_eq!(
            parse_mndp(&data).unwrap_err(),
            MndpError::TruncatedTlvHeader {
                offset: 4,
                remaining: 3
            }
        );
    }

    #[test]
    fn short_packet_is_an_error() {
        assert_eq!(parse_mndp(&[1, 2]).unwrap_err(), MndpError::TooShort(2));
        assert_eq!(parse_mndp(&[]).unwrap_err(), MndpError::TooShort(0));
    }

    #[test]
    fn wrong_length_for_fixed_field_is_ignored() {
        let mut data = vec![0, 0, 0, 1];
        data.extend(tlv(10, &[0x01, 0x02])); // uptime must be 4 bytes
        data.extend(tlv(17, &[10, 0])); // ipv4 must be 4 bytes
        let packet = parse_mndp(&data).unwrap();
        assert_eq!(packet.info.uptime_secs, None);
        assert!(packet.info.ipv4.is_empty());
    }
}
