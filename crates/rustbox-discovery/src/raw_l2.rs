//! Raw Ethernet/IPv4/UDP framing for MAC-Telnet when raw sockets are allowed.
//!
//! MAC-Telnet normally uses UDP broadcast on port 20561. A privileged process
//! can bind the frame to a specific NIC and send the same UDP payload as a raw
//! Ethernet frame, which matters on multi-homed hosts and for unconfigured
//! routers that only answer on the local segment.

use std::net::Ipv4Addr;

use crate::MacAddr;
use pnet_packet::{
    ip::IpNextHeaderProtocols,
    ipv4::{Ipv4Packet, MutableIpv4Packet},
    udp::{MutableUdpPacket, UdpPacket},
    Packet,
};

/// IPv4 EtherType.
pub const IPV4_ETHERTYPE: u16 = 0x0800;

/// A parsed UDP datagram inside an IPv4 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Source address.
    pub source_ip: Ipv4Addr,
    /// Destination address.
    pub destination_ip: Ipv4Addr,
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// UDP payload.
    pub payload: Vec<u8>,
}

/// RFC 1071 one's-complement checksum.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&odd) = chunks.remainder().first() {
        sum += (odd as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// UDP checksum including the IPv4 pseudo-header.
pub fn udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &UdpPacket<'_>) -> u16 {
    let mut data = Vec::with_capacity(12 + udp.packet().len());
    data.extend_from_slice(&source.octets());
    data.extend_from_slice(&destination.octets());
    data.push(0); // reserved
    data.push(IpNextHeaderProtocols::Udp.0);
    data.extend_from_slice(&udp.get_length().to_be_bytes());
    data.extend_from_slice(udp.packet());
    // The checksum field itself is zero while computing.
    let len = data.len();
    data[len - udp.packet().len() + 6] = 0;
    data[len - udp.packet().len() + 7] = 0;

    match checksum(&data) {
        0 => 0xFFFF,
        sum => sum,
    }
}

/// Build an IPv4 + UDP packet (no Ethernet header).
pub fn build_udp_ip_packet(
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut buffer = vec![0u8; total_len];

    {
        let mut ipv4 = MutableIpv4Packet::new(&mut buffer).expect("buffer holds an IPv4 header");
        ipv4.set_version(4);
        ipv4.set_header_length(5);
        ipv4.set_total_length(total_len as u16);
        ipv4.set_ttl(64);
        ipv4.set_next_level_protocol(IpNextHeaderProtocols::Udp);
        ipv4.set_source(source_ip);
        ipv4.set_destination(destination_ip);
        ipv4.set_identification(0);
        ipv4.set_flags(0);
        ipv4.set_fragment_offset(0);
        ipv4.set_checksum(0);
        let header_len = ipv4.get_header_length() as usize * 4;
        let sum = checksum(&ipv4.packet()[..header_len]);
        ipv4.set_checksum(sum);
    }

    {
        let mut udp = MutableUdpPacket::new(&mut buffer[20..]).expect("buffer holds a UDP header");
        udp.set_source(source_port);
        udp.set_destination(destination_port);
        udp.set_length((8 + payload.len()) as u16);
        udp.set_payload(payload);
        let sum = udp_checksum(source_ip, destination_ip, &udp.to_immutable());
        udp.set_checksum(sum);
    }

    buffer
}

/// Build a complete Ethernet frame carrying an IPv4/UDP packet.
pub fn build_raw_udp_frame(
    source_mac: MacAddr,
    destination_mac: MacAddr,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ip_packet = build_udp_ip_packet(
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        payload,
    );
    let mut frame = vec![0u8; 14 + ip_packet.len()];
    frame[0..6].copy_from_slice(&destination_mac.octets());
    frame[6..12].copy_from_slice(&source_mac.octets());
    frame[12..14].copy_from_slice(&IPV4_ETHERTYPE.to_be_bytes());
    frame[14..].copy_from_slice(&ip_packet);
    frame
}

/// Parse an IPv4/UDP packet.
pub fn parse_udp_ip_packet(packet: &[u8]) -> Option<UdpDatagram> {
    let ipv4 = Ipv4Packet::new(packet)?;
    if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Udp {
        return None;
    }
    let udp = UdpPacket::new(ipv4.payload())?;
    Some(UdpDatagram {
        source_ip: ipv4.get_source(),
        destination_ip: ipv4.get_destination(),
        source_port: udp.get_source(),
        destination_port: udp.get_destination(),
        payload: udp.payload().to_vec(),
    })
}

/// Parse a complete Ethernet frame carrying IPv4/UDP.
pub fn parse_raw_udp_frame(frame: &[u8]) -> Option<(MacAddr, MacAddr, UdpDatagram)> {
    if frame.len() < 14 || u16::from_be_bytes([frame[12], frame[13]]) != IPV4_ETHERTYPE {
        return None;
    }
    let mac_at = |offset: usize| {
        MacAddr::new(
            frame[offset],
            frame[offset + 1],
            frame[offset + 2],
            frame[offset + 3],
            frame[offset + 4],
            frame[offset + 5],
        )
    };
    let datagram = parse_udp_ip_packet(&frame[14..])?;
    Some((mac_at(6), mac_at(0), datagram))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> MacAddr {
        MacAddr::new(0x02, 0x00, 0x00, 0x00, 0x00, last)
    }

    #[test]
    fn checksum_matches_known_ipv4_header() {
        // Classic IPv4 header example (Wikipedia / RFC 791 style):
        // 45 00 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7 -> 0xb861
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xC0, 0xA8,
            0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7,
        ];
        assert_eq!(checksum(&header), 0xB861);
    }

    #[test]
    fn udp_packet_round_trip_and_checksums() {
        let source = Ipv4Addr::new(192, 168, 88, 2);
        let destination = Ipv4Addr::new(255, 255, 255, 255);
        let payload = b"mac-telnet-payload";
        let packet = build_udp_ip_packet(source, destination, 20561, 20561, payload);

        let ipv4 = Ipv4Packet::new(&packet).unwrap();
        assert_eq!(ipv4.get_source(), source);
        assert_eq!(ipv4.get_destination(), destination);
        let header_len = ipv4.get_header_length() as usize * 4;
        let expected_ip = checksum(&{
            let mut header = ipv4.packet()[..header_len].to_vec();
            header[10] = 0;
            header[11] = 0;
            header
        });
        assert_eq!(ipv4.get_checksum(), expected_ip);

        let udp = UdpPacket::new(ipv4.payload()).unwrap();
        assert_eq!(udp.get_source(), 20561);
        assert_eq!(udp.get_destination(), 20561);
        let mut udp_copy = udp.packet().to_vec();
        udp_copy[6] = 0;
        udp_copy[7] = 0;
        let check = UdpPacket::new(&udp_copy).unwrap();
        assert_eq!(
            udp.get_checksum(),
            udp_checksum(source, destination, &check)
        );

        let parsed = parse_udp_ip_packet(&packet).unwrap();
        assert_eq!(parsed.source_ip, source);
        assert_eq!(parsed.destination_ip, destination);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn ethernet_frame_round_trip() {
        let frame = build_raw_udp_frame(
            mac(1),
            mac(2),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            1234,
            20561,
            b"hello",
        );
        let (source, destination, datagram) = parse_raw_udp_frame(&frame).unwrap();
        assert_eq!(source, mac(1));
        assert_eq!(destination, mac(2));
        assert_eq!(datagram.source_port, 1234);
        assert_eq!(datagram.destination_port, 20561);
        assert_eq!(datagram.payload, b"hello");
    }

    #[test]
    fn non_udp_ip_packet_is_rejected() {
        let mut packet = build_udp_ip_packet(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 2, b"x");
        packet[9] = 6; // TCP instead of UDP
        assert!(parse_udp_ip_packet(&packet).is_none());
    }

    #[test]
    fn mac_telnet_payload_survives_raw_udp_framing() {
        let mac_telnet = crate::l2::MacTelnetFrame::session_start(mac(1), mac(2), 0xBEEF)
            .encode(crate::l2::MtDirection::ClientToServer);
        let frame = build_raw_udp_frame(
            mac(1),
            mac(2),
            Ipv4Addr::new(192, 168, 88, 2),
            Ipv4Addr::BROADCAST,
            12345,
            20561,
            &mac_telnet,
        );
        let (_, _, datagram) = parse_raw_udp_frame(&frame).unwrap();
        assert_eq!(datagram.destination_port, 20561);
        assert_eq!(datagram.payload, mac_telnet);
    }
}
