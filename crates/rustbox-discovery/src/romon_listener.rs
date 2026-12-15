//! Raw `0x88BF` RoMON listener feeding [`RomonMeshTable`].
//!
//! This path needs `CAP_NET_RAW` (Linux) or Npcap + Administrator
//! (Windows). Callers must treat [`RomonListener::open`] failure as
//! "raw RoMON unavailable" and keep gateway RoMON working.

use std::time::Instant;

use pnet_datalink::MacAddr;
use thiserror::Error;

use crate::{
    l2::{build_ethernet_frame, parse_ethernet_frame, L2Access, L2Error, L2Frame},
    romon::{romon_multicast_mac, RomonPacket, ROMON_ETHERTYPE},
    romon_mesh::{MultiHopRomonFrame, RomonAgent, RomonId, RomonMeshTable},
};

/// RoMON discovery advertisement.
pub const ROMON_TYPE_DISCOVERY: u8 = 0x01;
/// RoMON payload forwarding.
pub const ROMON_TYPE_FORWARD: u8 = 0x02;

/// Errors from the raw RoMON listener.
#[derive(Debug, Error)]
pub enum RomonListenerError {
    /// Raw Ethernet access failed (usually missing privileges).
    #[error(transparent)]
    L2(#[from] L2Error),
    /// A frame was malformed.
    #[error("malformed RoMON frame: {0}")]
    Malformed(String),
}

/// Discovery advertisement carried in a [`MultiHopRomonFrame`] payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RomonAdvertisement {
    /// Router identity.
    pub identity: String,
    /// Board name.
    pub board: String,
    /// Path cost.
    pub cost: u32,
}

impl RomonAdvertisement {
    /// Encode `u16 identity len | identity | u16 board len | board | u32 cost`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.identity.len() as u16).to_le_bytes());
        out.extend_from_slice(self.identity.as_bytes());
        out.extend_from_slice(&(self.board.len() as u16).to_le_bytes());
        out.extend_from_slice(self.board.as_bytes());
        out.extend_from_slice(&self.cost.to_le_bytes());
        out
    }

    /// Decode an advertisement payload.
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 8 {
            return None;
        }
        let identity_len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let identity_end = 2usize.checked_add(identity_len)?;
        let identity = std::str::from_utf8(data.get(2..identity_end)?)
            .ok()?
            .to_string();

        let board_len_start = identity_end;
        let board_len =
            u16::from_le_bytes([*data.get(board_len_start)?, *data.get(board_len_start + 1)?])
                as usize;
        let board_start = board_len_start + 2;
        let board_end = board_start.checked_add(board_len)?;
        let board = std::str::from_utf8(data.get(board_start..board_end)?)
            .ok()?
            .to_string();

        let cost_start = board_end;
        let cost = u32::from_le_bytes([
            *data.get(cost_start)?,
            *data.get(cost_start + 1)?,
            *data.get(cost_start + 2)?,
            *data.get(cost_start + 3)?,
        ]);
        Some(Self {
            identity,
            board,
            cost,
        })
    }
}

impl MultiHopRomonFrame {
    /// Build a discovery advertisement frame.
    pub fn discovery(
        romon_id: RomonId,
        hops: Vec<RomonId>,
        advertisement: &RomonAdvertisement,
    ) -> Self {
        Self {
            version: crate::romon_mesh::ROMON_MESH_VERSION,
            packet_type: ROMON_TYPE_DISCOVERY,
            ttl: 16,
            src: romon_id,
            dst: romon_id,
            hops,
            inner_proto: 0,
            payload: advertisement.encode(),
        }
    }

    /// Parse the discovery advertisement, if this is a discovery frame.
    pub fn advertisement(&self) -> Option<RomonAdvertisement> {
        if self.packet_type != ROMON_TYPE_DISCOVERY {
            return None;
        }
        RomonAdvertisement::decode(&self.payload)
    }
}

/// Build a source-routed forward frame for `src -> dst` using the mesh table.
pub fn build_forward_frame(
    table: &RomonMeshTable,
    src: RomonId,
    dst: RomonId,
    inner_proto: u16,
    payload: &[u8],
) -> Option<MultiHopRomonFrame> {
    let route = table.resolve_hops(src, dst)?;
    let hops = if route.len() > 2 {
        route[1..route.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    Some(MultiHopRomonFrame {
        version: crate::romon_mesh::ROMON_MESH_VERSION,
        packet_type: ROMON_TYPE_FORWARD,
        ttl: 16,
        src,
        dst,
        hops,
        inner_proto,
        payload: payload.to_vec(),
    })
}

/// Raw Ethernet RoMON listener.
pub struct RomonListener {
    access: L2Access,
    ingress_nic: String,
}

impl RomonListener {
    /// Open the NIC. Fails with [`L2Error::NoPrivilege`] when raw sockets
    /// are unavailable; callers should keep gateway RoMON in that case.
    pub fn open(interface: &str) -> Result<Self, RomonListenerError> {
        Ok(Self {
            access: L2Access::open(interface)?,
            ingress_nic: interface.to_string(),
        })
    }

    /// Local NIC name.
    pub fn ingress_nic(&self) -> &str {
        &self.ingress_nic
    }

    /// Poll one frame (read timeout is 250 ms) and update the mesh table.
    pub fn poll(
        &mut self,
        table: &mut RomonMeshTable,
        now: Instant,
    ) -> Result<Vec<RomonAgent>, RomonListenerError> {
        let Some(frame) = self.access.recv_frame().map_err(RomonListenerError::L2)? else {
            return Ok(Vec::new());
        };
        match ingest_romon_frame(&frame, table, Some(self.ingress_nic.clone()), now) {
            Some(agent) => Ok(vec![agent]),
            None => Ok(Vec::new()),
        }
    }

    /// Encapsulate an inner MAC-Telnet/M2 payload in a source-routed
    /// `0x88BF` frame and send it to the resolved next hop.
    ///
    /// Returns the resolved hop chain when a route exists.
    pub fn forward(
        &mut self,
        table: &RomonMeshTable,
        src: RomonId,
        dst: RomonId,
        inner_proto: u16,
        payload: &[u8],
    ) -> Result<Option<Vec<RomonId>>, RomonListenerError> {
        let Some(frame) = build_forward_frame(table, src, dst, inner_proto, payload) else {
            return Ok(None);
        };
        let route = table.resolve_hops(src, dst).unwrap_or_default();
        self.access
            .send_frame(dst.to_mac(), ROMON_ETHERTYPE, &frame.encode())
            .map_err(RomonListenerError::L2)?;
        Ok(Some(route))
    }

    /// Send a raw RoMON payload to the RoMON multicast MAC.
    pub fn send_discovery(
        &mut self,
        advertisement: &MultiHopRomonFrame,
    ) -> Result<(), RomonListenerError> {
        self.access
            .send_frame(
                romon_multicast_mac(),
                ROMON_ETHERTYPE,
                &advertisement.encode(),
            )
            .map_err(RomonListenerError::L2)
    }
}

/// Process one Ethernet frame into the mesh table.
pub fn ingest_romon_frame(
    frame: &L2Frame,
    table: &mut RomonMeshTable,
    ingress_nic: Option<String>,
    now: Instant,
) -> Option<RomonAgent> {
    if frame.ethertype != ROMON_ETHERTYPE {
        return None;
    }
    let multi = MultiHopRomonFrame::decode(&frame.payload).ok()?;
    let advertisement = multi.advertisement()?;
    let agent = RomonAgent {
        romon_id: multi.src,
        identity: advertisement.identity,
        board: advertisement.board,
        cost: advertisement.cost,
        path: multi.hops.clone(),
        ingress_nic,
    };
    table.record_advertisement(agent.clone(), now);
    Some(agent)
}

/// Parse a raw RoMON payload and return the inner protocol and payload.
pub fn unwrap_forward(frame: &MultiHopRomonFrame) -> Option<(u16, &[u8])> {
    if frame.packet_type == ROMON_TYPE_FORWARD {
        Some((frame.inner_proto, &frame.payload))
    } else {
        None
    }
}

/// Build an Ethernet frame carrying a multi-hop RoMON message.
pub fn romon_ethernet_frame(
    source: MacAddr,
    destination: MacAddr,
    frame: &MultiHopRomonFrame,
) -> Vec<u8> {
    build_ethernet_frame(source, destination, ROMON_ETHERTYPE, &frame.encode())
}

/// Parse an Ethernet frame and then the RoMON packet header.
pub fn parse_discovery_ethernet(frame: &[u8]) -> Option<(RomonId, RomonAdvertisement)> {
    let parsed = parse_ethernet_frame(frame).ok()?;
    if parsed.ethertype != ROMON_ETHERTYPE {
        return None;
    }
    let multi = MultiHopRomonFrame::decode(&parsed.payload).ok()?;
    let advertisement = multi.advertisement()?;
    Some((multi.src, advertisement))
}

/// Legacy RoMON packet helper: parse the version/command header.
pub fn parse_romon_header(payload: &[u8]) -> Option<RomonPacket> {
    RomonPacket::parse(payload).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2::{build_ethernet_frame, parse_ethernet_frame};
    use crate::romon_mesh::INNER_MAC_TELNET;

    fn id(last: u8) -> RomonId {
        RomonId([0x02, 0, 0, 0, 0, last])
    }

    #[test]
    fn advertisement_round_trip() {
        let advertisement = RomonAdvertisement {
            identity: "edge-1".into(),
            board: "hEX".into(),
            cost: 42,
        };
        assert_eq!(
            RomonAdvertisement::decode(&advertisement.encode()),
            Some(advertisement)
        );
        assert_eq!(RomonAdvertisement::decode(&[1, 2, 3]), None);
    }

    #[test]
    fn synthetic_discovery_updates_mesh_table() {
        let now = Instant::now();
        let source_mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let frame = MultiHopRomonFrame::discovery(
            id(9),
            vec![id(5), id(7)],
            &RomonAdvertisement {
                identity: "edge-1".into(),
                board: "hEX".into(),
                cost: 10,
            },
        );
        let ethernet = romon_ethernet_frame(source_mac, romon_multicast_mac(), &frame);
        let parsed = parse_ethernet_frame(&ethernet).unwrap();

        let mut table = RomonMeshTable::new();
        let agent = ingest_romon_frame(&parsed, &mut table, Some("eth0".into()), now).unwrap();
        assert_eq!(agent.romon_id, id(9));
        assert_eq!(agent.identity, "edge-1");
        assert_eq!(agent.ingress_nic.as_deref(), Some("eth0"));
        assert_eq!(table.len(), 1);

        // Hops 5 -> 7 -> 9 resolve from the advertisement.
        assert_eq!(
            table.resolve_hops(id(5), id(9)),
            Some(vec![id(5), id(7), id(9)])
        );
    }

    #[test]
    fn non_romon_and_non_discovery_frames_are_ignored() {
        let now = Instant::now();
        let mut table = RomonMeshTable::new();

        let ipv4 = build_ethernet_frame(
            MacAddr::new(2, 0, 0, 0, 0, 1),
            MacAddr::new(2, 0, 0, 0, 0, 2),
            0x0800,
            &[0u8; 20],
        );
        let parsed = parse_ethernet_frame(&ipv4).unwrap();
        assert!(ingest_romon_frame(&parsed, &mut table, None, now).is_none());

        let forward = MultiHopRomonFrame {
            version: crate::romon_mesh::ROMON_MESH_VERSION,
            packet_type: ROMON_TYPE_FORWARD,
            ttl: 16,
            src: id(1),
            dst: id(2),
            hops: Vec::new(),
            inner_proto: INNER_MAC_TELNET,
            payload: vec![1, 2],
        };
        let ethernet = romon_ethernet_frame(
            MacAddr::new(2, 0, 0, 0, 0, 1),
            romon_multicast_mac(),
            &forward,
        );
        let parsed = parse_ethernet_frame(&ethernet).unwrap();
        assert!(ingest_romon_frame(&parsed, &mut table, None, now).is_none());
        assert_eq!(
            unwrap_forward(&forward),
            Some((INNER_MAC_TELNET, &[1u8, 2][..]))
        );
    }

    #[test]
    fn forward_encapsulates_inner_payload_with_resolved_hops() {
        let now = Instant::now();
        let mut table = RomonMeshTable::new();
        table.record_advertisement(
            RomonAgent {
                romon_id: id(9),
                identity: String::new(),
                board: String::new(),
                cost: 5,
                path: vec![id(5), id(7)],
                ingress_nic: None,
            },
            now,
        );

        let frame = build_forward_frame(&table, id(5), id(9), INNER_MAC_TELNET, b"inner")
            .expect("route exists");
        assert_eq!(frame.packet_type, ROMON_TYPE_FORWARD);
        assert_eq!(frame.hops, vec![id(7)]);
        assert_eq!(frame.inner_proto, INNER_MAC_TELNET);
        assert_eq!(frame.payload, b"inner");

        let decoded = MultiHopRomonFrame::decode(&frame.encode()).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(
            unwrap_forward(&decoded),
            Some((INNER_MAC_TELNET, &b"inner"[..]))
        );
    }

    #[test]
    fn discovery_ethernet_parser_matches_listener() {
        let frame = MultiHopRomonFrame::discovery(
            id(3),
            vec![],
            &RomonAdvertisement {
                identity: "r".into(),
                board: "b".into(),
                cost: 1,
            },
        );
        let ethernet = romon_ethernet_frame(
            MacAddr::new(2, 0, 0, 0, 0, 1),
            romon_multicast_mac(),
            &frame,
        );
        let (romon_id, advertisement) = parse_discovery_ethernet(&ethernet).unwrap();
        assert_eq!(romon_id, id(3));
        assert_eq!(advertisement.cost, 1);
    }
}
