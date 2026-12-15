//! RoMON multi-hop mesh: source-routed frames, mesh table, gateway rows.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    time::{Duration, Instant},
};

use thiserror::Error;

pub use crate::romon::RomonId;

/// Mesh frame version.
pub const ROMON_MESH_VERSION: u8 = 0x01;
/// Maximum hops in one source route.
pub const MAX_HOPS: usize = 16;
/// Inner protocol: MAC-Telnet payload.
pub const INNER_MAC_TELNET: u16 = 0x0001;
/// Inner protocol: Winbox M2 payload.
pub const INNER_WINBOX_M2: u16 = 0x0002;

/// Errors from multi-hop RoMON framing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RomonMeshError {
    /// Frame too short.
    #[error("RoMON frame too short: {0} bytes")]
    TooShort(usize),
    /// Unsupported version.
    #[error("unsupported RoMON mesh version {0}")]
    BadVersion(u8),
    /// Hop count above the maximum.
    #[error("RoMON hop count {0} exceeds {MAX_HOPS}")]
    TooManyHops(usize),
    /// Declared payload longer than available bytes.
    #[error("RoMON payload truncated: declared {declared}, available {available}")]
    Truncated {
        /// Declared payload length.
        declared: usize,
        /// Available bytes.
        available: usize,
    },
}

/// Source-routed RoMON frame carrying an inner MAC-Telnet or M2 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiHopRomonFrame {
    /// Protocol version, `0x01`.
    pub version: u8,
    /// RoMON packet type.
    pub packet_type: u8,
    /// Time to live.
    pub ttl: u8,
    /// Source RoMON id.
    pub src: RomonId,
    /// Destination RoMON id.
    pub dst: RomonId,
    /// Intermediate hops, in order, at most [`MAX_HOPS`].
    pub hops: Vec<RomonId>,
    /// Inner protocol ([`INNER_MAC_TELNET`] or [`INNER_WINBOX_M2`]).
    pub inner_proto: u16,
    /// Encapsulated payload.
    pub payload: Vec<u8>,
}

impl MultiHopRomonFrame {
    /// Build an empty-hop frame.
    pub fn new(src: RomonId, dst: RomonId, inner_proto: u16, payload: Vec<u8>) -> Self {
        Self {
            version: ROMON_MESH_VERSION,
            packet_type: 0,
            ttl: 16,
            src,
            dst,
            hops: Vec::new(),
            inner_proto,
            payload,
        }
    }

    /// Encode the frame.
    ///
    /// Layout: version(1), packet_type(1), ttl(1), hop_count(1),
    /// src(6), dst(6), hops(6*N), inner_proto(2 BE),
    /// payload_len(4 BE), payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.hops.len() * 6 + self.payload.len());
        out.push(self.version);
        out.push(self.packet_type);
        out.push(self.ttl);
        out.push(self.hops.len() as u8);
        out.extend_from_slice(&self.src.octets());
        out.extend_from_slice(&self.dst.octets());
        for hop in &self.hops {
            out.extend_from_slice(&hop.octets());
        }
        out.extend_from_slice(&self.inner_proto.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a frame, rejecting bad versions, oversized hop counts, and
    /// truncated payloads.
    pub fn decode(data: &[u8]) -> Result<Self, RomonMeshError> {
        if data.len() < 20 {
            return Err(RomonMeshError::TooShort(data.len()));
        }
        let version = data[0];
        if version != ROMON_MESH_VERSION {
            return Err(RomonMeshError::BadVersion(version));
        }
        let hop_count = data[3] as usize;
        if hop_count > MAX_HOPS {
            return Err(RomonMeshError::TooManyHops(hop_count));
        }
        let needed = 20 + hop_count * 6;
        if data.len() < needed {
            return Err(RomonMeshError::TooShort(data.len()));
        }
        if data.len() < needed + 6 {
            return Err(RomonMeshError::TooShort(data.len()));
        }
        let src = RomonId(data[4..10].try_into().expect("slice length"));
        let dst = RomonId(data[10..16].try_into().expect("slice length"));
        let mut hops = Vec::with_capacity(hop_count);
        for index in 0..hop_count {
            let start = 16 + index * 6;
            hops.push(RomonId(
                data[start..start + 6].try_into().expect("slice length"),
            ));
        }
        let proto_offset = 16 + hop_count * 6;
        let inner_proto = u16::from_be_bytes([data[proto_offset], data[proto_offset + 1]]);
        let len_offset = proto_offset + 2;
        let declared = u32::from_be_bytes([
            data[len_offset],
            data[len_offset + 1],
            data[len_offset + 2],
            data[len_offset + 3],
        ]) as usize;
        let payload_start = len_offset + 4;
        let available = data.len() - payload_start;
        if declared > available {
            return Err(RomonMeshError::Truncated {
                declared,
                available,
            });
        }

        Ok(Self {
            version,
            packet_type: data[1],
            ttl: data[2],
            src,
            dst,
            hops,
            inner_proto,
            payload: data[payload_start..payload_start + declared].to_vec(),
        })
    }
}

/// One RoMON agent advertised by a gateway or an L2 advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RomonAgent {
    /// RoMON id.
    pub romon_id: RomonId,
    /// Router identity.
    pub identity: String,
    /// Board name.
    pub board: String,
    /// Advertised path cost.
    pub cost: u32,
    /// Intermediate hop chain, if advertised.
    pub path: Vec<RomonId>,
    /// Local NIC that received the advertisement.
    pub ingress_nic: Option<String>,
}

impl RomonAgent {
    /// Display hop chain, e.g. `GW -> AA:... -> BB:...`.
    pub fn hop_display(&self) -> String {
        let mut parts = Vec::new();
        for hop in &self.path {
            parts.push(hop.to_string());
        }
        parts.push(self.romon_id.to_string());
        parts.join(" -> ")
    }
}

/// One mesh table entry with freshness.
#[derive(Debug, Clone)]
pub struct RomonMeshEntry {
    /// Agent data.
    pub agent: RomonAgent,
    /// Last time heard.
    pub last_seen: Instant,
}

/// Table of RoMON agents used for hop resolution.
#[derive(Debug, Default)]
pub struct RomonMeshTable {
    entries: HashMap<RomonId, RomonMeshEntry>,
}

impl RomonMeshTable {
    /// Empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or refresh an advertisement. Lower cost wins for equal ids.
    pub fn record_advertisement(&mut self, agent: RomonAgent, now: Instant) {
        match self.entries.get(&agent.romon_id) {
            Some(existing) if existing.agent.cost < agent.cost => {
                let entry = self.entries.get_mut(&agent.romon_id).expect("checked");
                entry.last_seen = now;
            }
            _ => {
                self.entries.insert(
                    agent.romon_id,
                    RomonMeshEntry {
                        agent,
                        last_seen: now,
                    },
                );
            }
        }
    }

    /// Number of tracked agents.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All agents.
    pub fn agents(&self) -> impl Iterator<Item = &RomonAgent> {
        self.entries.values().map(|entry| &entry.agent)
    }

    /// Remove stale advertisements.
    pub fn prune(&mut self, max_age: Duration, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= max_age);
        before - self.entries.len()
    }

    /// Resolve the lowest-cost hop chain from `source` to `destination`.
    ///
    /// The graph is built from advertised paths: consecutive path members
    /// are linked, and the final path member links to the agent id. Edge
    /// weight is the advertising agent's cost.
    pub fn resolve_hops(&self, source: RomonId, destination: RomonId) -> Option<Vec<RomonId>> {
        let mut adjacency: HashMap<RomonId, Vec<(RomonId, u32)>> = HashMap::new();
        for agent in self.agents() {
            let mut chain = agent.path.clone();
            chain.push(agent.romon_id);
            for pair in chain.windows(2) {
                adjacency
                    .entry(pair[0])
                    .or_default()
                    .push((pair[1], agent.cost));
            }
        }

        let mut distances: HashMap<RomonId, u32> = HashMap::from([(source, 0)]);
        let mut previous: HashMap<RomonId, RomonId> = HashMap::new();
        let mut heap = BinaryHeap::from([Reverse((0u32, source))]);

        while let Some(Reverse((distance, node))) = heap.pop() {
            if node == destination {
                break;
            }
            if distance > *distances.get(&node).unwrap_or(&u32::MAX) {
                continue;
            }
            for (next, weight) in adjacency.get(&node).into_iter().flatten() {
                let candidate = distance.saturating_add(*weight);
                if candidate < *distances.get(next).unwrap_or(&u32::MAX) {
                    distances.insert(*next, candidate);
                    previous.insert(*next, node);
                    heap.push(Reverse((candidate, *next)));
                }
            }
        }

        if !distances.contains_key(&destination) {
            return None;
        }

        let mut route = vec![destination];
        let mut cursor = destination;
        while let Some(parent) = previous.get(&cursor) {
            route.push(*parent);
            cursor = *parent;
        }
        route.reverse();
        Some(route)
    }
}

/// Parse `/tool/romon/discover` or `/tool/romon/neighbor/print` rows.
pub fn parse_gateway_romon_rows(
    rows: &[rustbox_protocol::session::RosAttributes],
) -> Vec<RomonAgent> {
    let mut agents = Vec::new();
    for row in rows {
        let id_text = row
            .get("address")
            .or_else(|| row.get("romon-id"))
            .or_else(|| row.get(".id"));
        let Some(id_text) = id_text else {
            continue;
        };
        let Ok(romon_id) = id_text.parse::<RomonId>() else {
            continue;
        };
        let cost = row
            .get("cost")
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let path = row
            .get("path")
            .map(|value| {
                value
                    .split([',', ' ', '>'])
                    .filter_map(|part| part.trim().parse::<RomonId>().ok())
                    .collect()
            })
            .unwrap_or_default();
        agents.push(RomonAgent {
            romon_id,
            identity: row.get("identity").cloned().unwrap_or_default(),
            board: row.get("board").cloned().unwrap_or_default(),
            cost,
            path,
            ingress_nic: None,
        });
    }
    agents
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(last: u8) -> RomonId {
        RomonId([0x02, 0, 0, 0, 0, last])
    }

    #[test]
    fn multi_hop_frame_round_trip() {
        let frame = MultiHopRomonFrame {
            version: ROMON_MESH_VERSION,
            packet_type: 3,
            ttl: 12,
            src: id(1),
            dst: id(9),
            hops: vec![id(2), id(3), id(4)],
            inner_proto: INNER_WINBOX_M2,
            payload: b"M2payload".to_vec(),
        };
        let encoded = frame.encode();
        let decoded = MultiHopRomonFrame::decode(&encoded).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.hops.len(), 3);
    }

    #[test]
    fn frame_rejects_truncation_and_oversized_hops() {
        let frame = MultiHopRomonFrame::new(id(1), id(2), INNER_MAC_TELNET, vec![1, 2, 3]);
        let encoded = frame.encode();
        for cut in 0..encoded.len() {
            assert!(MultiHopRomonFrame::decode(&encoded[..cut]).is_err());
        }

        let mut bad = encoded.clone();
        bad[3] = (MAX_HOPS + 1) as u8;
        assert!(matches!(
            MultiHopRomonFrame::decode(&bad).unwrap_err(),
            RomonMeshError::TooManyHops(_)
        ));

        let mut bad_version = encoded;
        bad_version[0] = 9;
        assert!(matches!(
            MultiHopRomonFrame::decode(&bad_version).unwrap_err(),
            RomonMeshError::BadVersion(9)
        ));
    }

    #[test]
    fn mesh_resolves_lowest_cost_path() {
        let now = Instant::now();
        let source = id(1);
        let destination = id(9);
        let mut table = RomonMeshTable::new();

        // Expensive direct route.
        table.record_advertisement(
            RomonAgent {
                romon_id: destination,
                identity: "direct".into(),
                board: String::new(),
                cost: 100,
                path: vec![source],
                ingress_nic: None,
            },
            now,
        );
        // Cheaper two-hop route.
        table.record_advertisement(
            RomonAgent {
                romon_id: id(5),
                identity: "mid".into(),
                board: String::new(),
                cost: 10,
                path: vec![source],
                ingress_nic: None,
            },
            now,
        );
        table.record_advertisement(
            RomonAgent {
                romon_id: destination,
                identity: "two-hop".into(),
                board: String::new(),
                cost: 10,
                path: vec![id(5)],
                ingress_nic: None,
            },
            now,
        );

        let route = table.resolve_hops(source, destination).unwrap();
        assert_eq!(route, vec![source, id(5), destination]);
    }

    #[test]
    fn mesh_prunes_aged_entries() {
        let now = Instant::now();
        let mut table = RomonMeshTable::new();
        table.record_advertisement(
            RomonAgent {
                romon_id: id(4),
                identity: String::new(),
                board: String::new(),
                cost: 1,
                path: Vec::new(),
                ingress_nic: None,
            },
            now,
        );
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.prune(Duration::from_secs(30), now + Duration::from_secs(31)),
            1
        );
        assert!(table.is_empty());
    }

    #[test]
    fn gateway_rows_parse() {
        let rows = vec![
            HashMap::from([
                ("address".to_string(), "AA:BB:CC:DD:EE:01".to_string()),
                ("identity".to_string(), "edge-1".to_string()),
                ("board".to_string(), "hEX".to_string()),
                ("cost".to_string(), "10".to_string()),
                (
                    "path".to_string(),
                    "AA:BB:CC:DD:EE:02,AA:BB:CC:DD:EE:03".to_string(),
                ),
            ]),
            HashMap::from([
                ("romon-id".to_string(), "AA:BB:CC:DD:EE:04".to_string()),
                ("cost".to_string(), "5".to_string()),
            ]),
            HashMap::from([("address".to_string(), "not-a-mac".to_string())]),
        ];

        let agents = parse_gateway_romon_rows(&rows);
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].romon_id.to_string(), "aa:bb:cc:dd:ee:01");
        assert_eq!(agents[0].path.len(), 2);
        assert_eq!(agents[1].cost, 5);
        assert!(agents[0].hop_display().contains("aa:bb:cc:dd:ee:01"));
    }
}
