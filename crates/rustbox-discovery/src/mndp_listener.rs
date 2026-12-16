//! MNDP discovery listener and neighbor aggregation.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use rustbox_protocol::mndp::{encode_request, parse_mndp, MndpPacket, MNDP_PORT};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
};

/// How often a discovery request is broadcast.
pub const REQUEST_INTERVAL: Duration = Duration::from_secs(30);

/// Neighbors not heard from for this long are expired.
pub const NEIGHBOR_MAX_AGE: Duration = Duration::from_secs(180);

/// Errors while preparing the MNDP socket.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// The UDP socket could not be created or configured.
    #[error("failed to configure MNDP socket: {0}")]
    Socket(#[source] std::io::Error),
    /// Binding to the MNDP port failed (another discovery process?).
    #[error("failed to bind MNDP socket on 0.0.0.0:{MNDP_PORT}: {0}")]
    Bind(#[source] std::io::Error),
    /// The socket could not be registered with the tokio runtime.
    #[error("failed to register MNDP socket with tokio: {0}")]
    Runtime(#[source] std::io::Error),
}

/// Events emitted by a running [`MndpDiscovery`].
#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// A neighbor announcement was seen or refreshed.
    Neighbor(Box<NeighborRecord>),
    /// A neighbor was not heard from within [`NEIGHBOR_MAX_AGE`].
    Expired(NeighborKey),
    /// A datagram could not be parsed.
    Malformed { source: SocketAddr, error: String },
    /// Socket-level failure; discovery keeps running.
    Error { message: String },
}

/// Stable identity of a neighbor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NeighborKey {
    /// Preferred key: the interface MAC address.
    Mac([u8; 6]),
    /// Fallback when no MAC TLV is present.
    Identity(String),
    /// Last resort: the source IP.
    Source(IpAddr),
}

/// Aggregated view of one discovered router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborRecord {
    /// Stable key.
    pub key: NeighborKey,
    /// Interface MAC address.
    pub mac: Option<[u8; 6]>,
    /// Router identity.
    pub identity: Option<String>,
    /// RouterOS version.
    pub version: Option<String>,
    /// Platform.
    pub platform: Option<String>,
    /// Board name.
    pub board: Option<String>,
    /// Software ID.
    pub software_id: Option<String>,
    /// Sending interface.
    pub interface_name: Option<String>,
    /// Uptime in seconds.
    pub uptime_secs: Option<u32>,
    /// Known IPv4 addresses.
    pub ipv4: Vec<Ipv4Addr>,
    /// Known IPv6 addresses.
    pub ipv6: Vec<std::net::Ipv6Addr>,
    /// Last source address.
    pub source: SocketAddr,
    /// Local NIC that received the announcement.
    pub ingress_interface: Option<String>,
    /// First time seen.
    pub first_seen: Instant,
    /// Last time seen.
    pub last_seen: Instant,
}

impl NeighborRecord {
    fn new(key: NeighborKey, source: SocketAddr, now: Instant) -> Self {
        Self {
            key,
            mac: None,
            identity: None,
            version: None,
            platform: None,
            board: None,
            software_id: None,
            interface_name: None,
            uptime_secs: None,
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            source,
            ingress_interface: None,
            first_seen: now,
            last_seen: now,
        }
    }

    /// Human-readable label for tables.
    pub fn label(&self) -> String {
        self.identity
            .clone()
            .or_else(|| self.mac.map(format_mac))
            .unwrap_or_else(|| self.source.ip().to_string())
    }

    /// MAC formatted as `AA:BB:CC:DD:EE:FF`.
    pub fn mac_string(&self) -> Option<String> {
        self.mac.map(format_mac)
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|octet| format!("{octet:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Local NIC that owns the subnet of `source`, if any.
pub fn ingress_interface(source: IpAddr) -> Option<String> {
    #[cfg(feature = "packet")]
    {
        pnet_datalink::interfaces()
            .into_iter()
            .find(|interface| {
                interface
                    .ips
                    .iter()
                    .any(|network| ip_in_network(network.ip(), network.prefix(), source))
            })
            .map(|interface| interface.name)
    }
    #[cfg(not(feature = "packet"))]
    {
        let _ = source;
        None
    }
}

#[cfg_attr(not(feature = "packet"), allow(dead_code))]
fn ip_in_network(network: IpAddr, prefix: u8, candidate: IpAddr) -> bool {
    match (network, candidate) {
        (IpAddr::V4(network), IpAddr::V4(candidate)) => {
            let mask = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
            (u32::from(network) & mask) == (u32::from(candidate) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(candidate)) => {
            let mask = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
            (u128::from(network) & mask) == (u128::from(candidate) & mask)
        }
        _ => false,
    }
}

/// Live neighbor table keyed by [`NeighborKey`].
#[derive(Debug, Default)]
pub struct NeighborTable {
    entries: HashMap<NeighborKey, NeighborRecord>,
}

impl NeighborTable {
    /// Create an empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge an announcement into the table and return the updated row.
    pub fn apply(
        &mut self,
        packet: &MndpPacket,
        source: SocketAddr,
        ingress_interface: Option<String>,
        now: Instant,
    ) -> NeighborRecord {
        let info = &packet.info;
        let key = if let Some(mac) = info.mac {
            NeighborKey::Mac(mac)
        } else if let Some(identity) = info.identity.clone() {
            NeighborKey::Identity(identity)
        } else {
            NeighborKey::Source(source.ip())
        };

        let entry = self
            .entries
            .entry(key.clone())
            .or_insert_with(|| NeighborRecord::new(key, source, now));

        entry.mac = info.mac.or(entry.mac);
        entry.identity = info.identity.clone().or_else(|| entry.identity.clone());
        entry.version = info.version.clone().or_else(|| entry.version.clone());
        entry.platform = info.platform.clone().or_else(|| entry.platform.clone());
        entry.board = info.board.clone().or_else(|| entry.board.clone());
        entry.software_id = info
            .software_id
            .clone()
            .or_else(|| entry.software_id.clone());
        entry.interface_name = info
            .interface_name
            .clone()
            .or_else(|| entry.interface_name.clone());
        entry.uptime_secs = info.uptime_secs.or(entry.uptime_secs);
        entry.source = source;
        if ingress_interface.is_some() {
            entry.ingress_interface = ingress_interface;
        }
        entry.last_seen = now;

        for address in &info.ipv4 {
            if !entry.ipv4.contains(address) {
                entry.ipv4.push(*address);
            }
        }
        for address in &info.ipv6 {
            if !entry.ipv6.contains(address) {
                entry.ipv6.push(*address);
            }
        }

        entry.clone()
    }

    /// Remove entries older than `max_age` and return their keys.
    pub fn prune(&mut self, max_age: Duration, now: Instant) -> Vec<NeighborKey> {
        let expired: Vec<NeighborKey> = self
            .entries
            .iter()
            .filter(|(_, record)| now.saturating_duration_since(record.last_seen) > max_age)
            .map(|(key, _)| key.clone())
            .collect();

        for key in &expired {
            self.entries.remove(key);
        }
        expired
    }

    /// Current rows.
    pub fn records(&self) -> impl Iterator<Item = &NeighborRecord> {
        self.entries.values()
    }

    /// Number of tracked neighbors.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no neighbor is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bind the MNDP UDP socket with address reuse and broadcast enabled.
pub fn bind_mndp_socket() -> Result<std::net::UdpSocket, DiscoveryError> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(DiscoveryError::Socket)?;
    socket
        .set_reuse_address(true)
        .map_err(DiscoveryError::Socket)?;
    socket.set_broadcast(true).map_err(DiscoveryError::Socket)?;
    socket
        .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MNDP_PORT).into())
        .map_err(DiscoveryError::Bind)?;
    socket
        .set_nonblocking(true)
        .map_err(DiscoveryError::Socket)?;
    Ok(socket.into())
}

/// Async MNDP discovery engine.
pub struct MndpDiscovery {
    socket: UdpSocket,
    broadcast: SocketAddr,
}

impl MndpDiscovery {
    /// Bind and configure the discovery socket.
    pub async fn bind() -> Result<Self, DiscoveryError> {
        let std_socket = bind_mndp_socket()?;
        let socket = UdpSocket::from_std(std_socket).map_err(DiscoveryError::Runtime)?;
        Ok(Self {
            socket,
            broadcast: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, MNDP_PORT)),
        })
    }

    /// Broadcast a discovery request.
    pub async fn send_request(&self) -> std::io::Result<()> {
        self.socket
            .send_to(&encode_request(), self.broadcast)
            .await
            .map(|_| ())
    }

    /// Receive and parse one announcement.
    pub async fn recv_packet(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<Option<(MndpPacket, SocketAddr)>> {
        let (len, source) = self.socket.recv_from(buf).await?;
        match parse_mndp(&buf[..len]) {
            Ok(packet) => Ok(Some((packet, source))),
            Err(err) => {
                tracing::debug!(%source, %err, "ignoring malformed MNDP datagram");
                Ok(None)
            }
        }
    }

    /// Run discovery until `shutdown` flips to `true`.
    ///
    /// Events are dropped rather than blocking when the UI channel is full;
    /// the next announcement refreshes the same neighbor.
    pub async fn run(
        self,
        events: mpsc::Sender<DiscoveryEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut table = NeighborTable::new();
        let mut buf = vec![0u8; 2048];
        let mut ticker = tokio::time::interval(REQUEST_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if let Err(err) = self.send_request().await {
                        let _ = events.try_send(DiscoveryEvent::Error {
                            message: format!("MNDP broadcast failed: {err}"),
                        });
                    }
                    for key in table.prune(NEIGHBOR_MAX_AGE, Instant::now()) {
                        let _ = events.try_send(DiscoveryEvent::Expired(key));
                    }
                }
                received = self.socket.recv_from(&mut buf) => {
                    match received {
                        Ok((len, source)) => match parse_mndp(&buf[..len]) {
                            Ok(packet) if !packet.request => {
                                let record = table.apply(
                                    &packet,
                                    source,
                                    ingress_interface(source.ip()),
                                    Instant::now(),
                                );
                                let _ = events.try_send(DiscoveryEvent::Neighbor(Box::new(record)));
                            }
                            Ok(_) => {}
                            Err(err) => {
                                let _ = events.try_send(DiscoveryEvent::Malformed {
                                    source,
                                    error: err.to_string(),
                                });
                            }
                        },
                        Err(err) => {
                            let _ = events.try_send(DiscoveryEvent::Error {
                                message: format!("MNDP receive failed: {err}"),
                            });
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_protocol::mndp::parse_mndp;

    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn packet(tlvs: &[(u16, &[u8])]) -> MndpPacket {
        let mut data = vec![1, 2, 3, 4];
        for (kind, value) in tlvs {
            data.extend(tlv(*kind, value));
        }
        parse_mndp(&data).unwrap()
    }

    fn source() -> SocketAddr {
        "192.168.88.1:5678".parse().unwrap()
    }

    #[test]
    fn merges_announcements_by_mac() {
        let now = Instant::now();
        let mut table = NeighborTable::new();

        let first = packet(&[
            (1, &[0x48, 0xA9, 0x8B, 0x00, 0x11, 0x22]),
            (5, b"core-router"),
            (17, &[192, 168, 88, 1]),
            (10, &[0x10, 0x00, 0x00, 0x00]),
        ]);
        let row = table.apply(&first, source(), None, now);
        assert_eq!(
            row.key,
            NeighborKey::Mac([0x48, 0xA9, 0x8B, 0x00, 0x11, 0x22])
        );
        assert_eq!(row.identity.as_deref(), Some("core-router"));
        assert_eq!(row.ipv4, vec![Ipv4Addr::new(192, 168, 88, 1)]);
        assert_eq!(row.uptime_secs, Some(16));

        // Second announcement has no identity and adds an IPv6 address.
        let second = packet(&[
            (1, &[0x48, 0xA9, 0x8B, 0x00, 0x11, 0x22]),
            (15, &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]),
        ]);
        let row = table.apply(&second, source(), None, now + Duration::from_secs(1));
        assert_eq!(table.len(), 1);
        assert_eq!(row.identity.as_deref(), Some("core-router"));
        assert_eq!(row.ipv6.len(), 1);
        assert_eq!(row.first_seen, now);
        assert_eq!(row.last_seen, now + Duration::from_secs(1));
    }

    #[test]
    fn deduplicates_repeated_addresses() {
        let now = Instant::now();
        let mut table = NeighborTable::new();
        let announcement = packet(&[(1, &[0, 0, 0, 0, 0, 1]), (17, &[10, 0, 0, 1])]);

        table.apply(&announcement, source(), None, now);
        let row = table.apply(&announcement, source(), None, now);
        assert_eq!(row.ipv4, vec![Ipv4Addr::new(10, 0, 0, 1)]);
    }

    #[test]
    fn fallback_key_uses_source_ip() {
        let now = Instant::now();
        let mut table = NeighborTable::new();
        let row = table.apply(&packet(&[(7, b"7.20.8")]), source(), None, now);
        assert_eq!(
            row.key,
            NeighborKey::Source(IpAddr::V4(Ipv4Addr::new(192, 168, 88, 1)))
        );
    }

    #[test]
    fn ip_in_network_matches_prefixes() {
        use std::net::Ipv6Addr;
        assert!(ip_in_network(
            IpAddr::V4(Ipv4Addr::new(192, 168, 88, 1)),
            24,
            IpAddr::V4(Ipv4Addr::new(192, 168, 88, 55))
        ));
        assert!(!ip_in_network(
            IpAddr::V4(Ipv4Addr::new(192, 168, 88, 1)),
            24,
            IpAddr::V4(Ipv4Addr::new(192, 168, 89, 55))
        ));
        assert!(ip_in_network(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            128,
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        ));
        assert!(!ip_in_network(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            8,
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        ));
    }

    #[test]
    fn prunes_stale_neighbors_only() {
        let now = Instant::now();
        let mut table = NeighborTable::new();
        table.apply(&packet(&[(1, &[0, 0, 0, 0, 0, 1])]), source(), None, now);
        table.apply(
            &packet(&[(1, &[0, 0, 0, 0, 0, 2])]),
            source(),
            None,
            now + Duration::from_secs(100),
        );

        let expired = table.prune(Duration::from_secs(50), now + Duration::from_secs(120));
        assert_eq!(expired, vec![NeighborKey::Mac([0, 0, 0, 0, 0, 1])]);
        assert_eq!(table.len(), 1);
    }
}
