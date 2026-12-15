//! Tokio-side work for the MDI workspace.
//!
//! Every operation runs on the shared tokio runtime and reports back to the
//! egui thread through an unbounded channel. The render loop never awaits.

use std::{sync::Arc, time::Duration};

use rustbox_discovery::{parse_gateway_romon_rows, RomonAgent};
use rustbox_protocol::{
    backoff::{ReconnectPolicy, SessionState},
    capsman::{
        capsman_paths, CapsmanProvisioning, CapsmanRadio, CapsmanRegistration, CapsmanStatus,
    },
    commands::{
        ArpRow, BridgePortRow, BridgeRow, DhcpLease, DnsStaticRow, FileRow, FirewallChain,
        FirewallRule, Ipv6AddressRow, Ipv6NeighborRow, Ipv6RouteRow, PackageRow, RouterboardInfo,
        WifiInterfaceRow, WifiRegistrationRow, WireGuardInterface, WireGuardPeer,
    },
    diagnostics::{PingRow, QueueRow, TorchRow, TracerouteRow},
    m2::M2Catalog,
    m2_session::JgCatalog,
    routing::{
        bgp_connection_path, bgp_session_path, ospf_paths, routes_path, BgpSession, OspfArea,
        OspfInstance, OspfNeighbor, UnifiedRoute,
    },
    session::{ApiReply, Credentials, RouterOsSession, SessionError, TlsPolicy},
    transport::M2Transport,
    transport::RouterBackend,
    version::RouterVersion,
};
use rustbox_storage::CatalogCache;
use tokio::{
    runtime::Handle,
    sync::mpsc::{UnboundedReceiver, UnboundedSender},
};
use tokio_util::sync::CancellationToken;

use crate::{
    model::{
        traffic_from_record, AddressRow, InterfaceRow, LogRow, RouteRow, Telemetry, TrafficMap,
    },
    terminal::TerminalTransport,
};

/// Which data set to reload after a mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshKind {
    /// Interfaces table.
    Interfaces,
    /// IP address table.
    Addresses,
    /// IP route table.
    Routes,
    /// DHCP lease table.
    DhcpLeases,
    /// Bridge table.
    Bridges,
    /// Bridge port table.
    BridgePorts,
    /// File table.
    Files,
    /// Firewall filter table.
    FirewallFilter,
    /// Firewall NAT table.
    FirewallNat,
    /// Firewall mangle table.
    FirewallMangle,
    /// Simple queue table.
    Queues,
    /// WireGuard interfaces and peers.
    Wireguard,
    /// ARP and static DNS tables.
    ArpDns,
    /// Backup files, packages, and routerboard firmware.
    Backup,
    /// IPv6 addresses, routes, and neighbors.
    Ipv6,
    /// WiFi/wireless interfaces and registration table.
    Wifi,
    /// Routing RIB, BGP sessions and OSPF tables.
    Routing,
    /// CapsMAN controller tables.
    Capsman,
}

/// Messages from tokio tasks to the egui thread.
pub enum UiEvent {
    /// A session is ready.
    Connected {
        /// Multiplexed backend (API or M2).
        session: Arc<dyn RouterBackend>,
    },
    /// Interface table snapshot.
    Interfaces(Vec<InterfaceRow>),
    /// Live per-interface bit rates.
    Traffic(TrafficMap),
    /// Address table snapshot.
    Addresses(Vec<AddressRow>),
    /// Route table snapshot.
    Routes(Vec<RouteRow>),
    /// Firewall table snapshot.
    Firewall(Vec<FirewallRule>, FirewallChain),
    /// DHCP lease table snapshot.
    DhcpLeases(Vec<DhcpLease>),
    /// Bridge table snapshot.
    Bridges(Vec<BridgeRow>),
    /// Bridge port table snapshot.
    BridgePorts(Vec<BridgePortRow>),
    /// File table snapshot.
    Files(Vec<FileRow>),
    /// Router log table snapshot.
    Logs(Vec<LogRow>),
    /// A terminal transport finished connecting.
    TerminalReady(Box<dyn TerminalTransport>),
    /// A terminal transport could not be created.
    TerminalFailed(String),
    /// A saved password arrived from the keychain.
    PasswordLoaded(secrecy::SecretString),
    /// TLS certificate needs a TOFU decision.
    TlsPrompt {
        /// Fingerprint presented by the router.
        observed: String,
        /// Fingerprint already pinned, if any.
        expected: Option<String>,
    },
    /// Exported RouterOS config text.
    Exported(String),
    /// One-line status message.
    Toast(String),
    /// Reload one table.
    Refresh(RefreshKind),
    /// The session ended.
    Disconnected(String),
    /// Session lifecycle changed (connecting / reconnecting / dead).
    SessionState(SessionState),
    /// One streaming torch flow row.
    TorchRow(TorchRow),
    /// The torch stream ended.
    TorchStopped,
    /// One streaming ping reply row.
    PingReply(PingRow),
    /// The ping stream ended.
    PingStopped,
    /// One streaming traceroute hop row.
    TraceRow(TracerouteRow),
    /// The traceroute stream ended.
    TraceStopped,
    /// Simple queue table snapshot.
    Queues(Vec<QueueRow>),
    /// Safe Mode state changed.
    SafeMode(bool),
    /// RoMON agents returned by a gateway.
    RomonAgents(Vec<RomonAgent>),
    /// Trace handle for a Winbox M2 session.
    M2TraceHandle(rustbox_protocol::m2_session::M2TraceHandle),
    /// WireGuard tables.
    Wireguard {
        /// Interfaces.
        interfaces: Vec<WireGuardInterface>,
        /// Peers.
        peers: Vec<WireGuardPeer>,
    },
    /// ARP and static DNS tables.
    ArpDns {
        /// ARP entries.
        arp: Vec<ArpRow>,
        /// Static DNS entries.
        dns: Vec<DnsStaticRow>,
    },
    /// Backup files, packages, and firmware.
    BackupState {
        /// `.backup` files.
        backups: Vec<FileRow>,
        /// Installed packages.
        packages: Vec<PackageRow>,
        /// Routerboard firmware info.
        routerboard: RouterboardInfo,
    },
    /// IPv6 tables.
    Ipv6 {
        /// Addresses.
        addresses: Vec<Ipv6AddressRow>,
        /// Routes.
        routes: Vec<Ipv6RouteRow>,
        /// Neighbors.
        neighbors: Vec<Ipv6NeighborRow>,
    },
    /// WiFi tables.
    Wifi {
        /// Interfaces.
        interfaces: Vec<WifiInterfaceRow>,
        /// Registration table.
        registrations: Vec<WifiRegistrationRow>,
        /// Which API generation answered (`wifi` or `wireless`).
        generation: String,
    },
    /// Routing tables.
    Routing {
        /// Unified RIB.
        routes: Vec<UnifiedRoute>,
        /// BGP sessions.
        bgp: Vec<BgpSession>,
        /// OSPF instances.
        ospf_instances: Vec<OspfInstance>,
        /// OSPF areas.
        ospf_areas: Vec<OspfArea>,
        /// OSPF neighbors.
        ospf_neighbors: Vec<OspfNeighbor>,
        /// Detected RouterOS generation.
        version: RouterVersion,
    },
    /// CapsMAN tables.
    Capsman {
        /// Controller status.
        status: CapsmanStatus,
        /// Managed radios.
        radios: Vec<CapsmanRadio>,
        /// Connected clients.
        registrations: Vec<CapsmanRegistration>,
        /// Provisioning rules.
        provisioning: Vec<CapsmanProvisioning>,
        /// API generation (`wifi` or `wireless`).
        generation: String,
    },
    /// `/export terse` output for the Config Diff window (0 left, 1 right).
    ConfigExport {
        /// Which side requested it.
        side: u8,
        /// Export text.
        text: String,
    },
}

/// Commands accepted by the session supervisor.
#[derive(Debug)]
pub enum SupervisorCmd {
    /// User asked to disconnect; stop reconnecting.
    Cancel,
}

/// Connect, authenticate, supervise, and auto-reconnect.
///
/// Returns a sender the UI uses to cancel. Emits `Connected` for every
/// successful (re)connection, `SessionState` while reconnecting, and
/// `Disconnected` when the user cancels or attempts are exhausted.
pub struct ConnectSpec {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub tls_fingerprint: Option<String>,
    pub username: String,
    pub password: String,
}

pub fn spawn_supervisor(
    runtime: &Handle,
    spec: ConnectSpec,
    events: UnboundedSender<UiEvent>,
) -> UnboundedSender<SupervisorCmd> {
    let ConnectSpec {
        host,
        port,
        tls,
        tls_fingerprint,
        username,
        password,
    } = spec;
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();

    runtime.spawn(async move {
        let mut policy = ReconnectPolicy::new();
        let _ = events.send(UiEvent::SessionState(SessionState::Connecting));

        'connect_loop: loop {
            let credentials = Credentials::new(username.clone(), password.clone());
            let attempt = if tls {
                RouterOsSession::connect_tls(
                    &host,
                    port,
                    credentials,
                    TlsPolicy::Tofu {
                        expected_fingerprint: tls_fingerprint.clone(),
                    },
                )
                .await
            } else {
                RouterOsSession::connect(&host, port, credentials).await
            };

            let session = match attempt {
                Ok(session) => {
                    let session = Arc::new(session);
                    let backend: Arc<dyn RouterBackend> = session.clone();
                    if let Ok(Ok(records)) = tokio::time::timeout(
                        Duration::from_secs(5),
                        query(
                            &backend,
                            vec![
                                b"/system/resource/print".to_vec(),
                                b"=.proplist=version".to_vec(),
                            ],
                        ),
                    )
                    .await
                    {
                        if let Some(version) =
                            records.first().and_then(|record| record.get("version"))
                        {
                            session.set_router_version(RouterVersion::detect(version));
                        }
                    }
                    let _ = policy.on_connected();
                    let _ = events.send(UiEvent::SessionState(SessionState::Connected));
                    let _ = events.send(UiEvent::Connected { session: backend });
                    match last_session(&session, &mut cmd_rx).await {
                        HealthOutcome::Cancelled => {
                            let _ = events
                                .send(UiEvent::Disconnected(String::from("cancelled by user")));
                            return;
                        }
                        HealthOutcome::Failed(reason) => {
                            let _ = events.send(UiEvent::SafeMode(false));
                            reason
                        }
                    }
                }
                Err(err) => {
                    if let SessionError::TlsFingerprint { observed, expected } = &err {
                        let _ = events.send(UiEvent::TlsPrompt {
                            observed: observed.clone(),
                            expected: expected.clone(),
                        });
                        return;
                    }
                    let _ =
                        events.send(UiEvent::Toast(format!("connection attempt failed: {err}")));
                    err.to_string()
                }
            };

            // Connection lost: back off, unless the user cancels.
            let state = policy.on_failure(&session);
            let _ = events.send(UiEvent::SessionState(state.clone()));
            match state {
                SessionState::Dead { reason } => {
                    let _ = events.send(UiEvent::Disconnected(reason));
                    return;
                }
                SessionState::Reconnecting { retry_after, .. } => {
                    tokio::select! {
                        cmd = cmd_rx.recv() => {
                            if matches!(cmd, Some(SupervisorCmd::Cancel) | None) {
                                let _ = policy.on_cancel();
                                let _ = events.send(UiEvent::Disconnected(String::from(
                                    "cancelled by user",
                                )));
                                return;
                            }
                        }
                        _ = tokio::time::sleep(retry_after) => {
                            continue 'connect_loop;
                        }
                    }
                }
                _ => continue 'connect_loop,
            }
        }
    });

    cmd_tx
}

enum HealthOutcome {
    Cancelled,
    Failed(String),
}

async fn last_session(
    session: &RouterOsSession,
    cmd_rx: &mut UnboundedReceiver<SupervisorCmd>,
) -> HealthOutcome {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                return match cmd {
                    Some(SupervisorCmd::Cancel) | None => HealthOutcome::Cancelled,
                };
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                let health = tokio::time::timeout(
                    Duration::from_secs(5),
                    async {
                        let mut stream = session
                            .execute(vec![
                                b"/system/identity/print".to_vec(),
                                b"=.proplist=name".to_vec(),
                            ])
                            .await
                            .map_err(|err| SessionError::Io(std::io::Error::other(err.to_string())))?;
                        stream.collect().await
                    },
                )
                .await;
                match health {
                    Ok(Ok(_)) => continue,
                    Ok(Err(err)) => return HealthOutcome::Failed(err.to_string()),
                    Err(_) => return HealthOutcome::Failed(String::from("health check timeout")),
                }
            }
        }
    }
}

async fn query(
    session: &Arc<dyn RouterBackend>,
    words: Vec<Vec<u8>>,
) -> Result<Vec<rustbox_protocol::session::RosAttributes>, SessionError> {
    let mut stream = session
        .execute(words)
        .await
        .map_err(|err| SessionError::Io(std::io::Error::other(err.to_string())))?;
    let mut records = Vec::new();
    while let Some(reply) = stream.next().await {
        match reply {
            ApiReply::Record(attributes) => records.push(attributes),
            ApiReply::Done { .. } => break,
            ApiReply::Error(err) => {
                return Err(SessionError::Protocol(err));
            }
        }
    }
    Ok(records)
}

async fn sleep_or_cancel(cancel: &CancellationToken, duration: Duration) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(duration) => true,
    }
}

/// Poll `/system/resource/print` every second while the tab is alive.
pub fn spawn_telemetry(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    _events: UnboundedSender<UiEvent>,
    telemetry_tx: tokio::sync::watch::Sender<Telemetry>,
    cancel: CancellationToken,
) {
    runtime.spawn(async move {
        let identity = match query(
            &session,
            vec![
                b"/system/identity/print".to_vec(),
                b"=.proplist=name".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => records
                .first()
                .and_then(|record| record.get("name").cloned())
                .unwrap_or_default(),
            Err(_err) => {
                // The supervisor owns reconnect; pollers just stop.
                return;
            }
        };

        while !cancel.is_cancelled() {
            match query(
                &session,
                vec![
                    b"/system/resource/print".to_vec(),
                    b"=.proplist=version,cpu-load,free-memory,total-memory,uptime,board-name"
                        .to_vec(),
                ],
            )
            .await
            {
                Ok(records) => {
                    let record = records.first().cloned().unwrap_or_default();
                    let telemetry = Telemetry::from_records(&identity, &record);
                    let _ = telemetry_tx.send(telemetry);
                }
                Err(_err) => {
                    // The supervisor owns reconnect; pollers just stop.
                    return;
                }
            }

            if !sleep_or_cancel(&cancel, Duration::from_secs(1)).await {
                break;
            }
        }
    });
}

/// Poll live interface bit rates every second while the tab is alive.
pub fn spawn_traffic(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    cancel: CancellationToken,
) {
    runtime.spawn(async move {
        let mut reported_error = false;
        while !cancel.is_cancelled() {
            match query(
                &session,
                vec![
                    b"/interface/monitor-traffic".to_vec(),
                    b"=interface=all".to_vec(),
                    b"=once=".to_vec(),
                ],
            )
            .await
            {
                Ok(records) => {
                    let rates: TrafficMap = records
                        .iter()
                        .filter_map(traffic_from_record)
                        .map(|(name, rx, tx)| (name, (rx, tx)))
                        .collect();
                    let _ = events.send(UiEvent::Traffic(rates));
                }
                Err(err) => {
                    if !reported_error {
                        reported_error = true;
                        let _ = events.send(UiEvent::Toast(format!(
                            "traffic monitor unavailable: {err}"
                        )));
                    }
                }
            }

            if !sleep_or_cancel(&cancel, Duration::from_secs(1)).await {
                break;
            }
        }
    });
}

/// Reload the interface table.
pub fn refresh_interfaces(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/interface/print".to_vec(),
                b"=.proplist=.id,name,type,mtu,l2mtu,mac-address,running,disabled".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(InterfaceRow::from_attributes).collect();
                let _ = events.send(UiEvent::Interfaces(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("interface query failed: {err}")));
            }
        }
    });
}

/// Reload the IP address table.
pub fn refresh_addresses(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/ip/address/print".to_vec(),
                b"=.proplist=.id,address,network,interface,disabled,comment".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(AddressRow::from_attributes).collect();
                let _ = events.send(UiEvent::Addresses(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("address query failed: {err}")));
            }
        }
    });
}

/// Reload the IP route table.
pub fn refresh_routes(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/ip/route/print".to_vec(),
                b"=.proplist=.id,dst-address,gateway,distance,routing-table,active,static,dynamic,disabled"
                    .to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(RouteRow::from_attributes).collect();
                let _ = events.send(UiEvent::Routes(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("route query failed: {err}")));
            }
        }
    });
}

/// Reload a firewall table (filter, NAT, or mangle).
pub fn refresh_firewall(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    chain: FirewallChain,
) {
    let path = rustbox_protocol::commands::firewall_path(chain);
    runtime.spawn(async move {
        let command = format!("{path}/print");
        match query(
            &session,
            vec![
                command.as_bytes().to_vec(),
                b"=.proplist=.id,chain,action,protocol,src-address,dst-address,dst-port,bytes,packets,comment,disabled,invalid,dynamic"
                    .to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records
                    .iter()
                    .enumerate()
                    .map(|(index, record)| FirewallRule::from_attributes(index, record))
                    .collect();
                let _ = events.send(UiEvent::Firewall(rows, chain));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("firewall query failed: {err}")));
            }
        }
    });
}

/// Reload DHCP leases.
pub fn refresh_dhcp_leases(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/ip/dhcp-server/lease/print".to_vec(),
                b"=.proplist=.id,address,mac-address,host-name,server,status,expires-after,dynamic,blocked"
                    .to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(DhcpLease::from_attributes).collect();
                let _ = events.send(UiEvent::DhcpLeases(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("DHCP lease query failed: {err}")));
            }
        }
    });
}

/// Reload bridges.
pub fn refresh_bridges(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/interface/bridge/print".to_vec(),
                b"=.proplist=.id,name,mac-address,disabled".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(BridgeRow::from_attributes).collect();
                let _ = events.send(UiEvent::Bridges(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("bridge query failed: {err}")));
            }
        }
    });
}

/// Reload bridge ports.
pub fn refresh_bridge_ports(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/interface/bridge/port/print".to_vec(),
                b"=.proplist=.id,interface,bridge,pvid,hw,disabled".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(BridgePortRow::from_attributes).collect();
                let _ = events.send(UiEvent::BridgePorts(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("bridge port query failed: {err}")));
            }
        }
    });
}

/// Reload router files.
pub fn refresh_files(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(
            &session,
            vec![
                b"/file/print".to_vec(),
                b"=.proplist=.id,name,type,size,creation-time".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => {
                let rows = records.iter().map(FileRow::from_attributes).collect();
                let _ = events.send(UiEvent::Files(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("file query failed: {err}")));
            }
        }
    });
}

/// Reload WireGuard interfaces and peers.
pub fn refresh_wireguard(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let interfaces = query(
            &session,
            vec![
                b"/interface/wireguard/print".to_vec(),
                b"=.proplist=.id,name,public-key,listen-port,mtu,disabled".to_vec(),
            ],
        )
        .await;
        let peers = query(
            &session,
            vec![
                b"/interface/wireguard/peers/print".to_vec(),
                b"=.proplist=.id,interface,public-key,endpoint-address,allowed-address,last-handshake,rx,tx,disabled"
                    .to_vec(),
            ],
        )
        .await;

        match (interfaces, peers) {
            (Ok(interfaces), Ok(peers)) => {
                let _ = events.send(UiEvent::Wireguard {
                    interfaces: interfaces
                        .iter()
                        .map(WireGuardInterface::from_attributes)
                        .collect(),
                    peers: peers.iter().map(WireGuardPeer::from_attributes).collect(),
                });
            }
            (Err(err), _) | (_, Err(err)) => {
                let _ = events.send(UiEvent::Toast(format!("WireGuard query failed: {err}")));
            }
        }
    });
}

/// Reload ARP and static DNS entries.
pub fn refresh_arp_dns(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let arp = query(
            &session,
            vec![
                b"/ip/arp/print".to_vec(),
                b"=.proplist=.id,address,mac-address,interface,dynamic,invalid,complete,comment"
                    .to_vec(),
            ],
        )
        .await;
        let dns = query(
            &session,
            vec![
                b"/ip/dns/static/print".to_vec(),
                b"=.proplist=.id,name,address,ttl,comment,disabled".to_vec(),
            ],
        )
        .await;

        match (arp, dns) {
            (Ok(arp), Ok(dns)) => {
                let _ = events.send(UiEvent::ArpDns {
                    arp: arp.iter().map(ArpRow::from_attributes).collect(),
                    dns: dns.iter().map(DnsStaticRow::from_attributes).collect(),
                });
            }
            (Err(err), _) | (_, Err(err)) => {
                let _ = events.send(UiEvent::Toast(format!("ARP/DNS query failed: {err}")));
            }
        }
    });
}

/// Reload backup files, installed packages, and routerboard firmware.
pub fn refresh_backup(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let files = query(
            &session,
            vec![
                b"/file/print".to_vec(),
                b"=.proplist=.id,name,type,size,creation-time".to_vec(),
            ],
        )
        .await;
        let packages = query(
            &session,
            vec![
                b"/system/package/print".to_vec(),
                b"=.proplist=.id,name,version,build-time,disabled".to_vec(),
            ],
        )
        .await;
        let routerboard = query(
            &session,
            vec![
                b"/system/routerboard/print".to_vec(),
                b"=.proplist=model,current-firmware,upgrade-firmware,factory-firmware".to_vec(),
            ],
        )
        .await;

        let backups: Vec<FileRow> = files
            .unwrap_or_default()
            .iter()
            .map(FileRow::from_attributes)
            .filter(|file| file.name.ends_with(".backup"))
            .collect();
        let packages: Vec<PackageRow> = packages
            .unwrap_or_default()
            .iter()
            .map(PackageRow::from_attributes)
            .collect();
        let routerboard = routerboard
            .ok()
            .and_then(|records| records.first().cloned())
            .map(|record| RouterboardInfo::from_attributes(&record))
            .unwrap_or_default();

        let _ = events.send(UiEvent::BackupState {
            backups,
            packages,
            routerboard,
        });
    });
}

/// Run `/export` and return the document text.
pub fn export_config(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match export_via_file(&session).await {
            Ok(text) => {
                let _ = events.send(UiEvent::Exported(text));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("export failed: {err}")));
            }
        }
    });
}

/// RouterOS API `/export` returns no rows; export to a file and read
/// `/file/print` contents instead, then remove the temporary file.
pub async fn export_via_file(session: &Arc<dyn RouterBackend>) -> Result<String, String> {
    let stem = format!("rustbox-export-{}", std::process::id());
    let file_name = format!("{stem}.rsc");

    // Idempotent: drop a leftover file from an interrupted run.
    let files = query(
        session,
        vec![b"/file/print".to_vec(), b"=.proplist=.id,name".to_vec()],
    )
    .await
    .map_err(|err| err.to_string())?;
    for row in files {
        if row.get("name").map(String::as_str) == Some(file_name.as_str()) {
            if let Some(id) = row.get(".id") {
                let _ = query(
                    session,
                    vec![b"/file/remove".to_vec(), format!("=.id={id}").into_bytes()],
                )
                .await;
            }
        }
    }

    query(
        session,
        vec![b"/export".to_vec(), format!("=file={stem}").into_bytes()],
    )
    .await
    .map_err(|err| err.to_string())?;

    let files = query(
        session,
        vec![
            b"/file/print".to_vec(),
            b"=.proplist=.id,name,contents".to_vec(),
        ],
    )
    .await
    .map_err(|err| err.to_string())?;

    let Some(file) = files
        .iter()
        .find(|row| row.get("name").map(String::as_str) == Some(file_name.as_str()))
    else {
        return Err(format!("export file {file_name} not found"));
    };
    let contents = file.get("contents").cloned().unwrap_or_default();
    if let Some(id) = file.get(".id") {
        let _ = query(
            session,
            vec![b"/file/remove".to_vec(), format!("=.id={id}").into_bytes()],
        )
        .await;
    }
    Ok(contents)
}

/// Reload IPv6 addresses, routes, and neighbors.
pub fn refresh_ipv6(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let addresses = query(
            &session,
            vec![
                b"/ipv6/address/print".to_vec(),
                b"=.proplist=.id,address,interface,disabled,comment".to_vec(),
            ],
        )
        .await;
        let routes = query(
            &session,
            vec![
                b"/ipv6/route/print".to_vec(),
                b"=.proplist=.id,dst-address,gateway,distance,disabled,active,static,dynamic"
                    .to_vec(),
            ],
        )
        .await;
        let neighbors = query(
            &session,
            vec![
                b"/ipv6/neighbor/print".to_vec(),
                b"=.proplist=.id,address,mac-address,interface,status,dynamic".to_vec(),
            ],
        )
        .await;

        match (addresses, routes, neighbors) {
            (Ok(addresses), Ok(routes), Ok(neighbors)) => {
                let _ = events.send(UiEvent::Ipv6 {
                    addresses: addresses
                        .iter()
                        .map(Ipv6AddressRow::from_attributes)
                        .collect(),
                    routes: routes.iter().map(Ipv6RouteRow::from_attributes).collect(),
                    neighbors: neighbors
                        .iter()
                        .map(Ipv6NeighborRow::from_attributes)
                        .collect(),
                });
            }
            (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                let _ = events.send(UiEvent::Toast(format!("IPv6 query failed: {err}")));
            }
        }
    });
}

/// Reload WiFi/wireless interfaces and connected clients.
///
/// RouterOS v7 `wifi` is tried first; older `wireless` menus are the fallback.
pub fn refresh_wifi(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let (interfaces, generation) = match query(
            &session,
            vec![
                b"/interface/wifi/print".to_vec(),
                b"=.proplist=.id,name,ssid,band,channel,disabled,running".to_vec(),
            ],
        )
        .await
        {
            Ok(records) => (records, "wifi"),
            Err(_) => (
                query(
                    &session,
                    vec![
                        b"/interface/wireless/print".to_vec(),
                        b"=.proplist=.id,name,ssid,band,channel,disabled,running".to_vec(),
                    ],
                )
                .await
                .unwrap_or_default(),
                "wireless",
            ),
        };

        let registrations = if generation == "wifi" {
            query(
                &session,
                vec![
                    b"/interface/wifi/registration-table/print".to_vec(),
                    b"=.proplist=.id,interface,mac-address,signal-strength,tx-rate,rx-rate,uptime"
                        .to_vec(),
                ],
            )
            .await
        } else {
            query(
                &session,
                vec![
                    b"/interface/wireless/registration-table/print".to_vec(),
                    b"=.proplist=.id,interface,mac-address,signal-strength,tx-rate,rx-rate,uptime"
                        .to_vec(),
                ],
            )
            .await
        }
        .unwrap_or_default();

        let _ = events.send(UiEvent::Wifi {
            interfaces: interfaces
                .iter()
                .map(WifiInterfaceRow::from_attributes)
                .collect(),
            registrations: registrations
                .iter()
                .map(WifiRegistrationRow::from_attributes)
                .collect(),
            generation: generation.to_string(),
        });
    });
}

/// Batch runner output.
#[derive(Debug, Clone)]
pub enum BatchEvent {
    /// One log line.
    Log(String),
    /// One router finished.
    Done(String),
}

/// Execute a RouterOS CLI snippet against several sessions concurrently.
pub fn run_batch(
    runtime: &Handle,
    targets: Vec<(String, Arc<dyn RouterBackend>)>,
    script: String,
    events: UnboundedSender<BatchEvent>,
) {
    let commands = parse_script(&script);
    if commands.is_empty() {
        let _ = events.send(BatchEvent::Log(String::from("nothing to run")));
        return;
    }

    for (label, session) in targets {
        let commands = commands.clone();
        let events = events.clone();
        runtime.spawn(async move {
            let _ = events.send(BatchEvent::Log(format!(
                "[{label}] start: {} command(s)",
                commands.len()
            )));
            for (line, words) in commands {
                match query(&session, words).await {
                    Ok(records) => {
                        let _ = events.send(BatchEvent::Log(format!(
                            "[{label}] line {line}: ok ({} record(s))",
                            records.len()
                        )));
                    }
                    Err(err) => {
                        let _ = events.send(BatchEvent::Log(format!(
                            "[{label}] line {line}: ERROR {err}"
                        )));
                    }
                }
            }
            let _ = events.send(BatchEvent::Done(label));
        });
    }
}

/// Parse a CLI snippet into `(line_number, API words)` pairs.
///
/// Blank lines and `#` comments are skipped.
pub fn parse_script(script: &str) -> Vec<(usize, Vec<Vec<u8>>)> {
    script
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let words = cli_to_api(line);
            if words.is_empty() {
                None
            } else {
                Some((index + 1, words))
            }
        })
        .collect()
}

/// Translate one RouterOS CLI line to API words.
///
/// `/ip address add address=1.2.3.4/24 interface=ether1` becomes
/// `/ip/address/add`, `=address=1.2.3.4/24`, `=interface=ether1`.
pub fn cli_to_api(line: &str) -> Vec<Vec<u8>> {
    let tokens = tokenize(line);
    let Some(path) = tokens.first() else {
        return Vec::new();
    };
    if !path.starts_with('/') {
        return Vec::new();
    }

    const VERBS: &[&str] = &[
        "add", "set", "remove", "print", "enable", "disable", "move", "find", "export", "get",
        "unset", "reset", "monitor", "flush",
    ];

    let mut words = Vec::new();
    let mut command = path.trim_end_matches('/').to_string();
    let mut index = 1;
    while let Some(token) = tokens.get(index) {
        if token.contains('=') {
            break;
        }
        if VERBS.contains(&token.as_str()) {
            command.push('/');
            command.push_str(token);
            index += 1;
            break;
        }
        if matches!(
            token.as_str(),
            "where" | "detail" | "brief" | "once" | "follow" | "proplist"
        ) {
            index += 1;
            continue;
        }
        command.push('/');
        command.push_str(token);
        index += 1;
    }
    words.push(command.into_bytes());

    for token in &tokens[index..] {
        if let Some((key, value)) = token.split_once('=') {
            if key.is_empty() {
                words.push(token.clone().into_bytes());
            } else {
                words.push(format!("={key}={value}").into_bytes());
            }
        } else if token.starts_with('.') {
            words.push(token.clone().into_bytes());
        }
    }

    words
}

fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in line.chars() {
        match quote {
            Some(active) if ch == active => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Run a mutation and refresh the given table on success.
pub fn run_command(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    words: Vec<Vec<u8>>,
    success: &'static str,
    refresh: RefreshKind,
) {
    runtime.spawn(async move {
        match query(&session, words).await {
            Ok(_) => {
                let _ = events.send(UiEvent::Toast(success.to_string()));
                let _ = events.send(UiEvent::Refresh(refresh));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("command failed: {err}")));
            }
        }
    });
}

/// Poll `/log/print` every second while the tab is alive.
pub fn spawn_log(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    cancel: CancellationToken,
) {
    runtime.spawn(async move {
        while !cancel.is_cancelled() {
            match query(
                &session,
                vec![
                    b"/log/print".to_vec(),
                    b"=.proplist=time,topics,message".to_vec(),
                ],
            )
            .await
            {
                Ok(records) => {
                    let rows = records.iter().map(LogRow::from_attributes).collect();
                    let _ = events.send(UiEvent::Logs(rows));
                }
                Err(err) => {
                    let _ = events.send(UiEvent::Toast(format!("log query failed: {err}")));
                    break;
                }
            }
            if !sleep_or_cancel(&cancel, Duration::from_secs(1)).await {
                break;
            }
        }
    });
}

/// Which streaming diagnostic a task is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagKind {
    /// `/tool/torch` flow stream.
    Torch,
    /// `/ping` reply stream.
    Ping,
    /// `/tool/traceroute` hop stream.
    Traceroute,
}

/// Run a streaming diagnostic until stopped, finished, or the session dies.
///
/// Stop arrives on `stop_rx`; the task then sends `/cancel` with the
/// command tag before finishing and reporting `*Stopped`.
pub fn spawn_stream(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    words: Vec<Vec<u8>>,
    kind: DiagKind,
    mut stop_rx: UnboundedReceiver<()>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let mut stream = match session.execute(words).await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("stream start failed: {err}")));
                send_stopped(&events, kind);
                return;
            }
        };

        loop {
            tokio::select! {
                _ = stop_rx.recv() => {
                    let _ = stream.cancel().await;
                    break;
                }
                reply = stream.next() => {
                    match reply {
                        Some(ApiReply::Record(attributes)) => {
                            let _ = match kind {
                                DiagKind::Torch => events.send(UiEvent::TorchRow(
                                    TorchRow::from_attributes(&attributes),
                                )),
                                DiagKind::Ping => events.send(UiEvent::PingReply(
                                    PingRow::from_attributes(&attributes),
                                )),
                                DiagKind::Traceroute => events.send(UiEvent::TraceRow(
                                    TracerouteRow::from_attributes(&attributes),
                                )),
                            };
                        }
                        Some(ApiReply::Error(err)) => {
                            let _ = events.send(UiEvent::Toast(format!(
                                "stream ended: {err}"
                            )));
                            break;
                        }
                        Some(ApiReply::Done { .. }) | None => break,
                    }
                }
            }
        }

        send_stopped(&events, kind);
    });
}

fn send_stopped(events: &UnboundedSender<UiEvent>, kind: DiagKind) {
    let event = match kind {
        DiagKind::Torch => UiEvent::TorchStopped,
        DiagKind::Ping => UiEvent::PingStopped,
        DiagKind::Traceroute => UiEvent::TraceStopped,
    };
    let _ = events.send(event);
}

/// Reload simple queues once.
pub fn refresh_queues(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match query(&session, queue_print_words()).await {
            Ok(records) => {
                let rows = records.iter().map(QueueRow::from_attributes).collect();
                let _ = events.send(UiEvent::Queues(rows));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("queue query failed: {err}")));
            }
        }
    });
}

/// Poll simple queues every second while the tab is alive (live rates).
pub fn spawn_queue_poller(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    cancel: CancellationToken,
) {
    runtime.spawn(async move {
        while !cancel.is_cancelled() {
            match query(&session, queue_print_words()).await {
                Ok(records) => {
                    let rows = records.iter().map(QueueRow::from_attributes).collect();
                    let _ = events.send(UiEvent::Queues(rows));
                }
                Err(_) => break,
            }
            if !sleep_or_cancel(&cancel, Duration::from_secs(1)).await {
                break;
            }
        }
    });
}

fn queue_print_words() -> Vec<Vec<u8>> {
    vec![
        b"/queue/simple/print".to_vec(),
        b"=.proplist=.id,name,target,max-limit,rate,download-rate,bytes,disabled".to_vec(),
    ]
}

/// Take or release Safe Mode on the session (RouterOS 7.18+).
pub fn set_safe_mode(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    take: bool,
) {
    runtime.spawn(async move {
        let words = if take {
            rustbox_protocol::diagnostics::safe_mode_take_words()
        } else {
            rustbox_protocol::diagnostics::safe_mode_release_words()
        };
        match query(&session, words).await {
            Ok(_) => {
                let _ = events.send(UiEvent::SafeMode(take));
                let _ = events.send(UiEvent::Toast(
                    if take {
                        "Safe Mode on — changes roll back on disconnect"
                    } else {
                        "Safe Mode released — changes committed"
                    }
                    .to_string(),
                ));
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!(
                    "Safe Mode request failed: {err} (scriptable /safe-mode needs RouterOS 7.18+)"
                )));
            }
        }
    });
}

/// Query a gateway for reachable RoMON agents.
///
/// The discovery stream is bounded to 10 seconds; on timeout it is
/// cancelled with `/cancel`.
pub struct RomonDiscoverSpec {
    pub gateway: String,
    pub port: u16,
    pub tls: bool,
    pub tls_fingerprint: Option<String>,
    pub username: String,
    pub password: String,
}

pub fn discover_romon(runtime: &Handle, spec: RomonDiscoverSpec, events: UnboundedSender<UiEvent>) {
    let RomonDiscoverSpec {
        gateway,
        port,
        tls,
        tls_fingerprint,
        username,
        password,
    } = spec;
    runtime.spawn(async move {
        let credentials = Credentials::new(username, password);
        let session = if tls {
            RouterOsSession::connect_tls(
                &gateway,
                port,
                credentials,
                TlsPolicy::Tofu {
                    expected_fingerprint: tls_fingerprint,
                },
            )
            .await
        } else {
            RouterOsSession::connect(&gateway, port, credentials).await
        };

        let session = match session {
            Ok(session) => session,
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!(
                    "RoMON gateway connection failed: {err}"
                )));
                return;
            }
        };

        let mut rows = Vec::new();
        for command in ["/tool/romon/discover", "/tool/romon/neighbor/print"] {
            let mut stream = match session.execute(vec![command.as_bytes().to_vec()]).await {
                Ok(stream) => stream,
                Err(err) => {
                    let _ = events.send(UiEvent::Toast(format!("{command} failed: {err}")));
                    continue;
                }
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    let _ = stream.cancel().await;
                    let _ = events.send(UiEvent::Toast(format!("{command} timed out; cancelled")));
                    break;
                }
                match tokio::time::timeout(remaining, stream.next()).await {
                    Ok(Some(ApiReply::Record(record))) => rows.push(record),
                    Ok(Some(ApiReply::Done { .. })) | Ok(None) => break,
                    Ok(Some(ApiReply::Error(err))) => {
                        let _ = events.send(UiEvent::Toast(format!("{command} ended: {err}")));
                        let _ = stream.cancel().await;
                        break;
                    }
                    Err(_) => {
                        let _ = stream.cancel().await;
                        let _ =
                            events.send(UiEvent::Toast(format!("{command} timed out; cancelled")));
                        break;
                    }
                }
            }
        }

        let agents = parse_gateway_romon_rows(&rows);
        let _ = events.send(UiEvent::RomonAgents(agents));
    });
}

/// Connect through the native Winbox M2 protocol on TCP 8291.
pub fn connect_winbox(
    runtime: &Handle,
    host: String,
    port: u16,
    username: String,
    password: String,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let address = format!("{host}:{port}");
        let mut transport = match M2Transport::connect(&address).await {
            Ok(transport) => transport,
            Err(err) => {
                let _ = events.send(UiEvent::Disconnected(format!(
                    "Winbox connect failed: {err}"
                )));
                return;
            }
        };

        let password = zeroize::Zeroizing::new(password);
        if let Err(err) = transport.login(&username, password.as_str()).await {
            let _ = events.send(UiEvent::Disconnected(format!(
                "Winbox authentication failed: {err}"
            )));
            return;
        }

        let mut catalog = JgCatalog::new();
        match CatalogCache::default_location().load() {
            Ok(Some(bytes)) => match JgCatalog::decode(&bytes) {
                Ok(parsed) => catalog = parsed,
                Err(err) => {
                    let _ =
                        events.send(UiEvent::Toast(format!("Ignoring corrupt JG cache: {err}")));
                }
            },
            Ok(None) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("JG cache read failed: {err}")));
            }
        }
        if let Err(err) = CatalogCache::default_location().save(&catalog.encode()) {
            let _ = events.send(UiEvent::Toast(format!("JG cache save failed: {err}")));
        }

        let m2_catalog = Arc::new(std::sync::Mutex::new(M2Catalog::with_known_handlers()));
        let jg_catalog = Arc::new(std::sync::Mutex::new(catalog));
        let multiplexer = transport.into_multiplexer(m2_catalog, jg_catalog);
        let trace = multiplexer.trace_handle();
        let version_handle = multiplexer.version_handle();
        let backend: Arc<dyn RouterBackend> = Arc::new(multiplexer);
        if let Ok(Ok(records)) = tokio::time::timeout(
            Duration::from_secs(5),
            query(
                &backend,
                vec![
                    b"/system/resource/print".to_vec(),
                    b"=.proplist=version".to_vec(),
                ],
            ),
        )
        .await
        {
            if let Some(version) = records.first().and_then(|record| record.get("version")) {
                *version_handle.lock().expect("version mutex poisoned") =
                    RouterVersion::detect(version);
            }
        }
        let _ = events.send(UiEvent::M2TraceHandle(trace));
        let _ = events.send(UiEvent::Connected { session: backend });
    });
}

/// Reload routing RIB, BGP sessions, and OSPF tables.
pub fn refresh_routing(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let version = session.router_version();
        let routes = query(
            &session,
            vec![
                format!("{}/print", routes_path(version)).into_bytes(),
                b"=.proplist=.id,dst-address,gateway,distance,routing-table,bgp-as-path,active,bgp,ospf,static,connected,ecmp"
                    .to_vec(),
            ],
        )
        .await
        .unwrap_or_default();

        let mut bgp_records = query(
            &session,
            vec![
                format!("{}/print", bgp_session_path(version)).into_bytes(),
                b"=.proplist=.id,name,remote-address,address,remote-as,as,state,uptime,prefix-count,received-prefix-count"
                    .to_vec(),
            ],
        )
        .await
        .unwrap_or_default();
        if bgp_connection_path(version) != bgp_session_path(version) {
            bgp_records.extend(
                query(
                    &session,
                    vec![
                        format!("{}/print", bgp_connection_path(version)).into_bytes(),
                        b"=.proplist=.id,name,remote-address,remote-as,state,uptime"
                            .to_vec(),
                    ],
                )
                .await
                .unwrap_or_default(),
            );
        }

        let paths = ospf_paths(version);
        let ospf_instances = query(
            &session,
            vec![
                format!("{}/print", paths.instance).into_bytes(),
                b"=.proplist=.id,name,router-id,version".to_vec(),
            ],
        )
        .await
        .unwrap_or_default();
        let ospf_areas = query(
            &session,
            vec![
                format!("{}/print", paths.area).into_bytes(),
                b"=.proplist=.id,name,area-id,instance".to_vec(),
            ],
        )
        .await
        .unwrap_or_default();
        let ospf_neighbors = query(
            &session,
            vec![
                format!("{}/print", paths.neighbor).into_bytes(),
                b"=.proplist=.id,address,router-id,state,priority,dead-time,interface"
                    .to_vec(),
            ],
        )
        .await
        .unwrap_or_default();

        let _ = events.send(UiEvent::Routing {
            routes: routes.iter().map(UnifiedRoute::from_attributes).collect(),
            bgp: bgp_records.iter().map(BgpSession::from_attributes).collect(),
            ospf_instances: ospf_instances.iter().map(OspfInstance::from_attributes).collect(),
            ospf_areas: ospf_areas.iter().map(OspfArea::from_attributes).collect(),
            ospf_neighbors: ospf_neighbors
                .iter()
                .map(OspfNeighbor::from_attributes)
                .collect(),
            version,
        });
    });
}

/// Reload CapsMAN controller, radios, clients, and provisioning.
pub fn refresh_capsman(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let version = session.router_version();
        let wifi_probe = query(&session, vec![b"/interface/wifi/capsman/print".to_vec()]).await;

        let (manager_rows, paths, generation) = match wifi_probe {
            Ok(rows) => (rows, capsman_paths(version, true), "wifi"),
            Err(_) => (
                query(&session, vec![b"/caps-man/manager/print".to_vec()])
                    .await
                    .unwrap_or_default(),
                capsman_paths(version, false),
                "wireless",
            ),
        };
        let radios = query(
            &session,
            vec![format!("{}/print", paths.radios).into_bytes()],
        )
        .await
        .unwrap_or_default();
        let registrations = query(
            &session,
            vec![format!("{}/print", paths.registrations).into_bytes()],
        )
        .await
        .unwrap_or_default();
        let provisioning = query(
            &session,
            vec![format!("{}/print", paths.provisioning).into_bytes()],
        )
        .await
        .unwrap_or_default();

        let manager = manager_rows.first().cloned().unwrap_or_default();
        let status = CapsmanStatus::from_manager(&manager, radios.len(), registrations.len());

        let _ = events.send(UiEvent::Capsman {
            status,
            radios: radios.iter().map(CapsmanRadio::from_attributes).collect(),
            registrations: registrations
                .iter()
                .map(CapsmanRegistration::from_attributes)
                .collect(),
            provisioning: provisioning
                .iter()
                .map(CapsmanProvisioning::from_attributes)
                .collect(),
            generation: generation.to_string(),
        });
    });
}

/// Fetch `/export terse` for one Config Diff side.
pub fn export_for_diff(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    side: u8,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match export_via_file(&session).await {
            Ok(text) => {
                let _ = events.send(UiEvent::ConfigExport { side, text });
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("export failed: {err}")));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words_text(words: &[Vec<u8>]) -> Vec<String> {
        words
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect()
    }

    #[test]
    fn cli_add_is_translated_to_api_words() {
        let words = cli_to_api(
            "/ip address add address=192.168.88.2/24 interface=ether1 comment=\"test net\"",
        );
        assert_eq!(
            words_text(&words),
            vec![
                "/ip/address/add",
                "=address=192.168.88.2/24",
                "=interface=ether1",
                "=comment=test net"
            ]
        );
    }

    #[test]
    fn cli_print_without_verb_keeps_path() {
        assert_eq!(
            words_text(&cli_to_api("/system/resource/print")),
            vec!["/system/resource/print"]
        );
    }

    #[test]
    fn script_skips_comments_and_blanks() {
        let parsed = parse_script(
            "# comment\n\n/interface print\n/ip route add dst-address=0.0.0.0/0 gateway=10.0.0.1\n",
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, 3);
        assert_eq!(parsed[1].0, 4);
        assert_eq!(
            words_text(&parsed[1].1),
            vec![
                "/ip/route/add",
                "=dst-address=0.0.0.0/0",
                "=gateway=10.0.0.1"
            ]
        );
    }

    #[test]
    fn non_command_lines_are_ignored() {
        assert!(cli_to_api("echo hello").is_empty());
        assert!(parse_script("just some text").is_empty());
    }
}
