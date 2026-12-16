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
        traffic_from_record, AddressRow, InterfaceRow, LogRow, ReferenceCandidate, ReferenceKind,
        ReferenceMatch, ReferenceResolution, RouteRow, Telemetry, TrafficMap,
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
    /// Interface table snapshot with native completeness.
    Interfaces {
        /// Interface rows.
        rows: Vec<InterfaceRow>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
        /// Typed domain records behind the rows (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
    },
    /// Live per-interface bit rates.
    Traffic(TrafficMap),
    /// Address table snapshot.
    Addresses {
        /// Address rows.
        rows: Vec<AddressRow>,
        /// Typed domain records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Route table snapshot.
    Routes {
        /// Route rows.
        rows: Vec<RouteRow>,
        /// Typed domain records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Firewall table snapshot.
    Firewall {
        /// Rule rows.
        rows: Vec<FirewallRule>,
        /// Table chain.
        chain: FirewallChain,
        /// Typed domain records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// DHCP lease table snapshot.
    DhcpLeases {
        /// Lease rows.
        rows: Vec<DhcpLease>,
        /// Typed domain records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Bridge table snapshot.
    Bridges {
        /// Bridge rows.
        rows: Vec<BridgeRow>,
        /// Typed bridge records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Bridge port table snapshot.
    BridgePorts {
        /// Bridge port rows.
        rows: Vec<BridgePortRow>,
        /// Typed domain records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// File table snapshot.
    Files {
        /// File rows.
        rows: Vec<FileRow>,
        /// Typed file records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Router log table snapshot.
    LogSnapshot {
        /// Typed log records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Legacy rows (API sessions only).
        rows: Vec<LogRow>,
        /// Whether records came from the typed domain listing.
        typed: bool,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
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
    /// Simple-queue table snapshot.
    Queues {
        /// Legacy rows (action targets; built on both paths).
        rows: Vec<QueueRow>,
        /// Typed simple-queue records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
    },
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
        /// Typed interface records (empty on API sessions).
        iface_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed peer records, secrets redacted (empty on API).
        peer_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Interface collection lifecycle outcome.
        iface_status: rustbox_protocol::domain::CollectionStatus,
        /// Peer collection lifecycle outcome.
        peer_status: rustbox_protocol::domain::CollectionStatus,
    },
    /// ARP and static DNS tables.
    ArpDns {
        /// ARP entries.
        arp: Vec<ArpRow>,
        /// Static DNS entries.
        dns: Vec<DnsStaticRow>,
        /// Typed ARP records (empty on API sessions).
        arp_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed DNS static records (empty on API sessions).
        dns_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// ARP collection lifecycle outcome.
        arp_status: rustbox_protocol::domain::CollectionStatus,
        /// DNS static collection lifecycle outcome.
        dns_status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Backup files, packages, and firmware.
    BackupState {
        /// `.backup` files.
        backups: Vec<FileRow>,
        /// Installed packages.
        packages: Vec<PackageRow>,
        /// Routerboard firmware info.
        routerboard: RouterboardInfo,
        /// Typed `.backup` file records (empty on API sessions).
        backup_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed package records (empty on API sessions).
        package_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Backup-file collection lifecycle outcome.
        backup_status: rustbox_protocol::domain::CollectionStatus,
        /// Package collection lifecycle outcome.
        package_status: rustbox_protocol::domain::CollectionStatus,
    },
    /// IPv6 tables.
    Ipv6 {
        /// Addresses.
        addresses: Vec<Ipv6AddressRow>,
        /// Routes.
        routes: Vec<Ipv6RouteRow>,
        /// Neighbors.
        neighbors: Vec<Ipv6NeighborRow>,
        /// Typed IPv6 address records (empty on API sessions).
        address_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed IPv6 route records (rtype=3 filtered).
        route_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed IPv6 neighbor records (empty on API sessions).
        neighbor_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Address collection lifecycle outcome.
        address_status: rustbox_protocol::domain::CollectionStatus,
        /// Route collection lifecycle outcome.
        route_status: rustbox_protocol::domain::CollectionStatus,
        /// Neighbor collection lifecycle outcome.
        neighbor_status: rustbox_protocol::domain::CollectionStatus,
        /// Per-path provenance diagnostics.
        diagnostics: Vec<String>,
    },
    /// WiFi tables.
    Wifi {
        /// Interfaces.
        interfaces: Vec<WifiInterfaceRow>,
        /// Registration table.
        registrations: Vec<WifiRegistrationRow>,
        /// Which API generation answered (`wifi` or `wireless`).
        generation: String,
        /// Typed wireless interface records (empty on API sessions).
        records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed WiFi registration records (empty on API sessions).
        registration_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Registration-table provenance/unsupported diagnostic.
        registration_diagnostic: String,
        /// Interface collection lifecycle outcome.
        status: rustbox_protocol::domain::CollectionStatus,
        /// Registration collection lifecycle outcome.
        registration_status: rustbox_protocol::domain::CollectionStatus,
    },
    /// Asynchronous reference-resolution outcome. `generation`
    /// identifies the dispatch; stale generations are ignored.
    ReferenceResolved {
        /// Router isolation key from dispatch time.
        router_key: String,
        /// Dispatch generation from `ReferenceResolver::begin_lookup`.
        generation: u64,
        /// Exact outcome (resolved/not found/ambiguous/unsupported/failed).
        outcome: Box<ReferenceResolution>,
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
        /// Per-sub-path provenance diagnostics.
        diagnostics: Vec<String>,
        /// Typed records per sub-path key.
        typed: Vec<(String, Vec<rustbox_protocol::domain::DomainRecord>)>,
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
        /// Typed wave2 radio records (empty on API/legacy sessions).
        radio_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Typed wave2 provisioning records (empty on API/legacy).
        provisioning_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Radio collection lifecycle outcome.
        radio_status: rustbox_protocol::domain::CollectionStatus,
        /// Provisioning collection lifecycle outcome.
        provisioning_status: rustbox_protocol::domain::CollectionStatus,
        /// Per-path provenance diagnostics (manager, radio, provisioning).
        diagnostics: Vec<String>,
        /// Typed wave2 registration records (same [138,4] handler as
        /// the WiFi registration table; empty on API/legacy).
        registration_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Registration collection lifecycle outcome.
        registration_status: rustbox_protocol::domain::CollectionStatus,
        /// Typed Remote CAP records (wave2 only).
        remote_records: Vec<rustbox_protocol::domain::DomainRecord>,
        /// Remote CAP collection lifecycle outcome.
        remote_status: rustbox_protocol::domain::CollectionStatus,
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
            let host_ref = &host;
            let tls_fingerprint = tls_fingerprint.clone();
            let attempt = tokio::time::timeout(Duration::from_secs(30), async move {
                if tls {
                    RouterOsSession::connect_tls(
                        host_ref,
                        port,
                        credentials,
                        TlsPolicy::Tofu {
                            expected_fingerprint: tls_fingerprint,
                        },
                    )
                    .await
                } else {
                    RouterOsSession::connect(host_ref, port, credentials).await
                }
            })
            .await;
            let attempt = match attempt {
                Ok(attempt) => attempt,
                Err(_) => Err(SessionError::Io(std::io::Error::other(
                    "connection attempt timed out",
                ))),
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

/// Native domain rows for one catalog path.
///
/// - `Ok(Some((rows, complete)))`: native JG listing succeeded.
/// - `Ok(None)`: transport has no JG engine (API session) — caller
///   falls back to its word query.
/// - `Err(UnsupportedCommand)`: JG-capable transport but no handler
///   resolves the path — caller reports unsupported, no fallback.
/// - Other errors propagate (native failures stay observable).
async fn domain_rows(
    session: &Arc<dyn RouterBackend>,
    path: &str,
) -> Result<
    Option<(Vec<rustbox_protocol::session::RosAttributes>, bool)>,
    rustbox_protocol::transport::BackendError,
> {
    match session.list_domain_records(path, 4096).await {
        Ok(result) => Ok(Some((
            result
                .records
                .iter()
                .map(|record| record.attributes.clone())
                .collect(),
            result.complete,
        ))),
        Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
            if !session.supports_domain_engine() =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Domain-first rows for aggregated best-effort refreshes (routing):
/// native listing when supported, word query otherwise/on failure.
/// Each sub-path falls back independently, preserving the previous
/// aggregation semantics (empty list per failed sub-query).
async fn domain_or_word(
    session: &Arc<dyn RouterBackend>,
    path: &str,
    words: Vec<Vec<u8>>,
) -> (
    Vec<rustbox_protocol::session::RosAttributes>,
    Vec<rustbox_protocol::domain::DomainRecord>,
    String,
) {
    match session.list_domain_records(path, 4096).await {
        Ok(result) => {
            let attributes: Vec<_> = result
                .records
                .iter()
                .map(|record| record.attributes.clone())
                .collect();
            let suffix = match result.status {
                rustbox_protocol::domain::CollectionStatus::Complete => "",
                rustbox_protocol::domain::CollectionStatus::Partial => " (partial)",
                rustbox_protocol::domain::CollectionStatus::TimedOut => " (timed out)",
                rustbox_protocol::domain::CollectionStatus::CompletionUnknown => {
                    " (completion unknown)"
                }
                rustbox_protocol::domain::CollectionStatus::Failed => " (failed)",
                rustbox_protocol::domain::CollectionStatus::Unsupported => " (unsupported)",
            };
            (
                attributes,
                result.records,
                format!("{path}: native JG{suffix}"),
            )
        }
        Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
            if !session.supports_domain_engine() =>
        {
            match query(session, words).await {
                Ok(rows) => (
                    rows,
                    Vec::new(),
                    format!("{path}: word-query (API transport)"),
                ),
                Err(_) => (Vec::new(), Vec::new(), format!("{path}: failed")),
            }
        }
        Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => (
            Vec::new(),
            Vec::new(),
            format!("{path}: unsupported in JG catalog"),
        ),
        Err(_) => match query(session, words).await {
            Ok(rows) => (rows, Vec::new(), format!("{path}: word-query fallback")),
            Err(_) => (Vec::new(), Vec::new(), format!("{path}: failed")),
        },
    }
}

/// Toast a partial-result notice for a native domain listing.
fn toast_partial(events: &UnboundedSender<UiEvent>, label: &str, count: usize) {
    let _ = events.send(UiEvent::Toast(format!(
        "{label} listing partial: {count} record(s) before interruption"
    )));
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
        let identity = match domain_rows(&session, "/system/identity").await {
            Ok(Some((rows, _))) => rows
                .first()
                .and_then(|record| {
                    record
                        .get("identity")
                        .or_else(|| record.get("name"))
                        .cloned()
                })
                .unwrap_or_default(),
            Ok(None) => match query(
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
            },
            Err(_) => {
                // The supervisor owns reconnect; pollers just stop.
                return;
            }
        };

        while !cancel.is_cancelled() {
            let resource_records = match domain_rows(&session, "/system/resource").await {
                Ok(Some((rows, _))) => Ok(rows),
                Ok(None) => {
                    query(
                        &session,
                        vec![
                        b"/system/resource/print".to_vec(),
                        b"=.proplist=version,cpu-load,free-memory,total-memory,uptime,board-name"
                            .to_vec(),
                    ],
                    )
                    .await
                }
                Err(err) => Err(SessionError::Io(std::io::Error::other(err.to_string()))),
            };
            match resource_records {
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
///
/// Winbox (M2) sessions read through the native domain engine
/// (`list_domain_records`, JG-catalog resolved, typed records);
/// API sessions fall back to the word query because they have no
/// JG engine. The fallback is transport selection, not a silent
/// substitute for a failed native read.
pub fn refresh_interfaces(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match session.list_domain_records("/interface", 1024).await {
            Ok(result) => {
                let rows: Vec<InterfaceRow> = result
                    .records
                    .iter()
                    .map(|record| {
                        let iface =
                            rustbox_protocol::domain::InterfaceRecord::from_record(record.clone());
                        InterfaceRow {
                            id: iface.id.unwrap_or_default(),
                            name: iface.name,
                            kind: iface.interface_type,
                            mtu: iface.mtu.unwrap_or_default(),
                            l2mtu: iface.l2_mtu.unwrap_or_default(),
                            mac: iface.mac_address.unwrap_or_default(),
                            running: iface.running.unwrap_or(false),
                            disabled: iface.disabled.unwrap_or(false),
                        }
                    })
                    .collect();
                if !result.complete {
                    let _ = events.send(UiEvent::Toast(format!(
                        "interface listing partial: {} record(s) before interruption",
                        rows.len()
                    )));
                }
                let status = result.status;
                let typed_records = result.records.clone();
                let _ = events.send(UiEvent::Interfaces {
                    rows,
                    status,
                    records: typed_records,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if session.supports_domain_engine() =>
            {
                let _ = events.send(UiEvent::Toast(
                    "interface listing unsupported: no JG handler resolves /interface".into(),
                ));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("interface query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Interfaces {
                    rows,
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                    records: Vec::new(),
                });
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
        match session.list_domain_records("/ip/address", 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "address", result.records.len());
                }
                let status = result.status;
                let rows = result
                    .records
                    .iter()
                    .map(|record| AddressRow::from_attributes(&record.attributes))
                    .collect();
                let _ = events.send(UiEvent::Addresses {
                    rows,
                    records: result.records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if session.supports_domain_engine() =>
            {
                let _ = events.send(UiEvent::Toast(
                    "address listing unsupported: no JG handler resolves /ip/address".into(),
                ));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("address query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Addresses {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        match session.list_domain_records("/ip/route", 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "route", result.records.len());
                }
                let rows = result
                    .records
                    .iter()
                    .map(|record| RouteRow::from_attributes(&record.attributes))
                    .collect();
                let status = result.status;
                let typed_records = result.records;
                let _ = events.send(UiEvent::Routes {
                    rows,
                    records: typed_records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) if session.supports_domain_engine() => {
                let _ = events.send(UiEvent::Toast(format!(
                    "route listing unsupported: no JG handler resolves {path}",
                    path = "/ip/route"
                )));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("route query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Routes {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        match session.list_domain_records(path, 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "firewall", result.records.len());
                }
                let rows: Vec<FirewallRule> = result
                    .records
                    .iter()
                    .enumerate()
                    .map(|(index, record)| {
                        FirewallRule::from_attributes(index, &record.attributes)
                    })
                    .collect();
                let status = result.status;
                let typed_records = result.records;
                let _ = events.send(UiEvent::Firewall {
                    rows,
                    chain,
                    records: typed_records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) if session.supports_domain_engine() => {
                let _ = events.send(UiEvent::Toast(format!(
                    "firewall listing unsupported: no JG handler resolves {path}",
                    path = path
                )));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("firewall query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Firewall {
                    rows,
                    chain,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        match session.list_domain_records("/ip/dhcp-server/lease", 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "DHCP lease", result.records.len());
                }
                let rows = result
                    .records
                    .iter()
                    .map(|record| DhcpLease::from_attributes(&record.attributes))
                    .collect();
                let status = result.status;
                let typed_records = result.records;
                let _ = events.send(UiEvent::DhcpLeases {
                    rows,
                    records: typed_records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) if session.supports_domain_engine() => {
                let _ = events.send(UiEvent::Toast(format!(
                    "DHCP lease listing unsupported: no JG handler resolves {path}",
                    path = "/ip/dhcp-server/lease"
                )));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("DHCP lease query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::DhcpLeases {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        match session.list_interfaces_domain().await {
            Ok(result) if session.supports_domain_engine() => {
                if !result.complete {
                    toast_partial(&events, "bridge", result.records.len());
                }
                let typed_records: Vec<_> = result
                    .records
                    .iter()
                    .filter(|iface| iface.interface_type == "bridge")
                    .map(|iface| iface.record.clone())
                    .collect();
                let rows = typed_records
                    .iter()
                    .map(|record| BridgeRow::from_attributes(&record.attributes))
                    .collect();
                let status = result.status;
                let _ = events.send(UiEvent::Bridges {
                    rows,
                    records: typed_records,
                    status,
                });
                return;
            }
            Ok(_) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("bridge query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Bridges {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        match session
            .list_domain_records("/interface/bridge/port", 4096)
            .await
        {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "bridge port", result.records.len());
                }
                let rows = result
                    .records
                    .iter()
                    .map(|record| BridgePortRow::from_attributes(&record.attributes))
                    .collect();
                let status = result.status;
                let typed_records = result.records;
                let _ = events.send(UiEvent::BridgePorts {
                    rows,
                    records: typed_records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if session.supports_domain_engine() =>
            {
                let _ = events.send(UiEvent::Toast(format!(
                    "bridge port listing unsupported: no JG handler resolves {path}",
                    path = "/interface/bridge/port"
                )));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("bridge port query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::BridgePorts {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
            }
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("bridge port query failed: {err}")));
            }
        }
    });
}

/// Reload router files.
///
/// JG sessions use the typed domain listing for `/file` (the
/// catalog winner between the `[72]` and `[72,5]` generations;
/// both return the same flat records on RouterOS 7.20.8 and the
/// winning handler identity is preserved on every record). API
/// sessions keep the word query. No file mutations are sent here.
pub fn refresh_files(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match session.list_domain_records("/file", 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "file", result.records.len());
                }
                let status = result.status;
                let rows = result
                    .records
                    .iter()
                    .map(|record| {
                        let mut attrs = record.attributes.clone();
                        if let Some(name) = attrs.get("file-name").cloned() {
                            attrs.insert(String::from("name"), name);
                        }
                        if let Some(created) = attrs.get("last-modified").cloned() {
                            attrs.insert(String::from("creation-time"), created);
                        }
                        if let Some(id) = record.id() {
                            attrs.insert(String::from(".id"), id);
                        }
                        FileRow::from_attributes(&attrs)
                    })
                    .collect();
                let _ = events.send(UiEvent::Files {
                    rows,
                    records: result.records,
                    status,
                });
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if session.supports_domain_engine() =>
            {
                let _ = events.send(UiEvent::Toast(
                    "file listing unsupported: no JG handler resolves /file".into(),
                ));
                return;
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {}
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!("file query failed: {err}")));
                return;
            }
        }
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
                let _ = events.send(UiEvent::Files {
                    rows,
                    records: Vec::new(),
                    status: rustbox_protocol::domain::CollectionStatus::Complete,
                });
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
        if session.supports_domain_engine() {
            // Typed path: WireGuard interfaces are the `wireguard`
            // subtype (catalog typevalue 70) of the generic
            // interface listing; peers are their own handler
            // ([20,110], strict-resolved). Peer secrets are
            // redacted before records leave the backend.
            let ifaces = session.list_interfaces_domain().await;
            let peers = session
                .list_domain_records(
                    rustbox_protocol::domain::DomainId::WireguardPeers.path(),
                    4096,
                )
                .await;
            match (ifaces, peers) {
                (Ok(ifaces), Ok(peers)) => {
                    if !ifaces.complete {
                        toast_partial(&events, "wireguard interface", ifaces.records.len());
                    }
                    if !peers.complete {
                        toast_partial(&events, "wireguard peer", peers.records.len());
                    }
                    let iface_status = ifaces.status;
                    let peer_status = peers.status;
                    let mut iface_records: Vec<rustbox_protocol::domain::DomainRecord> = ifaces
                        .records
                        .iter()
                        .filter(|iface| {
                            rustbox_protocol::domain::is_wireguard_interface_type(
                                &iface.interface_type,
                            )
                        })
                        .map(|iface| iface.record.clone())
                        .collect();
                    // Interface records can carry the same secret
                    // fields as peers (private-key on wg interfaces);
                    // scrub before rows, inspector, or any UI use.
                    crate::model::scrub_wireguard_secrets(&mut iface_records);
                    let interfaces = iface_records
                        .iter()
                        .map(|record| WireGuardInterface::from_attributes(&record.attributes))
                        .collect();
                    let mut peer_records = peers.records;
                    crate::model::scrub_wireguard_secrets(&mut peer_records);
                    let peer_rows = peer_records
                        .iter()
                        .map(|record| WireGuardPeer::from_attributes(&record.attributes))
                        .collect();
                    let _ = events.send(UiEvent::Wireguard {
                        interfaces,
                        peers: peer_rows,
                        iface_records,
                        peer_records,
                        iface_status,
                        peer_status,
                    });
                }
                (Err(err), _) | (_, Err(err)) => {
                    let _ = events.send(UiEvent::Toast(format!("WireGuard query failed: {err}")));
                }
            }
            return;
        }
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
                    iface_records: Vec::new(),
                    peer_records: Vec::new(),
                    iface_status: rustbox_protocol::domain::CollectionStatus::Complete,
                    peer_status: rustbox_protocol::domain::CollectionStatus::Complete,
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
        let arp = match session.list_domain_records("/ip/arp", 4096).await {
            Ok(result) => {
                if !result.complete {
                    toast_partial(&events, "ARP", result.records.len());
                }
                let status = result.status;
                Ok((
                    result
                        .records
                        .iter()
                        .map(|record| ArpRow::from_attributes(&record.attributes))
                        .collect::<Vec<_>>(),
                    result.records,
                    status,
                ))
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if !session.supports_domain_engine() =>
            {
                query(
                    &session,
                    vec![
                        b"/ip/arp/print".to_vec(),
                        b"=.proplist=.id,address,mac-address,interface,dynamic,invalid,complete,comment"
                            .to_vec(),
                    ],
                )
                .await
                .map(|rows| {
                    (
                        rows.iter().map(ArpRow::from_attributes).collect(),
                        Vec::new(),
                        rustbox_protocol::domain::CollectionStatus::Complete,
                    )
                })
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                Err(SessionError::Io(std::io::Error::other(
                    "no JG handler resolves /ip/arp",
                )))
            }
            Err(err) => Err(SessionError::Io(std::io::Error::other(err.to_string()))),
        };
        let dns = match session.list_domain_records("/dns/static/entry", 4096).await {
            Ok(result) => {
                let status = result.status;
                Ok((
                    result
                        .records
                        .iter()
                        .map(|record| DnsStaticRow::from_attributes(&record.attributes))
                        .collect::<Vec<_>>(),
                    result.records,
                    status,
                ))
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand)
                if !session.supports_domain_engine() =>
            {
                query(
                    &session,
                    vec![
                        b"/ip/dns/static/print".to_vec(),
                        b"=.proplist=.id,name,address,ttl,comment,disabled".to_vec(),
                    ],
                )
                .await
                .map(|rows| {
                    (
                        rows.iter().map(DnsStaticRow::from_attributes).collect(),
                        Vec::new(),
                        rustbox_protocol::domain::CollectionStatus::Complete,
                    )
                })
            }
            Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                Err(SessionError::Io(std::io::Error::other(
                    "no JG handler resolves DNS static entries",
                )))
            }
            Err(err) => Err(SessionError::Io(std::io::Error::other(err.to_string()))),
        };

        match (arp, dns) {
            (Ok((arp, arp_records, arp_status)), Ok((dns, dns_records, dns_status))) => {
                let _ = events.send(UiEvent::ArpDns {
                    arp,
                    dns,
                    arp_records,
                    dns_records,
                    arp_status,
                    dns_status,
                });
            }
            (Err(err), _) | (_, Err(err)) => {
                let _ = events.send(UiEvent::Toast(format!("ARP/DNS query failed: {err}")));
            }
        }
    });
}

/// Reload backup files, installed packages, and routerboard firmware.
/// JG sessions read backup files via the typed `/file` listing
/// (filtered to `.backup`) and packages via typed
/// `/system/package`; RouterBOARD has no JG collection handler
/// (singleton item `[24,17]` returns empty on CHR) and keeps the
/// word query on both transports. API sessions keep word queries.
pub fn refresh_backup(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        // RouterBOARD firmware: typed singleton item ([24,17],
        // fields model/current/upgrade/factory-firmware, all
        // read-only) on JG sessions; word query on API sessions.
        // CHR has no RouterBOARD hardware: typed listing is
        // Complete-empty there, shown as blank firmware info.
        let routerboard = if session.supports_domain_engine() {
            match session.list_domain_records("/system/routerboard", 4).await {
                Ok(result) => result
                    .records
                    .first()
                    .map(|record| RouterboardInfo::from_attributes(&record.attributes))
                    .unwrap_or_default(),
                Err(err) => {
                    let _ = events.send(UiEvent::Toast(format!("routerboard query failed: {err}")));
                    RouterboardInfo::default()
                }
            }
        } else {
            match query(
                &session,
                vec![
                    b"/system/routerboard/print".to_vec(),
                    b"=.proplist=model,current-firmware,upgrade-firmware,factory-firmware".to_vec(),
                ],
            )
            .await
            {
                Ok(records) => records
                    .first()
                    .map(RouterboardInfo::from_attributes)
                    .unwrap_or_default(),
                Err(_) => RouterboardInfo::default(),
            }
        };

        if session.supports_domain_engine() {
            let (backups, backup_records, backup_status) =
                match session.list_domain_records("/file", 4096).await {
                    Ok(result) => {
                        if !result.complete {
                            toast_partial(&events, "backup file", result.records.len());
                        }
                        let status = result.status;
                        let records: Vec<rustbox_protocol::domain::DomainRecord> = result
                            .records
                            .into_iter()
                            .filter(|record| {
                                record
                                    .value("file-name")
                                    .is_some_and(|name| name.ends_with(".backup"))
                            })
                            .collect();
                        let rows = records
                            .iter()
                            .map(|record| {
                                let mut attrs = record.attributes.clone();
                                if let Some(name) = attrs.get("file-name").cloned() {
                                    attrs.insert(String::from("name"), name);
                                }
                                if let Some(created) = attrs.get("last-modified").cloned() {
                                    attrs.insert(String::from("creation-time"), created);
                                }
                                if let Some(id) = record.id() {
                                    attrs.insert(String::from(".id"), id);
                                }
                                FileRow::from_attributes(&attrs)
                            })
                            .collect();
                        (rows, records, status)
                    }
                    Err(err) => {
                        let _ = events
                            .send(UiEvent::Toast(format!("backup file listing failed: {err}")));
                        (
                            Vec::new(),
                            Vec::new(),
                            rustbox_protocol::domain::CollectionStatus::Failed,
                        )
                    }
                };
            let (packages, package_records, package_status) = match session
                .list_domain_records(
                    rustbox_protocol::domain::DomainId::SystemPackages.path(),
                    4096,
                )
                .await
            {
                Ok(result) => {
                    if !result.complete {
                        toast_partial(&events, "package", result.records.len());
                    }
                    let status = result.status;
                    let rows = result
                        .records
                        .iter()
                        .map(|record| PackageRow::from_attributes(&record.attributes))
                        .collect();
                    (rows, result.records, status)
                }
                Err(err) => {
                    let _ = events.send(UiEvent::Toast(format!("package listing failed: {err}")));
                    (
                        Vec::new(),
                        Vec::new(),
                        rustbox_protocol::domain::CollectionStatus::Failed,
                    )
                }
            };
            let _ = events.send(UiEvent::BackupState {
                backups,
                packages,
                routerboard,
                backup_records,
                package_records,
                backup_status,
                package_status,
            });
            return;
        }

        let files = query(
            &session,
            vec![
                b"/file/print".to_vec(),
                b"=.proplist=.id,name,type,size,creation-time".to_vec(),
            ],
        )
        .await;
        let packages_q = query(
            &session,
            vec![
                b"/system/package/print".to_vec(),
                b"=.proplist=.id,name,version,build-time,disabled".to_vec(),
            ],
        )
        .await;

        let backups: Vec<FileRow> = files
            .unwrap_or_default()
            .iter()
            .map(FileRow::from_attributes)
            .filter(|file| file.name.ends_with(".backup"))
            .collect();
        let packages: Vec<PackageRow> = packages_q
            .unwrap_or_default()
            .iter()
            .map(PackageRow::from_attributes)
            .collect();

        let _ = events.send(UiEvent::BackupState {
            backups,
            packages,
            routerboard,
            backup_records: Vec::new(),
            package_records: Vec::new(),
            backup_status: rustbox_protocol::domain::CollectionStatus::Complete,
            package_status: rustbox_protocol::domain::CollectionStatus::Complete,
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
///
/// JG sessions read typed records through the domain engine
/// (addresses `[20,37]`, neighbors `[20,38]`; routes are the
/// route anchor `[44,21]` filtered to the verified IPv6 subtype
/// `rtype=3`). API sessions keep the existing word queries. Each
/// path reports its own collection status/diagnostic so one
/// failing path never discards the others.
pub fn refresh_ipv6(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        async fn listing(
            session: &Arc<dyn RouterBackend>,
            events: &UnboundedSender<UiEvent>,
            path: &str,
            words: Vec<Vec<u8>>,
            label: &str,
        ) -> (
            Vec<rustbox_protocol::session::RosAttributes>,
            Vec<rustbox_protocol::domain::DomainRecord>,
            rustbox_protocol::domain::CollectionStatus,
            String,
        ) {
            use rustbox_protocol::domain::CollectionStatus;
            if session.supports_domain_engine() {
                let result = match session.list_domain_records(path, 4096).await {
                    Ok(result) => result,
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                        return (
                            Vec::new(),
                            Vec::new(),
                            CollectionStatus::Unsupported,
                            format!("{path}: unsupported in JG catalog"),
                        );
                    }
                    Err(err) => {
                        return (
                            Vec::new(),
                            Vec::new(),
                            CollectionStatus::Failed,
                            format!("{path}: failed: {err}"),
                        );
                    }
                };
                if !result.complete {
                    toast_partial(events, label, result.records.len());
                }
                let suffix = match result.status {
                    CollectionStatus::Complete => "",
                    CollectionStatus::Partial => " (partial)",
                    CollectionStatus::TimedOut => " (timed out)",
                    CollectionStatus::CompletionUnknown => " (completion unknown)",
                    CollectionStatus::Failed => " (failed)",
                    CollectionStatus::Unsupported => " (unsupported)",
                };
                let attrs: Vec<_> = result
                    .records
                    .iter()
                    .map(|record| record.attributes.clone())
                    .collect();
                let status = result.status;
                (
                    attrs,
                    result.records,
                    status,
                    format!("{path}: native JG{suffix}"),
                )
            } else {
                match query(session, words).await {
                    Ok(rows) => (
                        rows,
                        Vec::new(),
                        CollectionStatus::Complete,
                        format!("{path}: word-query (API transport)"),
                    ),
                    Err(_) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("{path}: failed"),
                    ),
                }
            }
        }

        let (address_attrs, address_records, address_status, address_diag) = listing(
            &session,
            &events,
            "/ipv6/address",
            vec![
                b"/ipv6/address/print".to_vec(),
                b"=.proplist=.id,address,interface,disabled,comment".to_vec(),
            ],
            "IPv6 address",
        )
        .await;

        // ROS6 JG catalogs expose IPv6 address only through an
        // Info-wrapped handler identical to the IPv4 anchor
        // ([103,79,20,1]); presenting its rows verbatim would
        // show IPv4 addresses as IPv6 (and offer their ids to
        // IPv6 remove/toggle). Keep only IPv6 literals — a real
        // IPv6 address value always contains ':'. ROS7 uses the
        // distinct [20,37] handler and is unaffected. Routes get
        // the strict rtype=3 filter below instead.
        let address_records_before = address_records.len();
        let address_records: Vec<_> = address_records
            .into_iter()
            .filter(|record| crate::model::address_is_ipv6(&record.attributes))
            .collect();
        let address_attrs: Vec<_> = address_attrs
            .into_iter()
            .filter(crate::model::address_is_ipv6)
            .collect();
        let address_diag = if address_records.len() != address_records_before {
            format!("{address_diag} (non-IPv6 rows filtered)")
        } else {
            address_diag
        };

        // IPv6 routes share the route anchor handler with IPv4;
        // filter strictly to the verified IPv6 subtype (rtype=3).
        let (route_attrs, route_records, route_status, route_diag) = if session
            .supports_domain_engine()
        {
            match session.list_domain_records("/ip/route", 4096).await {
                Ok(result) => {
                    if !result.complete {
                        toast_partial(&events, "IPv6 route", result.records.len());
                    }
                    let status = result.status;
                    let filtered = rustbox_protocol::domain::filter_ipv6_routes(result);
                    let suffix = match status {
                        rustbox_protocol::domain::CollectionStatus::Complete => "",
                        rustbox_protocol::domain::CollectionStatus::Partial => " (partial)",
                        rustbox_protocol::domain::CollectionStatus::TimedOut => " (timed out)",
                        rustbox_protocol::domain::CollectionStatus::CompletionUnknown => {
                            " (completion unknown)"
                        }
                        rustbox_protocol::domain::CollectionStatus::Failed => " (failed)",
                        rustbox_protocol::domain::CollectionStatus::Unsupported => " (unsupported)",
                    };
                    let attrs: Vec<_> = filtered
                        .records
                        .iter()
                        .map(|record| record.attributes.clone())
                        .collect();
                    (
                        attrs,
                        filtered.records,
                        status,
                        format!("/ipv6/route: native JG{suffix} (rtype=3 subtype of [44,21])"),
                    )
                }
                Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => (
                    Vec::new(),
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Unsupported,
                    String::from("/ipv6/route: unsupported in JG catalog"),
                ),
                Err(err) => (
                    Vec::new(),
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Failed,
                    format!("/ipv6/route: failed: {err}"),
                ),
            }
        } else {
            match query(
                &session,
                vec![
                    b"/ipv6/route/print".to_vec(),
                    b"=.proplist=.id,dst-address,gateway,distance,disabled,active,static,dynamic"
                        .to_vec(),
                ],
            )
            .await
            {
                Ok(rows) => (
                    rows,
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Complete,
                    String::from("/ipv6/route: word-query (API transport)"),
                ),
                Err(_) => (
                    Vec::new(),
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Failed,
                    String::from("/ipv6/route: failed"),
                ),
            }
        };

        let (neighbor_attrs, neighbor_records, neighbor_status, neighbor_diag) = listing(
            &session,
            &events,
            "/ipv6/neighbor",
            vec![
                b"/ipv6/neighbor/print".to_vec(),
                b"=.proplist=.id,address,mac-address,interface,status,dynamic".to_vec(),
            ],
            "IPv6 neighbor",
        )
        .await;

        let _ = events.send(UiEvent::Ipv6 {
            addresses: address_attrs
                .iter()
                .map(Ipv6AddressRow::from_attributes)
                .collect(),
            routes: route_attrs
                .iter()
                .map(Ipv6RouteRow::from_attributes)
                .collect(),
            neighbors: neighbor_attrs
                .iter()
                .map(Ipv6NeighborRow::from_attributes)
                .collect(),
            address_records,
            route_records,
            neighbor_records,
            address_status,
            route_status,
            neighbor_status,
            diagnostics: vec![address_diag, route_diag, neighbor_diag],
        });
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
        let (interfaces, generation, typed_records, status) = match session
            .list_interfaces_domain()
            .await
        {
            Ok(result) if session.supports_domain_engine() => {
                if !result.complete {
                    toast_partial(&events, "wireless", result.records.len());
                }
                let filtered: Vec<_> = result
                    .records
                    .iter()
                    .filter(|iface| {
                        rustbox_protocol::domain::is_wireless_interface_type(&iface.interface_type)
                    })
                    .cloned()
                    .collect();
                let rows = filtered
                    .iter()
                    .map(|iface| iface.record.attributes.clone())
                    .collect();
                let typed = filtered.into_iter().map(|iface| iface.record).collect();
                let status = result.status;
                (rows, "wifi", typed, status)
            }
            _ => match query(
                &session,
                vec![
                    b"/interface/wifi/print".to_vec(),
                    b"=.proplist=.id,name,ssid,band,channel,disabled,running".to_vec(),
                ],
            )
            .await
            {
                Ok(records) => (
                    records,
                    "wifi",
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Complete,
                ),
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
                    Vec::new(),
                    rustbox_protocol::domain::CollectionStatus::Complete,
                ),
            },
        };

        let registration_path = if generation == "wifi" {
            "/interface/wifi/registration-table"
        } else {
            "/interface/wireless/registration-table"
        };
        let (registrations, registration_records, registration_diagnostic, registration_status) =
            if session.supports_domain_engine() {
                match session.list_domain_records(registration_path, 4096).await {
                    Ok(result) => {
                        if !result.complete {
                            toast_partial(&events, "WiFi registration", result.records.len());
                        }
                        let attrs: Vec<_> = result
                            .records
                            .iter()
                            .map(|record| record.attributes.clone())
                            .collect();
                        let status = result.status;
                        let diagnostic = format!(
                            "{registration_path}: native JG{}",
                            match status {
                                rustbox_protocol::domain::CollectionStatus::Complete => "",
                                rustbox_protocol::domain::CollectionStatus::Partial => " (partial)",
                                rustbox_protocol::domain::CollectionStatus::TimedOut =>
                                    " (timed out)",
                                rustbox_protocol::domain::CollectionStatus::CompletionUnknown =>
                                    " (completion unknown)",
                                rustbox_protocol::domain::CollectionStatus::Failed => " (failed)",
                                rustbox_protocol::domain::CollectionStatus::Unsupported =>
                                    " (unsupported)",
                            }
                        );
                        (attrs, result.records, diagnostic, status)
                    }
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => (
                        Vec::new(),
                        Vec::new(),
                        format!("{registration_path}: unsupported in JG catalog"),
                        rustbox_protocol::domain::CollectionStatus::Unsupported,
                    ),
                    Err(err) => (
                        Vec::new(),
                        Vec::new(),
                        format!("{registration_path}: failed: {err}"),
                        rustbox_protocol::domain::CollectionStatus::Failed,
                    ),
                }
            } else {
                match query(
                    &session,
                    vec![
                    format!("{registration_path}/print").into_bytes(),
                    b"=.proplist=.id,interface,mac-address,signal-strength,tx-rate,rx-rate,uptime"
                        .to_vec(),
                ],
                )
                .await
                {
                    Ok(rows) => (
                        rows,
                        Vec::new(),
                        format!("{registration_path}: word-query (API transport)"),
                        rustbox_protocol::domain::CollectionStatus::Complete,
                    ),
                    Err(_) => (
                        Vec::new(),
                        Vec::new(),
                        format!("{registration_path}: failed"),
                        rustbox_protocol::domain::CollectionStatus::Failed,
                    ),
                }
            };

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
            records: typed_records,
            registration_records,
            registration_diagnostic,
            status,
            registration_status,
        });
    });
}

/// Spawn one bounded asynchronous reference lookup. The result is
/// delivered as `UiEvent::ReferenceResolved` with the dispatch
/// generation; the UI discards stale generations.
pub fn spawn_reference_lookup(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    router_key: String,
    generation: u64,
    kind: ReferenceKind,
    reference: ReferenceMatch,
) {
    runtime.spawn(async move {
        let outcome = match tokio::time::timeout(Duration::from_secs(10), async {
            resolve_reference_candidates(&session, &router_key, kind, &reference).await
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => ReferenceResolution::Failed {
                router_key: router_key.clone(),
                kind,
                reference: reference.clone(),
                message: format!(
                    "reference lookup timed out resolving {} '{}'",
                    kind.label(),
                    reference.value()
                ),
            },
        };
        let _ = events.send(UiEvent::ReferenceResolved {
            router_key,
            generation,
            outcome: Box::new(outcome),
        });
    });
}

async fn resolve_reference_candidates(
    session: &Arc<dyn RouterBackend>,
    router_key: &str,
    kind: ReferenceKind,
    reference: &ReferenceMatch,
) -> ReferenceResolution {
    let router_key = router_key.to_string();
    let reference = reference.clone();
    let unsupported = |path: &str| ReferenceResolution::Unsupported {
        router_key: router_key.clone(),
        kind,
        reference: reference.clone(),
        message: format!(
            "{path}: {} reference cannot be resolved through available metadata",
            kind.label()
        ),
    };
    let failed = |message: String| ReferenceResolution::Failed {
        router_key: router_key.clone(),
        kind,
        reference: reference.clone(),
        message,
    };
    match kind {
        ReferenceKind::Interface => {
            if session.supports_domain_engine() {
                match session.list_interfaces_domain().await {
                    Ok(result) => {
                        let candidates: Vec<ReferenceCandidate> = result
                            .records
                            .iter()
                            .map(|iface| ReferenceCandidate::from_domain_record(&iface.record))
                            .collect();
                        crate::model::ReferenceResolver::match_candidates(
                            router_key,
                            kind,
                            reference,
                            &candidates,
                        )
                    }
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                        unsupported("/interface")
                    }
                    Err(err) => failed(format!("interface reference lookup failed: {err}")),
                }
            } else {
                match query(
                    session,
                    vec![
                        b"/interface/print".to_vec(),
                        b"=.proplist=.id,name,type,mtu,l2mtu,mac-address,running,disabled".to_vec(),
                    ],
                )
                .await
                {
                    Ok(rows) => {
                        let candidates: Vec<ReferenceCandidate> = rows
                            .iter()
                            .map(ReferenceCandidate::from_attributes)
                            .collect();
                        crate::model::ReferenceResolver::match_candidates(
                            router_key,
                            kind,
                            reference,
                            &candidates,
                        )
                    }
                    Err(err) => failed(format!("interface reference lookup failed: {err}")),
                }
            }
        }
        ReferenceKind::Bridge => {
            if session.supports_domain_engine() {
                match session.list_interfaces_domain().await {
                    Ok(result) => {
                        let candidates: Vec<ReferenceCandidate> = result
                            .records
                            .iter()
                            .filter(|iface| iface.interface_type.eq_ignore_ascii_case("bridge"))
                            .map(|iface| ReferenceCandidate::from_domain_record(&iface.record))
                            .collect();
                        crate::model::ReferenceResolver::match_candidates(
                            router_key,
                            kind,
                            reference,
                            &candidates,
                        )
                    }
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                        unsupported("/interface/bridge")
                    }
                    Err(err) => failed(format!("bridge reference lookup failed: {err}")),
                }
            } else {
                match query(
                    session,
                    vec![
                        b"/interface/bridge/print".to_vec(),
                        b"=.proplist=.id,name,mac-address,disabled".to_vec(),
                    ],
                )
                .await
                {
                    Ok(rows) => {
                        let candidates: Vec<ReferenceCandidate> = rows
                            .iter()
                            .map(ReferenceCandidate::from_attributes)
                            .collect();
                        crate::model::ReferenceResolver::match_candidates(
                            router_key,
                            kind,
                            reference,
                            &candidates,
                        )
                    }
                    Err(err) => failed(format!("bridge reference lookup failed: {err}")),
                }
            }
        }
    }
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

/// Poll the router log every second while the tab is alive.
/// JG sessions use the typed `/log` domain listing (verified
/// alias `[3,4]`, paginated collection lifecycle); API sessions
/// keep the word-query poller. Errors toast and stop the poller
/// without clearing previously displayed data.
pub fn spawn_log(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
    cancel: CancellationToken,
) {
    runtime.spawn(async move {
        while !cancel.is_cancelled() {
            if session.supports_domain_engine() {
                let outcome = session.list_domain_records("/log", 4096).await;
                match outcome {
                    Ok(result) => {
                        if !result.complete {
                            toast_partial(&events, "log", result.records.len());
                        }
                        let status = result.status;
                        let _ = events.send(UiEvent::LogSnapshot {
                            records: result.records,
                            rows: Vec::new(),
                            typed: true,
                            status,
                        });
                    }
                    Err(err) => {
                        let _ = events.send(UiEvent::Toast(format!("log query failed: {err}")));
                        break;
                    }
                }
            } else {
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
                        let _ = events.send(UiEvent::LogSnapshot {
                            records: Vec::new(),
                            rows,
                            typed: false,
                            status: rustbox_protocol::domain::CollectionStatus::Complete,
                        });
                    }
                    Err(err) => {
                        let _ = events.send(UiEvent::Toast(format!("log query failed: {err}")));
                        break;
                    }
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

/// Legacy row projection of one typed simple-queue record: the
/// word-query `max-limit`/`rate` combined keys are synthesized
/// from the split upload/download fields so existing row-based
/// actions (id/disabled) keep working unchanged.
fn queue_row_from_typed(record: &rustbox_protocol::domain::DomainRecord) -> QueueRow {
    let mut attrs = record.attributes.clone();
    fn combined(
        attrs: &rustbox_protocol::session::RosAttributes,
        up: &str,
        down: &str,
    ) -> Option<String> {
        match (attrs.get(up), attrs.get(down)) {
            (Some(u), Some(d)) => Some(format!("{u}/{d}")),
            (Some(u), None) => Some(u.clone()),
            (None, Some(d)) => Some(d.clone()),
            (None, None) => None,
        }
    }
    let max_limit = if attrs.contains_key("max-limit") {
        None
    } else {
        combined(&attrs, "upload-max-limit", "download-max-limit")
    };
    if let Some(v) = max_limit {
        attrs.insert(String::from("max-limit"), v);
    }
    let rate = if attrs.contains_key("rate") {
        None
    } else {
        combined(&attrs, "upload-avg-rate", "download-avg-rate")
    };
    if let Some(v) = rate {
        attrs.insert(String::from("rate"), v);
    }
    if let Some(id) = record.id() {
        attrs.entry(String::from(".id")).or_insert(id);
    }
    QueueRow::from_attributes(&attrs)
}

/// Fetch simple queues once: typed domain listing on JG sessions
/// (verified alias `[20,9]`), word query on API sessions.
/// JG unsupported errors propagate — no silent wrong-handler or
/// word fallback on native sessions.
async fn fetch_queues(
    session: &Arc<dyn RouterBackend>,
) -> Result<
    (
        Vec<QueueRow>,
        Vec<rustbox_protocol::domain::DomainRecord>,
        rustbox_protocol::domain::CollectionStatus,
    ),
    String,
> {
    if session.supports_domain_engine() {
        let result = session
            .list_domain_records(rustbox_protocol::domain::DomainId::QueueSimple.path(), 4096)
            .await
            .map_err(|err| err.to_string())?;
        let status = result.status;
        let mut records = result.records;
        for record in records.iter_mut() {
            crate::model::repair_queue_target(record);
            crate::model::repair_queue_disabled(record);
        }
        let rows = records.iter().map(queue_row_from_typed).collect();
        return Ok((rows, records, status));
    }
    let records = query(session, queue_print_words())
        .await
        .map_err(|err| err.to_string())?;
    let rows = records.iter().map(QueueRow::from_attributes).collect();
    Ok((
        rows,
        Vec::new(),
        rustbox_protocol::domain::CollectionStatus::Complete,
    ))
}

/// Reload simple queues once.
pub fn refresh_queues(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        match fetch_queues(&session).await {
            Ok((rows, records, status)) => {
                if status != rustbox_protocol::domain::CollectionStatus::Complete {
                    toast_partial(&events, "queue", records.len());
                }
                let _ = events.send(UiEvent::Queues {
                    rows,
                    records,
                    status,
                });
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
            match fetch_queues(&session).await {
                Ok((rows, records, status)) => {
                    let _ = events.send(UiEvent::Queues {
                        rows,
                        records,
                        status,
                    });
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
        let gateway_ref = &gateway;
        let attempt = tokio::time::timeout(Duration::from_secs(30), async move {
            if tls {
                RouterOsSession::connect_tls(
                    gateway_ref,
                    port,
                    credentials,
                    TlsPolicy::Tofu {
                        expected_fingerprint: tls_fingerprint,
                    },
                )
                .await
            } else {
                RouterOsSession::connect(gateway_ref, port, credentials).await
            }
        })
        .await;
        let session = match attempt {
            Ok(attempt) => attempt,
            Err(_) => Err(SessionError::Io(std::io::Error::other(
                "RoMON gateway connection timed out",
            ))),
        };

        let session = match session {
            Ok(session) => session,
            Err(err) => {
                let _ = events.send(UiEvent::Toast(format!(
                    "RoMON gateway connection failed: {err}"
                )));
                // Clear the discovering spinner/button in the UI
                // (main resets romon_discovering on RomonAgents).
                let _ = events.send(UiEvent::RomonAgents(Vec::new()));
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
/// Typed RouterOS version detection via the resource singleton
/// (needs a loaded catalog). Returns `None` on any failure —
/// callers must not guess a generation from that.
async fn typed_version_detect(backend: &Arc<dyn RouterBackend>) -> Option<RouterVersion> {
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        backend.list_domain_records("/system/resource", 1),
    )
    .await
    .ok()?
    .ok()?;
    let version = result.records.first()?.value("version")?;
    match RouterVersion::detect(&version) {
        RouterVersion::Unknown => None,
        detected => Some(detected),
    }
}

pub fn connect_winbox(
    tasks: &mut tokio::task::JoinSet<()>,
    runtime: &Handle,
    host: String,
    port: u16,
    username: String,
    password: String,
    events: UnboundedSender<UiEvent>,
) {
    tasks.spawn_on(
        async move {
        let address = format!("{host}:{port}");
        let mut transport =
            match tokio::time::timeout(Duration::from_secs(30), M2Transport::connect(&address))
                .await
            {
                Ok(Ok(transport)) => transport,
                Ok(Err(err)) => {
                    let _ = events.send(UiEvent::Disconnected(format!(
                        "Winbox connect failed: {err}"
                    )));
                    return;
                }
                Err(_) => {
                    let _ = events.send(UiEvent::Disconnected(String::from(
                        "Winbox connect timed out",
                    )));
                    return;
                }
            };

        let _ = events.send(UiEvent::Toast(String::from("Authenticating…")));
        let password = zeroize::Zeroizing::new(password);
        match tokio::time::timeout(
            Duration::from_secs(30),
            transport.login(&username, password.as_str()),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = events.send(UiEvent::Disconnected(format!(
                    "Winbox authentication failed: {err}"
                )));
                return;
            }
            Err(_) => {
                let _ = events.send(UiEvent::Disconnected(String::from(
                    "Winbox authentication timed out",
                )));
                return;
            }
        }

        let m2_catalog = Arc::new(std::sync::Mutex::new(M2Catalog::with_known_handlers()));
        let jg_catalog = Arc::new(std::sync::Mutex::new(JgCatalog::new()));
        let multiplexer = Arc::new(transport.into_multiplexer(m2_catalog, jg_catalog.clone()));
        let backend: Arc<dyn RouterBackend> = multiplexer.clone();

        // Detect the RouterOS generation BEFORE touching any
        // catalog cache: schemas are not interchangeable across
        // generations, so the cache is version-scoped (v6/v7) and
        // a foreign-generation cache must never seed this session.
        let _ = events.send(UiEvent::Toast(String::from(
            "Authenticated — detecting RouterOS version…",
        )));
        // Generation detection BEFORE any catalog is trusted.
        // Measured root cause of long connects (M24): the word
        // query below takes ~22 s and returns empty while the JG
        // catalog is still empty (slow mepty fallback), on both
        // generations. A typed resource listing against a loaded
        // catalog answers in milliseconds — so first validate a
        // generation-scoped cache by listing against it; a
        // mismatch discards that cache without using it.
        let mut detected_version = RouterVersion::Unknown;
        for generation in [RouterVersion::V6, RouterVersion::V7] {
            let suffix = match generation {
                RouterVersion::V6 => "v6",
                _ => "v7",
            };
            let candidate = CatalogCache::for_version_suffix(suffix);
            let Ok(Some(bytes)) = candidate.load() else {
                continue;
            };
            let Ok(parsed) = JgCatalog::decode(&bytes) else {
                let _ = events.send(UiEvent::Toast(format!(
                    "Ignoring corrupt JG cache ({suffix})"
                )));
                continue;
            };
            *jg_catalog.lock().expect("jg catalog mutex poisoned") = parsed;
            match typed_version_detect(&backend).await {
                Some(version) if version == generation => {
                    detected_version = version;
                    break;
                }
                _ => {
                    *jg_catalog.lock().expect("jg catalog mutex poisoned") = JgCatalog::new();
                }
            }
        }
        // Word fallback only with a loaded catalog: with an empty
        // catalog it takes ~22 s and returns empty on both
        // generations (M24 measurement), and the post-download
        // typed re-detect below still fixes the generation (and
        // the scoped cache suffix) after a fresh fetch.
        if detected_version == RouterVersion::Unknown && !multiplexer.jg_catalog().is_empty() {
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
                    detected_version = RouterVersion::detect(version);
                }
            }
        }
        if detected_version != RouterVersion::Unknown {
            *multiplexer
                .version_handle()
                .lock()
                .expect("version mutex poisoned") = detected_version;
        }
        let cache_suffix = match detected_version {
            RouterVersion::V6 => "v6",
            RouterVersion::V7 => "v7",
            RouterVersion::Unknown => "current",
        };
        let scoped_cache = CatalogCache::for_version_suffix(cache_suffix);
        if detected_version != RouterVersion::Unknown && multiplexer.jg_catalog().is_empty() {
            // Word-detect succeeded but no cache was validated
            // above: load the generation-scoped cache now.
            match scoped_cache.load() {
                Ok(Some(bytes)) => match JgCatalog::decode(&bytes) {
                    Ok(parsed) => {
                        *jg_catalog.lock().expect("jg catalog mutex poisoned") = parsed;
                    }
                    Err(err) => {
                        let _ = events.send(UiEvent::Toast(format!(
                            "Ignoring corrupt JG cache: {err}"
                        )));
                    }
                },
                Ok(None) => {}
                Err(err) => {
                    let _ =
                        events.send(UiEvent::Toast(format!("JG cache read failed: {err}")));
                }
            }
        }
        if detected_version == RouterVersion::Unknown {
            let _ = events.send(UiEvent::Toast(String::from(
                "RouterOS version not detected; fetching catalog without cache reuse",
            )));
        }

        // Populate the catalog on first contact; reuse the saved cache afterwards.
        let mut live_catalog = multiplexer.jg_catalog();
        if live_catalog.is_empty() {
            let _ = events.send(UiEvent::Toast(String::from("Loading JG catalog…")));
            match tokio::time::timeout(
                Duration::from_secs(60),
                multiplexer.refresh_jg_catalog(),
            )
            .await
            {
                Ok(Ok(report)) if report.entries > 0 => {
                    live_catalog = multiplexer.jg_catalog();
                    let _ = events.send(UiEvent::Toast(format!(
                        "JG catalog: {} entries from {}/{} bundles ({} static / {} dynamic enums)",
                        report.entries,
                        report.decoded,
                        report.plugins,
                        report.static_enums,
                        report.dynamic_enums
                    )));
                }
                Ok(Ok(report)) => {
                    let _ = events.send(UiEvent::Toast(format!(
                        "JG catalog empty ({} plugins, {} opened, {} decoded); using mepty fallback",
                        report.plugins, report.opened, report.decoded
                    )));
                }
                Ok(Err(err)) => {
                    let _ = events.send(UiEvent::Toast(format!(
                        "JG catalog fetch failed: {err}; using mepty fallback"
                    )));
                }
                Err(_) => {
                    let _ = events.send(UiEvent::Toast(String::from(
                        "JG catalog fetch timed out; using mepty fallback",
                    )));
                }
            }
        }
        if detected_version == RouterVersion::Unknown && !live_catalog.is_empty() {
            if let Some(version) = typed_version_detect(&backend).await {
                detected_version = version;
                *multiplexer
                    .version_handle()
                    .lock()
                    .expect("version mutex poisoned") = detected_version;
            }
        }
        if !live_catalog.is_empty() {
            let final_suffix = match detected_version {
                RouterVersion::V6 => "v6",
                RouterVersion::V7 => "v7",
                RouterVersion::Unknown => "current",
            };
            let scoped_cache = CatalogCache::for_version_suffix(final_suffix);
            if let Err(err) = scoped_cache.save(&live_catalog.encode()) {
                let _ = events.send(UiEvent::Toast(format!("JG cache save failed: {err}")));
            }
        }

        let trace = multiplexer.trace_handle();
        let _ = events.send(UiEvent::M2TraceHandle(trace));
        let _ = events.send(UiEvent::Connected { session: backend });
        },
        runtime,
    );
}

/// Reload routing RIB, BGP sessions, and OSPF tables.
pub fn refresh_routing(
    runtime: &Handle,
    session: Arc<dyn RouterBackend>,
    events: UnboundedSender<UiEvent>,
) {
    runtime.spawn(async move {
        let version = session.router_version();
        let (routes, routes_typed, routes_diag) = domain_or_word(
            &session,
            routes_path(version),
            vec![
                format!("{}/print", routes_path(version)).into_bytes(),
                b"=.proplist=.id,dst-address,gateway,distance,routing-table,bgp-as-path,active,bgp,ospf,static,connected,ecmp"
                    .to_vec(),
            ],
        )
        .await;

        let (mut bgp_records, mut bgp_typed, mut bgp_diag) = domain_or_word(
            &session,
            bgp_session_path(version),
            vec![
                format!("{}/print", bgp_session_path(version)).into_bytes(),
                b"=.proplist=.id,name,remote-address,address,remote-as,as,state,uptime,prefix-count,received-prefix-count"
                    .to_vec(),
            ],
        )
        .await;
        if bgp_connection_path(version) != bgp_session_path(version) {
            let (extra_bgp, extra_typed, bgp_conn_diag) = domain_or_word(
                    &session,
                    bgp_connection_path(version),
                    vec![
                        format!("{}/print", bgp_connection_path(version)).into_bytes(),
                        b"=.proplist=.id,name,remote-address,remote-as,state,uptime"
                            .to_vec(),
                    ],
                )
                .await;
            bgp_records.extend(extra_bgp);
            bgp_typed.extend(extra_typed);
            bgp_diag = format!("{bgp_diag}; {bgp_conn_diag}");
        }

        let paths = ospf_paths(version);
        let (ospf_instances, ospf_inst_typed, ospf_inst_diag) = domain_or_word(
            &session,
            paths.instance,
            vec![
                format!("{}/print", paths.instance).into_bytes(),
                b"=.proplist=.id,name,router-id,version".to_vec(),
            ],
        )
        .await;
        let (ospf_areas, ospf_area_typed, ospf_area_diag) = domain_or_word(
            &session,
            paths.area,
            vec![
                format!("{}/print", paths.area).into_bytes(),
                b"=.proplist=.id,name,area-id,instance".to_vec(),
            ],
        )
        .await;
        let (ospf_neighbors, ospf_nbr_typed, ospf_nbr_diag) = domain_or_word(
            &session,
            paths.neighbor,
            vec![
                format!("{}/print", paths.neighbor).into_bytes(),
                b"=.proplist=.id,address,router-id,state,priority,dead-time,interface"
                    .to_vec(),
            ],
        )
        .await;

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
            diagnostics: vec![
                routes_diag,
                bgp_diag,
                ospf_inst_diag,
                ospf_area_diag,
                ospf_nbr_diag,
            ],
            typed: vec![
                (String::from("routes"), routes_typed),
                (String::from("bgp"), bgp_typed),
                (String::from("ospf-instance"), ospf_inst_typed),
                (String::from("ospf-area"), ospf_area_typed),
                (String::from("ospf-neighbor"), ospf_nbr_typed),
            ],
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
        use rustbox_protocol::domain::CollectionStatus;
        let suffix = |status: CollectionStatus| match status {
            CollectionStatus::Complete => "",
            CollectionStatus::Partial => " (partial)",
            CollectionStatus::TimedOut => " (timed out)",
            CollectionStatus::CompletionUnknown => " (completion unknown)",
            CollectionStatus::Failed => " (failed)",
            CollectionStatus::Unsupported => " (unsupported)",
        };
        let mut diagnostics: Vec<String> = Vec::new();

        // Wave2 manager is a QuickSet singleton item ([138,16]);
        // read it through the domain engine on JG sessions. Legacy
        // routers have no wave2 manager, so an unsupported typed
        // attempt falls through to the generation word probe below.
        let mut typed_manager: Option<rustbox_protocol::domain::DomainRecord> = None;
        if session.supports_domain_engine() {
            match session
                .list_domain_records("/interface/wifi/capsman", 16)
                .await
            {
                Ok(result) => {
                    diagnostics.push(format!(
                        "/interface/wifi/capsman: native JG{}",
                        suffix(result.status)
                    ));
                    typed_manager = result.records.into_iter().next();
                }
                Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => {
                    diagnostics.push(String::from(
                        "/interface/wifi/capsman: unsupported in JG catalog",
                    ));
                }
                Err(err) => {
                    diagnostics.push(format!("/interface/wifi/capsman: failed: {err}"));
                }
            }
        }

        let (manager_rows, paths, generation) = if let Some(record) = &typed_manager {
            (
                vec![record.attributes.clone()],
                capsman_paths(session.router_version(), true),
                "wifi",
            )
        } else {
            let wifi_probe = query(&session, vec![b"/interface/wifi/capsman/print".to_vec()]).await;
            match wifi_probe {
                Ok(rows) => {
                    diagnostics.push(String::from("/interface/wifi/capsman: word-query"));
                    (rows, capsman_paths(session.router_version(), true), "wifi")
                }
                Err(_) => {
                    diagnostics.push(String::from("/caps-man/manager: word-query"));
                    (
                        query(&session, vec![b"/caps-man/manager/print".to_vec()])
                            .await
                            .unwrap_or_default(),
                        capsman_paths(session.router_version(), false),
                        "wireless",
                    )
                }
            }
        };

        async fn caps_listing(
            session: &Arc<dyn RouterBackend>,
            events: &UnboundedSender<UiEvent>,
            path: &str,
            words: Vec<Vec<u8>>,
            label: &str,
        ) -> (
            Vec<rustbox_protocol::session::RosAttributes>,
            Vec<rustbox_protocol::domain::DomainRecord>,
            CollectionStatus,
            String,
        ) {
            if session.supports_domain_engine() {
                match session.list_domain_records(path, 4096).await {
                    Ok(result) => {
                        if !result.complete {
                            toast_partial(events, label, result.records.len());
                        }
                        let attrs: Vec<_> = result
                            .records
                            .iter()
                            .map(|record| record.attributes.clone())
                            .collect();
                        let status = result.status;
                        let suffix = match status {
                            CollectionStatus::Complete => "",
                            CollectionStatus::Partial => " (partial)",
                            CollectionStatus::TimedOut => " (timed out)",
                            CollectionStatus::CompletionUnknown => " (completion unknown)",
                            CollectionStatus::Failed => " (failed)",
                            CollectionStatus::Unsupported => " (unsupported)",
                        };
                        (
                            attrs,
                            result.records,
                            status,
                            format!("{path}: native JG{suffix}"),
                        )
                    }
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Unsupported,
                        format!("{path}: unsupported in JG catalog"),
                    ),
                    Err(err) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("{path}: failed: {err}"),
                    ),
                }
            } else {
                match query(session, words).await {
                    Ok(rows) => (
                        rows,
                        Vec::new(),
                        CollectionStatus::Complete,
                        format!("{path}: word-query (API transport)"),
                    ),
                    Err(_) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("{path}: failed"),
                    ),
                }
            }
        }

        let (radio_attrs, radio_records, radio_status, radio_diag) = if generation == "wifi" {
            caps_listing(
                &session,
                &events,
                paths.radios,
                vec![format!("{}/print", paths.radios).into_bytes()],
                "CAPsMAN radio",
            )
            .await
        } else {
            match query(
                &session,
                vec![format!("{}/print", paths.radios).into_bytes()],
            )
            .await
            {
                Ok(rows) => (
                    rows,
                    Vec::new(),
                    CollectionStatus::Complete,
                    format!("{}: word-query", paths.radios),
                ),
                Err(_) => (
                    Vec::new(),
                    Vec::new(),
                    CollectionStatus::Failed,
                    format!("{}: failed", paths.radios),
                ),
            }
        };
        diagnostics.push(radio_diag);

        let (provisioning_attrs, provisioning_records, provisioning_status, provisioning_diag) =
            if generation == "wifi" {
                caps_listing(
                    &session,
                    &events,
                    paths.provisioning,
                    vec![format!("{}/print", paths.provisioning).into_bytes()],
                    "CAPsMAN provisioning",
                )
                .await
            } else {
                match query(
                    &session,
                    vec![format!("{}/print", paths.provisioning).into_bytes()],
                )
                .await
                {
                    Ok(rows) => (
                        rows,
                        Vec::new(),
                        CollectionStatus::Complete,
                        format!("{}: word-query", paths.provisioning),
                    ),
                    Err(_) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("{}: failed", paths.provisioning),
                    ),
                }
            };
        diagnostics.push(provisioning_diag);

        let (registrations, registration_records, registration_status, registration_diag) =
            if generation == "wifi" {
                caps_listing(
                    &session,
                    &events,
                    paths.registrations,
                    vec![format!("{}/print", paths.registrations).into_bytes()],
                    "CAPsMAN registration",
                )
                .await
            } else {
                match query(
                    &session,
                    vec![format!("{}/print", paths.registrations).into_bytes()],
                )
                .await
                {
                    Ok(rows) => (
                        rows,
                        Vec::new(),
                        CollectionStatus::Complete,
                        format!("{}: word-query", paths.registrations),
                    ),
                    Err(_) => (
                        Vec::new(),
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("{}: failed", paths.registrations),
                    ),
                }
            };
        diagnostics.push(registration_diag);

        let (remote_records, remote_status, remote_diag) =
            if generation == "wifi" && session.supports_domain_engine() {
                match session.list_domain_records("/remote/cap", 4096).await {
                    Ok(result) => {
                        if !result.complete {
                            toast_partial(&events, "Remote CAP", result.records.len());
                        }
                        let status = result.status;
                        let suffix = suffix(status);
                        (
                            result.records,
                            status,
                            format!("/remote/cap: native JG{suffix}"),
                        )
                    }
                    Err(rustbox_protocol::transport::BackendError::UnsupportedCommand) => (
                        Vec::new(),
                        CollectionStatus::Unsupported,
                        String::from("/remote/cap: unsupported in JG catalog"),
                    ),
                    Err(err) => (
                        Vec::new(),
                        CollectionStatus::Failed,
                        format!("/remote/cap: failed: {err}"),
                    ),
                }
            } else {
                (
                    Vec::new(),
                    CollectionStatus::Unsupported,
                    String::from("/remote/cap: unsupported on this transport/generation"),
                )
            };
        diagnostics.push(remote_diag);

        let radio_rows: Vec<CapsmanRadio> = radio_attrs
            .iter()
            .map(|attrs| {
                let mut mapped = attrs.clone();
                if let Some(mac) = mapped.get("radio-mac").cloned() {
                    mapped.insert(String::from("mac-address"), mac);
                }
                if let Some(name) = mapped.get("interface").cloned() {
                    mapped.insert(String::from("name"), name);
                }
                CapsmanRadio::from_attributes(&mapped)
            })
            .collect();
        let provisioning_rows: Vec<CapsmanProvisioning> = provisioning_attrs
            .iter()
            .map(|attrs| {
                let mut mapped = attrs.clone();
                if let Some(bands) = mapped.get("supported-bands").cloned() {
                    mapped.insert(String::from("hw-supported"), bands);
                }
                CapsmanProvisioning::from_attributes(&mapped)
            })
            .collect();

        let status = if let Some(manager) = &typed_manager {
            CapsmanStatus {
                enabled: manager.bool_value("enabled").unwrap_or(false),
                caps: radio_rows.len(),
                radios: radio_rows.len(),
                clients: registrations.len(),
            }
        } else {
            let manager = manager_rows.first().cloned().unwrap_or_default();
            CapsmanStatus::from_manager(&manager, radio_rows.len(), registrations.len())
        };

        let _ = events.send(UiEvent::Capsman {
            status,
            radios: radio_rows,
            registrations: registrations
                .iter()
                .map(CapsmanRegistration::from_attributes)
                .collect(),
            provisioning: provisioning_rows,
            generation: generation.to_string(),
            radio_records,
            provisioning_records,
            radio_status,
            provisioning_status,
            diagnostics,
            registration_records,
            registration_status,
            remote_records,
            remote_status,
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
