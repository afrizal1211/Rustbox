//! RustBox: MikroTik Winbox-style MDI client.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod history;
mod model;
mod terminal;
mod traffic_chart;

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use eframe::egui::{self, Align, Layout, RichText, TextEdit};
use rustbox_discovery::{
    l2::default_interface_name,
    romon_listener::RomonListener,
    romon_mesh::{RomonAgent, RomonMeshTable},
    DiscoveryEvent, MacAddr, MacTelnetSession, MndpDiscovery, NeighborKey, NeighborRecord,
};
use rustbox_protocol::{
    backoff::SessionState,
    capsman::{CapsmanProvisioning, CapsmanRadio, CapsmanRegistration, CapsmanStatus},
    commands::{
        ArpRow, BridgePortRow, BridgeRow, DhcpLease, DnsStaticRow, FileRow, FirewallChain,
        FirewallRule, Ipv6AddressRow, Ipv6NeighborRow, Ipv6RouteRow, PackageRow, RouterboardInfo,
        WifiInterfaceRow, WifiRegistrationRow, WireGuardInterface, WireGuardPeer,
    },
    config_diff::{diff_rsc, generate_patch, normalize_rsc_export, DiffKind, RscDiff},
    diagnostics::{PingRow, QueueRow, TorchRow, TracerouteRow},
    m2_session::M2TraceHandle,
    routing::{BgpSession, OspfArea, OspfInstance, OspfNeighbor, UnifiedRoute},
    transport::RouterBackend,
    version::RouterVersion,
};
use rustbox_storage::{
    AppConfig, ConfigStore, RouterProfile, RscSnapshot, SecretStore, SnapshotMeta, SnapshotStore,
    WindowGeometry,
};
use secrecy::{ExposeSecret, SecretString};
use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use backend::{BatchEvent, DiagKind, RefreshKind, SupervisorCmd, UiEvent};
use model::{format_rate, AddressRow, InterfaceRow, LogRow, RouteRow, Telemetry, TrafficMap};
use terminal::{spawn_ssh_terminal, TerminalTransport};

fn main() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "RustBox",
        options,
        Box::new(|_cc| Ok(Box::new(RustBoxApp::new()))),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppScreen {
    Loader,
    Workspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoaderTab {
    Managed,
    Neighbors,
}

#[derive(Debug, Clone, Copy, Default)]
struct Windows {
    interfaces: bool,
    addresses: bool,
    routes: bool,
    firewall: bool,
    dhcp: bool,
    bridge: bool,
    files: bool,
    terminal: bool,
    log: bool,
    torch: bool,
    ping: bool,
    queues: bool,
    wireguard: bool,
    arp_dns: bool,
    backup: bool,
    ipv6: bool,
    wifi: bool,
    batch: bool,
    routing: bool,
    capsman: bool,
    config_diff: bool,
}

impl Windows {
    /// Named windows, for persistence and the Ctrl+K palette.
    fn default_entries() -> &'static [(&'static str, bool)] {
        &[
            ("Interfaces", false),
            ("IP Addresses", false),
            ("IP Routes", false),
            ("Firewall", false),
            ("DHCP Leases", false),
            ("Bridge", false),
            ("Files", false),
            ("Log", false),
            ("New Terminal", false),
            ("Torch", false),
            ("Ping & Traceroute", false),
            ("Queues", false),
            ("WireGuard", false),
            ("ARP / DNS", false),
            ("Backup & Updates", false),
            ("IPv6", false),
            ("WiFi / Wireless", false),
            ("Batch Script", false),
            ("Routing", false),
            ("CapsMAN", false),
            ("Config Diff", false),
        ]
    }

    fn entries(&self) -> Vec<(&'static str, bool)> {
        vec![
            ("Interfaces", self.interfaces),
            ("IP Addresses", self.addresses),
            ("IP Routes", self.routes),
            ("Firewall", self.firewall),
            ("DHCP Leases", self.dhcp),
            ("Bridge", self.bridge),
            ("Files", self.files),
            ("Log", self.log),
            ("New Terminal", self.terminal),
            ("Torch", self.torch),
            ("Ping & Traceroute", self.ping),
            ("Queues", self.queues),
            ("WireGuard", self.wireguard),
            ("ARP / DNS", self.arp_dns),
            ("Backup & Updates", self.backup),
            ("IPv6", self.ipv6),
            ("WiFi / Wireless", self.wifi),
            ("Batch Script", self.batch),
            ("Routing", self.routing),
            ("CapsMAN", self.capsman),
            ("Config Diff", self.config_diff),
        ]
    }

    fn set_open(&mut self, name: &str) {
        match name {
            "Interfaces" => self.interfaces = true,
            "IP Addresses" => self.addresses = true,
            "IP Routes" => self.routes = true,
            "Firewall" => self.firewall = true,
            "DHCP Leases" => self.dhcp = true,
            "Bridge" => self.bridge = true,
            "Files" => self.files = true,
            "Log" => self.log = true,
            "New Terminal" => self.terminal = true,
            "Torch" => self.torch = true,
            "Ping & Traceroute" => self.ping = true,
            "Queues" => self.queues = true,
            "WireGuard" => self.wireguard = true,
            "ARP / DNS" => self.arp_dns = true,
            "Backup & Updates" => self.backup = true,
            "IPv6" => self.ipv6 = true,
            "WiFi / Wireless" => self.wifi = true,
            "Batch Script" => self.batch = true,
            "Routing" => self.routing = true,
            "CapsMAN" => self.capsman = true,
            "Config Diff" => self.config_diff = true,
            _ => {}
        }
    }

    /// Close the focused window, if any.
    fn close_focused(&mut self, id: &egui::Id) {
        match id {
            _ if *id == egui::Id::unique("rustbox-window-interfaces") => self.interfaces = false,
            _ if *id == egui::Id::unique("rustbox-window-addresses") => self.addresses = false,
            _ if *id == egui::Id::unique("rustbox-window-routes") => self.routes = false,
            _ if *id == egui::Id::unique("rustbox-window-firewall") => self.firewall = false,
            _ if *id == egui::Id::unique("rustbox-window-dhcp") => self.dhcp = false,
            _ if *id == egui::Id::unique("rustbox-window-bridge") => self.bridge = false,
            _ if *id == egui::Id::unique("rustbox-window-files") => self.files = false,
            _ if *id == egui::Id::unique("rustbox-window-terminal") => self.terminal = false,
            _ if *id == egui::Id::unique("rustbox-window-log") => self.log = false,
            _ if *id == egui::Id::unique("rustbox-window-torch") => self.torch = false,
            _ if *id == egui::Id::unique("rustbox-window-ping") => self.ping = false,
            _ if *id == egui::Id::unique("rustbox-window-queues") => self.queues = false,
            _ if *id == egui::Id::unique("rustbox-window-wireguard") => self.wireguard = false,
            _ if *id == egui::Id::unique("rustbox-window-arp-dns") => self.arp_dns = false,
            _ if *id == egui::Id::unique("rustbox-window-backup") => self.backup = false,
            _ if *id == egui::Id::unique("rustbox-window-ipv6") => self.ipv6 = false,
            _ if *id == egui::Id::unique("rustbox-window-wifi") => self.wifi = false,
            _ if *id == egui::Id::unique("rustbox-window-batch") => self.batch = false,
            _ if *id == egui::Id::unique("rustbox-window-routing") => self.routing = false,
            _ if *id == egui::Id::unique("rustbox-window-capsman") => self.capsman = false,
            _ if *id == egui::Id::unique("rustbox-window-config-diff") => self.config_diff = false,
            _ => {}
        }
    }

    /// Geometry records for persistence.
    fn geometry_records(&self, geometry: &HashMap<String, WindowGeometry>) -> Vec<WindowGeometry> {
        self.entries()
            .into_iter()
            .map(|(name, open)| {
                let stored = geometry.get(name);
                WindowGeometry::new(
                    name,
                    open,
                    stored.map(|g| g.x).unwrap_or(0.0),
                    stored.map(|g| g.y).unwrap_or(0.0),
                    stored.map(|g| g.width).unwrap_or(0.0),
                    stored.map(|g| g.height).unwrap_or(0.0),
                )
            })
            .collect()
    }
}

#[derive(Debug, Default)]
struct FirewallAddForm {
    open: bool,
    chain: String,
    action: String,
    protocol: String,
    src_address: String,
    dst_address: String,
    dst_port: String,
    comment: String,
}

#[derive(Debug, Default)]
struct PendingAction {
    /// User-visible label.
    label: String,
    /// RouterOS command path.
    command: &'static str,
    /// Extra command words (ids, names).
    args: Vec<Vec<u8>>,
    /// Toast on success.
    success: &'static str,
    /// Table to reload after success.
    refresh: Option<RefreshKind>,
}

#[derive(Debug, Default)]
struct PaletteState {
    open: bool,
    query: String,
}

/// Connection mode shown on a router tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TabMode {
    Api,
    Tls,
    Winbox,
    L2,
    Romon,
}

impl TabMode {
    fn badge(self) -> &'static str {
        match self {
            TabMode::Api => "API",
            TabMode::Tls => "TLS",
            TabMode::Winbox => "WB",
            TabMode::L2 => "L2",
            TabMode::Romon => "RoMON",
        }
    }
}

/// Loader transport selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ProtocolMode {
    #[default]
    Auto,
    Api,
    ApiTls,
    Winbox,
    L2,
}

impl ProtocolMode {
    fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Api => "API (8728)",
            Self::ApiTls => "API-TLS (8729)",
            Self::Winbox => "Winbox (8291)",
            Self::L2 => "L2 MAC-Telnet",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Api => "api",
            Self::ApiTls => "api-tls",
            Self::Winbox => "winbox",
            Self::L2 => "l2",
        }
    }

    fn from_str(text: &str) -> Self {
        match text {
            "api" => Self::Api,
            "api-tls" => Self::ApiTls,
            "winbox" => Self::Winbox,
            "l2" => Self::L2,
            _ => Self::Auto,
        }
    }
}

/// One live router session parked in the tab strip.
struct RouterTab {
    id: u64,
    label: String,
    mode: TabMode,
    session: Option<Arc<dyn RouterBackend>>,
    cancel: CancellationToken,
    cancel_guard: Option<tokio_util::sync::DropGuard>,
    tasks: JoinSet<()>,
    telemetry_tx: tokio::sync::watch::Sender<Telemetry>,
    supervisor_cmd: Option<UnboundedSender<SupervisorCmd>>,
    session_state: SessionState,
    safe_mode: bool,
    ui_tx: UnboundedSender<UiEvent>,
    ui_rx: UnboundedReceiver<UiEvent>,
    windows: Windows,
    geometry: HashMap<String, WindowGeometry>,
    terminal: TerminalState,
    connected_host: String,
    connected_user: String,
    connected_password: SecretString,
    connected_tls: bool,
    winbox_mode: bool,
    l2_mode: bool,
    l2_mac: Option<MacAddr>,
    l2_interface: Option<String>,
    romon_mode: bool,
    hop_path: Option<String>,
    log_started: bool,
    status: String,
}

impl RouterTab {
    fn new(
        id: u64,
        host: &str,
        mode: TabMode,
        ui_tx: UnboundedSender<UiEvent>,
        ui_rx: UnboundedReceiver<UiEvent>,
    ) -> Self {
        Self {
            id,
            label: host.to_string(),
            mode,
            session: None,
            cancel: CancellationToken::new(),
            cancel_guard: None,
            tasks: JoinSet::new(),
            telemetry_tx: {
                let (tx, _rx) = tokio::sync::watch::channel(Telemetry::default());
                tx
            },
            supervisor_cmd: None,
            session_state: SessionState::Connecting,
            safe_mode: false,
            ui_tx,
            ui_rx,
            windows: Windows::default(),
            geometry: HashMap::new(),
            terminal: TerminalState::default(),
            connected_host: host.to_string(),
            connected_user: String::new(),
            connected_password: SecretString::new(Box::from("")),
            connected_tls: mode == TabMode::Tls,
            winbox_mode: mode == TabMode::Winbox,
            l2_mode: matches!(mode, TabMode::L2 | TabMode::Romon),
            l2_mac: None,
            l2_interface: None,
            romon_mode: mode == TabMode::Romon,
            hop_path: None,
            log_started: false,
            status: String::new(),
        }
    }

    fn display_label(&self) -> String {
        let mut label = format!("{} [{}]", self.label, self.mode.badge());
        if self.safe_mode {
            label.push_str(" SAFE");
        }
        if self.session_state.is_reconnecting() {
            label.push_str(" ...");
        }
        label
    }
}

#[derive(Debug, Default)]
struct AddressForm {
    open: bool,
    address: String,
    interface: String,
    comment: String,
}

#[derive(Debug, Default)]
struct TorchState {
    running: bool,
    stop_tx: Option<UnboundedSender<()>>,
    iface: String,
    rows: Vec<TorchRow>,
}

#[derive(Debug, Default)]
struct PingState {
    running: bool,
    stop_tx: Option<UnboundedSender<()>>,
    target: String,
    count: String,
    size: String,
    show_trace: bool,
    rows: Vec<PingRow>,
    trace_rows: Vec<TracerouteRow>,
}

#[derive(Debug, Clone)]
struct TlsPromptState {
    host: String,
    port: u16,
    username: String,
    password: SecretString,
    observed: String,
    expected: Option<String>,
}

#[derive(Debug, Default)]
struct QueueForm {
    open: bool,
    name: String,
    target: String,
    max_up: String,
    max_down: String,
}

#[derive(Debug, Default)]
struct WireguardForms {
    interface_open: bool,
    interface_name: String,
    interface_listen: String,
    peer_open: bool,
    peer_interface: String,
    peer_public_key: String,
    peer_allowed: String,
    peer_endpoint: String,
}

#[derive(Debug, Default)]
struct DnsForm {
    open: bool,
    name: String,
    address: String,
    ttl: String,
}

#[derive(Default)]
struct Ipv6State {
    addresses: Vec<Ipv6AddressRow>,
    routes: Vec<Ipv6RouteRow>,
    neighbors: Vec<Ipv6NeighborRow>,
    tab: usize,
    selected: Option<String>,
    form_open: bool,
    form_a: String,
    form_b: String,
    address_records: Vec<rustbox_protocol::domain::DomainRecord>,
    route_records: Vec<rustbox_protocol::domain::DomainRecord>,
    neighbor_records: Vec<rustbox_protocol::domain::DomainRecord>,
    address_view: model::DomainViewState,
    route_view: model::DomainViewState,
    neighbor_view: model::DomainViewState,
    diagnostics: Vec<String>,
}

#[derive(Default)]
struct WifiState {
    interfaces: Vec<WifiInterfaceRow>,
    clients: Vec<WifiRegistrationRow>,
    show_clients: bool,
    generation: String,
    registration_diagnostic: String,
}

#[derive(Default)]
struct BatchState {
    script: String,
    selected: Vec<u64>,
    log: Vec<String>,
    running: bool,
    outstanding: usize,
}

#[derive(Default)]
struct RoutingState {
    routes: Vec<UnifiedRoute>,
    bgp: Vec<BgpSession>,
    ospf_instances: Vec<OspfInstance>,
    ospf_areas: Vec<OspfArea>,
    ospf_neighbors: Vec<OspfNeighbor>,
    tab: usize,
    filter_bgp: bool,
    filter_ospf: bool,
    filter_static: bool,
    search: String,
    selected_bgp: Option<String>,
    version: RouterVersion,
    diagnostics: Vec<String>,
    typed: std::collections::HashMap<String, Vec<rustbox_protocol::domain::DomainRecord>>,
    selected_route: Option<String>,
    route_view: model::DomainViewState,
    bgp_view: model::DomainViewState,
    ospf_instance_view: model::DomainViewState,
    ospf_area_view: model::DomainViewState,
    ospf_neighbor_view: model::DomainViewState,
}

#[derive(Default)]
struct CapsmanState {
    status: CapsmanStatus,
    radios: Vec<CapsmanRadio>,
    registrations: Vec<CapsmanRegistration>,
    provisioning: Vec<CapsmanProvisioning>,
    generation: String,
    tab: usize,
    selected_radio: Option<String>,
    selected_client: Option<String>,
    radio_records: Vec<rustbox_protocol::domain::DomainRecord>,
    provisioning_records: Vec<rustbox_protocol::domain::DomainRecord>,
    radio_view: model::DomainViewState,
    provisioning_view: model::DomainViewState,
    diagnostics: Vec<String>,
    registration_records: Vec<rustbox_protocol::domain::DomainRecord>,
    remote_records: Vec<rustbox_protocol::domain::DomainRecord>,
    registration_view: model::DomainViewState,
    remote_view: model::DomainViewState,
}

#[derive(Clone, PartialEq, Eq, Default)]
enum DiffSource {
    #[default]
    Live,
    Tab(u64),
    Snapshot(u64),
}

impl DiffSource {
    fn label(&self) -> String {
        match self {
            DiffSource::Live => String::from("Live Router"),
            DiffSource::Tab(id) => format!("Tab #{id}"),
            DiffSource::Snapshot(timestamp) => format!("Snapshot {timestamp}"),
        }
    }
}

#[derive(Default)]
struct ConfigDiffState {
    left_source: DiffSource,
    right_source: DiffSource,
    left_text: String,
    right_text: String,
    diff: Vec<RscDiff>,
    unified: bool,
    patch: String,
    apply_open: bool,
    apply_safe_mode: bool,
    risk_ack: bool,
    snapshots: Vec<SnapshotMeta>,
}

#[derive(Debug, Default)]
struct RouteForm {
    open: bool,
    dst_address: String,
    gateway: String,
    distance: String,
}

#[derive(Default)]
struct TerminalState {
    output: String,
    input: String,
    transport: Option<Box<dyn TerminalTransport>>,
    connected: bool,
    last_size: (u32, u32),
}

impl TerminalState {
    fn append(&mut self, text: &str) {
        append_capped(&mut self.output, text);
    }
}

fn append_capped(output: &mut String, text: &str) {
    output.push_str(text);
    const MAX: usize = 200_000;
    if output.len() > MAX {
        let cut = output.len() - MAX;
        let boundary = output
            .get(cut..)
            .and_then(|tail| tail.char_indices().next().map(|(index, _)| cut + index))
            .unwrap_or(cut);
        output.drain(..boundary);
    }
}

fn cap_vec<T>(items: &mut Vec<T>, max: usize) {
    if items.len() > max {
        items.drain(..items.len() - max);
    }
}

struct RustBoxApp {
    runtime: tokio::runtime::Runtime,
    ui_tx: UnboundedSender<UiEvent>,
    ui_events: UnboundedReceiver<UiEvent>,

    discovery_events: tokio::sync::mpsc::Receiver<DiscoveryEvent>,
    discovery_shutdown: Option<tokio::sync::watch::Sender<bool>>,
    neighbors: HashMap<NeighborKey, NeighborRecord>,

    screen: AppScreen,
    tab: LoaderTab,
    host: String,
    login: String,
    password: Zeroizing<String>,
    protocol: ProtocolMode,
    keep_password: bool,
    tls: bool,
    connecting: bool,
    status: String,
    config: AppConfig,

    session: Option<Arc<dyn RouterBackend>>,
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    telemetry_tx: tokio::sync::watch::Sender<Telemetry>,
    telemetry_rx: tokio::sync::watch::Receiver<Telemetry>,
    connected_host: String,
    connected_port: u16,
    connected_user: String,
    connected_password: SecretString,
    connected_tls: bool,
    winbox_mode: bool,
    tls_prompt: Option<TlsPromptState>,
    telemetry: Telemetry,
    interfaces: Vec<InterfaceRow>,
    interface_search: String,
    interface_sort: model::InterfaceSortKey,
    interfaces_complete: bool,
    interfaces_updated_at: Option<std::time::Instant>,
    interface_records: Vec<rustbox_protocol::domain::DomainRecord>,
    address_records: Vec<rustbox_protocol::domain::DomainRecord>,
    address_view: model::DomainViewState,
    route_records: Vec<rustbox_protocol::domain::DomainRecord>,
    route_view: model::DomainViewState,
    lease_records: Vec<rustbox_protocol::domain::DomainRecord>,
    lease_view: model::DomainViewState,
    firewall_records:
        std::collections::HashMap<&'static str, Vec<rustbox_protocol::domain::DomainRecord>>,
    firewall_view: model::DomainViewState,
    bridge_records: Vec<rustbox_protocol::domain::DomainRecord>,
    bridge_view: model::DomainViewState,
    bridge_port_records: Vec<rustbox_protocol::domain::DomainRecord>,
    bridge_port_view: model::DomainViewState,
    arp_records: Vec<rustbox_protocol::domain::DomainRecord>,
    arp_view: model::DomainViewState,
    dns_records: Vec<rustbox_protocol::domain::DomainRecord>,
    dns_view: model::DomainViewState,
    wifi_records: Vec<rustbox_protocol::domain::DomainRecord>,
    wifi_view: model::DomainViewState,
    wifi_registration_records: Vec<rustbox_protocol::domain::DomainRecord>,
    wifi_registration_view: model::DomainViewState,
    file_records: Vec<rustbox_protocol::domain::DomainRecord>,
    file_view: model::DomainViewState,
    file_tree: model::FileTree,
    file_tree_mode: bool,
    file_collapsed: std::collections::HashSet<String>,
    reference_resolver: model::ReferenceResolver,
    reference_pending: Option<(model::ReferenceKey, u64)>,
    reference_status: String,
    traffic: TrafficMap,
    addresses: Vec<AddressRow>,
    routes: Vec<RouteRow>,
    selected_interface: Option<String>,
    selected_address: Option<String>,
    selected_route: Option<String>,

    windows: Windows,
    address_form: AddressForm,
    route_form: RouteForm,
    terminal: TerminalState,

    l2_mode: bool,
    l2_mac: Option<MacAddr>,
    l2_interface: Option<String>,
    l2_pending_interface: Option<String>,
    romon_mode: bool,
    romon: bool,
    romon_gateway: String,
    romon_agents: Vec<RomonAgent>,
    romon_l2_rx: std::sync::mpsc::Receiver<Vec<RomonAgent>>,
    romon_l2_stop: Arc<AtomicBool>,
    selected_romon: Option<usize>,
    romon_discovering: bool,
    hop_path: Option<String>,
    log_started: bool,
    logs: Vec<LogRow>,
    log_records: Vec<rustbox_protocol::domain::DomainRecord>,
    log_typed: bool,
    log_view: model::DomainViewState,
    log_filter: String,
    log_auto_scroll: bool,
    selected_managed: Option<String>,

    firewall_chain: FirewallChain,
    firewall_rules: HashMap<&'static str, Vec<FirewallRule>>,
    firewall_form: FirewallAddForm,
    selected_firewall: Option<String>,
    leases: Vec<DhcpLease>,
    selected_lease: Option<String>,
    bridges: Vec<BridgeRow>,
    bridge_ports: Vec<BridgePortRow>,
    bridge_show_ports: bool,
    files: Vec<FileRow>,
    selected_file: Option<String>,
    traffic_history: HashMap<String, history::TrafficHistory>,
    palette: PaletteState,
    focus_stack: Vec<egui::Id>,
    pending_confirm: Option<PendingAction>,

    supervisor_cmd: Option<UnboundedSender<SupervisorCmd>>,
    session_state: SessionState,
    safe_mode: bool,
    dark_theme: bool,
    geometry: HashMap<String, WindowGeometry>,
    torch: TorchState,
    ping: PingState,
    queue_rows: Vec<QueueRow>,
    queue_records: Vec<rustbox_protocol::domain::DomainRecord>,
    queue_view: model::DomainViewState,
    selected_queue: Option<String>,
    queue_form: QueueForm,
    queues_started: bool,

    m2_wire_trace: bool,
    m2_trace_handle: Option<M2TraceHandle>,

    tabs: Vec<RouterTab>,
    active_tab: Option<usize>,
    next_tab_id: u64,

    wireguard_ifaces: Vec<WireGuardInterface>,
    wireguard_peers: Vec<WireGuardPeer>,
    wg_iface_records: Vec<rustbox_protocol::domain::DomainRecord>,
    wg_peer_records: Vec<rustbox_protocol::domain::DomainRecord>,
    wg_iface_view: model::DomainViewState,
    wg_peer_view: model::DomainViewState,
    wireguard_show_peers: bool,
    selected_wg_iface: Option<String>,
    selected_wg_peer: Option<String>,
    wg_form: WireguardForms,
    arp_rows: Vec<ArpRow>,
    dns_rows: Vec<DnsStaticRow>,
    arp_dns_show_dns: bool,
    selected_arp: Option<String>,
    selected_dns: Option<String>,
    dns_form: DnsForm,
    backup_rows: Vec<FileRow>,
    backup_records: Vec<rustbox_protocol::domain::DomainRecord>,
    backup_view: model::DomainViewState,
    package_records: Vec<rustbox_protocol::domain::DomainRecord>,
    package_view: model::DomainViewState,
    packages: Vec<PackageRow>,
    routerboard: RouterboardInfo,
    selected_backup: Option<String>,
    backup_name: String,
    backup_password: Zeroizing<String>,
    ipv6: Ipv6State,
    wifi: WifiState,
    batch: BatchState,
    batch_tx: UnboundedSender<BatchEvent>,
    batch_rx: UnboundedReceiver<BatchEvent>,
    routing: RoutingState,
    capsman: CapsmanState,
    config_diff: ConfigDiffState,
}

impl RustBoxApp {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("create tokio runtime");
        let (discovery_tx, discovery_rx) = tokio::sync::mpsc::channel(512);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        runtime.spawn(async move {
            match MndpDiscovery::bind().await {
                Ok(discovery) => discovery.run(discovery_tx, shutdown_rx).await,
                Err(err) => {
                    let _ = discovery_tx
                        .send(DiscoveryEvent::Error {
                            message: err.to_string(),
                        })
                        .await;
                }
            }
        });

        let (ui_tx, ui_rx) = tokio::sync::mpsc::unbounded_channel();
        let (batch_tx, batch_rx) = tokio::sync::mpsc::unbounded_channel();
        let (telemetry_tx, telemetry_rx) = tokio::sync::watch::channel(Telemetry::default());
        let (romon_l2_tx, romon_l2_rx) = std::sync::mpsc::channel();
        let romon_l2_stop = Arc::new(AtomicBool::new(false));
        {
            let stop = romon_l2_stop.clone();
            std::thread::Builder::new()
                .name("rustbox-romon-l2".into())
                .spawn(move || {
                    let Ok(interface) = default_interface_name() else {
                        return;
                    };
                    let Ok(mut listener) = RomonListener::open(&interface) else {
                        // Unprivileged users keep gateway RoMON.
                        return;
                    };
                    let mut table = RomonMeshTable::new();
                    while !stop.load(Ordering::Relaxed) {
                        match listener.poll(&mut table, Instant::now()) {
                            Ok(mut agents) if !agents.is_empty() => {
                                for agent in &mut agents {
                                    let start =
                                        agent.path.first().copied().unwrap_or(agent.romon_id);
                                    if let Some(route) = table.resolve_hops(start, agent.romon_id) {
                                        if route.len() > 2 {
                                            agent.path = route[1..route.len() - 1].to_vec();
                                        }
                                    }
                                }
                                if romon_l2_tx.send(agents).is_err() {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                        table.prune(Duration::from_secs(120), Instant::now());
                    }
                })
                .ok();
        }
        let config = load_config().unwrap_or_default();
        let dark_theme = config.theme.as_deref() != Some("light");

        Self {
            runtime,
            ui_tx,
            ui_events: ui_rx,
            discovery_events: discovery_rx,
            discovery_shutdown: Some(shutdown_tx),
            neighbors: HashMap::new(),
            screen: AppScreen::Loader,
            tab: LoaderTab::Neighbors,
            host: String::from("192.168.88.1"),
            login: String::from("admin"),
            password: Zeroizing::new(String::new()),
            protocol: ProtocolMode::Auto,
            keep_password: false,
            tls: false,
            connecting: false,
            status: String::from("Discovering neighbors on UDP 5678..."),
            config,
            session: None,
            cancel: CancellationToken::new(),
            tasks: JoinSet::new(),
            telemetry_tx,
            telemetry_rx,
            connected_host: String::new(),
            connected_port: 8728,
            connected_user: String::new(),
            connected_password: SecretString::new(Box::from("")),
            connected_tls: false,
            winbox_mode: false,
            tls_prompt: None,
            telemetry: Telemetry::default(),
            interfaces: Vec::new(),
            interface_search: String::new(),
            interface_sort: model::InterfaceSortKey::Name,
            interfaces_complete: true,
            interfaces_updated_at: None,
            interface_records: Vec::new(),
            address_records: Vec::new(),
            address_view: model::DomainViewState::default(),
            route_records: Vec::new(),
            route_view: model::DomainViewState::default(),
            lease_records: Vec::new(),
            lease_view: model::DomainViewState::default(),
            firewall_records: std::collections::HashMap::new(),
            firewall_view: model::DomainViewState::default(),
            bridge_records: Vec::new(),
            bridge_view: model::DomainViewState::default(),
            bridge_port_records: Vec::new(),
            bridge_port_view: model::DomainViewState::default(),
            arp_records: Vec::new(),
            arp_view: model::DomainViewState::default(),
            dns_records: Vec::new(),
            dns_view: model::DomainViewState::default(),
            wifi_records: Vec::new(),
            wifi_view: model::DomainViewState::default(),
            wifi_registration_records: Vec::new(),
            wifi_registration_view: model::DomainViewState::default(),
            file_records: Vec::new(),
            file_view: model::DomainViewState::default(),
            file_tree: model::FileTree::default(),
            file_tree_mode: false,
            file_collapsed: std::collections::HashSet::new(),
            reference_resolver: model::ReferenceResolver::default(),
            reference_pending: None,
            reference_status: String::new(),
            traffic: HashMap::new(),
            addresses: Vec::new(),
            routes: Vec::new(),
            selected_interface: None,
            selected_address: None,
            selected_route: None,
            windows: Windows::default(),
            address_form: AddressForm::default(),
            route_form: RouteForm::default(),
            terminal: TerminalState::default(),
            firewall_chain: FirewallChain::Filter,
            firewall_rules: HashMap::new(),
            firewall_form: FirewallAddForm::default(),
            selected_firewall: None,
            leases: Vec::new(),
            selected_lease: None,
            bridges: Vec::new(),
            bridge_ports: Vec::new(),
            bridge_show_ports: false,
            files: Vec::new(),
            selected_file: None,
            traffic_history: HashMap::new(),
            palette: PaletteState::default(),
            focus_stack: Vec::new(),
            pending_confirm: None,
            supervisor_cmd: None,
            session_state: SessionState::Disconnected,
            safe_mode: false,
            dark_theme,
            geometry: HashMap::new(),
            torch: TorchState::default(),
            ping: PingState::default(),
            queue_rows: Vec::new(),
            queue_records: Vec::new(),
            queue_view: model::DomainViewState::default(),
            selected_queue: None,
            queue_form: QueueForm::default(),
            queues_started: false,
            m2_wire_trace: false,
            m2_trace_handle: None,
            tabs: Vec::new(),
            active_tab: None,
            next_tab_id: 1,
            wireguard_ifaces: Vec::new(),
            wireguard_peers: Vec::new(),
            wg_iface_records: Vec::new(),
            wg_peer_records: Vec::new(),
            wg_iface_view: model::DomainViewState::default(),
            wg_peer_view: model::DomainViewState::default(),
            wireguard_show_peers: false,
            selected_wg_iface: None,
            selected_wg_peer: None,
            wg_form: WireguardForms::default(),
            arp_rows: Vec::new(),
            dns_rows: Vec::new(),
            arp_dns_show_dns: false,
            selected_arp: None,
            selected_dns: None,
            dns_form: DnsForm::default(),
            backup_rows: Vec::new(),
            backup_records: Vec::new(),
            backup_view: model::DomainViewState::default(),
            package_records: Vec::new(),
            package_view: model::DomainViewState::default(),
            packages: Vec::new(),
            routerboard: RouterboardInfo::default(),
            selected_backup: None,
            backup_name: String::new(),
            backup_password: Zeroizing::new(String::new()),
            ipv6: Ipv6State::default(),
            wifi: WifiState::default(),
            batch: BatchState::default(),
            batch_tx,
            batch_rx,
            routing: RoutingState::default(),
            capsman: CapsmanState::default(),
            config_diff: ConfigDiffState {
                apply_safe_mode: true,
                ..ConfigDiffState::default()
            },
            l2_mode: false,
            l2_mac: None,
            l2_interface: None,
            l2_pending_interface: None,
            romon_mode: false,
            romon: false,
            romon_gateway: String::new(),
            romon_agents: Vec::new(),
            romon_l2_rx,
            romon_l2_stop: romon_l2_stop.clone(),
            selected_romon: None,
            romon_discovering: false,
            hop_path: None,
            log_started: false,
            logs: Vec::new(),
            log_records: Vec::new(),
            log_typed: false,
            log_view: model::DomainViewState::default(),
            log_filter: String::new(),
            log_auto_scroll: true,
            selected_managed: None,
        }
    }

    fn reset_workspace_state(&mut self) {
        self.reference_resolver.invalidate_all();
        self.reference_pending = None;
        self.reference_status.clear();
        self.session = None;
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        self.tasks.abort_all();
        self.tasks = JoinSet::new();
        let _ = self.telemetry_tx.send(Telemetry::default());
        self.telemetry_rx = self.telemetry_tx.subscribe();
        self.telemetry = Telemetry::default();
        self.interfaces.clear();
        self.traffic.clear();
        self.traffic_history.clear();
        self.addresses.clear();
        self.routes.clear();
        self.selected_interface = None;
        self.selected_address = None;
        self.selected_route = None;
        self.windows = Windows::default();
        self.address_form = AddressForm::default();
        self.route_form = RouteForm::default();
        self.terminal = TerminalState::default();
        self.l2_mode = false;
        self.l2_mac = None;
        self.l2_interface = None;
        self.romon_mode = false;
        self.hop_path = None;
        self.log_started = false;
        self.logs.clear();
        self.log_records.clear();
        self.log_typed = false;
        self.log_view = model::DomainViewState::default();
        self.wg_iface_records.clear();
        self.wg_peer_records.clear();
        self.wg_iface_view = model::DomainViewState::default();
        self.wg_peer_view = model::DomainViewState::default();
        self.log_filter.clear();
        self.log_auto_scroll = true;
        self.firewall_chain = FirewallChain::Filter;
        self.firewall_rules.clear();
        self.firewall_form = FirewallAddForm::default();
        self.selected_firewall = None;
        self.leases.clear();
        self.selected_lease = None;
        self.bridges.clear();
        self.bridge_ports.clear();
        self.bridge_show_ports = false;
        self.files.clear();
        self.selected_file = None;
        self.palette = PaletteState::default();
        self.focus_stack.clear();
        self.pending_confirm = None;
        self.torch = TorchState::default();
        self.ping = PingState::default();
        self.queue_rows.clear();
        self.queue_records.clear();
        self.queue_view = model::DomainViewState::default();
        self.selected_queue = None;
        self.queue_form = QueueForm::default();
        self.queues_started = false;
        self.session_state = SessionState::Disconnected;
        self.safe_mode = false;
        self.connected_host.clear();
        self.connected_port = 8728;
        self.connected_user.clear();
        self.connected_password = SecretString::new(Box::from(""));
        self.connected_tls = false;
        self.winbox_mode = false;
        self.tls_prompt = None;
    }

    fn tab_mode(&self) -> TabMode {
        if self.romon_mode {
            TabMode::Romon
        } else if self.l2_mode {
            TabMode::L2
        } else if self.winbox_mode {
            TabMode::Winbox
        } else if self.connected_tls {
            TabMode::Tls
        } else {
            TabMode::Api
        }
    }

    fn park_active(&mut self) {
        let Some(index) = self.active_tab else {
            return;
        };

        self.stop_torch();
        self.stop_ping();
        self.cancel.cancel();

        let label = if self.telemetry.identity.is_empty() {
            self.connected_host.clone()
        } else {
            self.telemetry.identity.clone()
        };
        let mode = self.tab_mode();

        let tab = &mut self.tabs[index];
        tab.label = label;
        tab.mode = mode;
        tab.session = self.session.take();
        tab.supervisor_cmd = self.supervisor_cmd.take();
        tab.session_state = self.session_state.clone();
        tab.safe_mode = self.safe_mode;
        tab.windows = self.windows;
        tab.geometry = std::mem::take(&mut self.geometry);
        tab.terminal = std::mem::take(&mut self.terminal);
        tab.connected_host = std::mem::take(&mut self.connected_host);
        tab.connected_user = std::mem::take(&mut self.connected_user);
        tab.connected_password = std::mem::replace(
            &mut self.connected_password,
            SecretString::new(Box::from("")),
        );
        tab.connected_tls = self.connected_tls;
        tab.winbox_mode = self.winbox_mode;
        tab.l2_mode = self.l2_mode;
        tab.l2_mac = self.l2_mac;
        tab.l2_interface = self.l2_interface.take();
        tab.romon_mode = self.romon_mode;
        tab.hop_path = self.hop_path.take();
        tab.log_started = self.log_started;
        tab.status = self.status.clone();
        std::mem::swap(&mut self.ui_tx, &mut tab.ui_tx);
        std::mem::swap(&mut self.ui_events, &mut tab.ui_rx);
        std::mem::swap(&mut self.telemetry_tx, &mut tab.telemetry_tx);
        tab.cancel = self.cancel.clone();
        tab.tasks = std::mem::take(&mut self.tasks);

        self.active_tab = None;
        self.reset_workspace_state();
    }

    fn activate_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }

        let tab = &mut self.tabs[index];
        self.session = tab.session.take();
        self.supervisor_cmd = tab.supervisor_cmd.take();
        self.session_state = tab.session_state.clone();
        self.safe_mode = tab.safe_mode;
        self.windows = tab.windows;
        self.geometry = std::mem::take(&mut tab.geometry);
        self.terminal = std::mem::take(&mut tab.terminal);
        self.connected_host = tab.connected_host.clone();
        self.connected_user = tab.connected_user.clone();
        self.connected_password = tab.connected_password.clone();
        self.connected_tls = tab.connected_tls;
        self.winbox_mode = tab.winbox_mode;
        self.l2_mode = tab.l2_mode;
        self.l2_mac = tab.l2_mac;
        self.l2_interface = tab.l2_interface.take();
        self.romon_mode = tab.romon_mode;
        self.hop_path = tab.hop_path.take();
        self.log_started = false;
        self.status = tab.status.clone();
        std::mem::swap(&mut self.ui_tx, &mut tab.ui_tx);
        std::mem::swap(&mut self.ui_events, &mut tab.ui_rx);

        self.active_tab = Some(index);
        self.screen = AppScreen::Workspace;

        if self.session.is_some() {
            if !self.l2_mode {
                self.cancel = CancellationToken::new();
                self.tabs[index].cancel = self.cancel.clone();
                self.tabs[index].cancel_guard = Some(self.cancel.clone().drop_guard());
                let handle = self.runtime.handle();
                if let Some(session) = &self.session {
                    backend::spawn_telemetry(
                        handle,
                        session.clone(),
                        self.ui_tx.clone(),
                        self.telemetry_tx.clone(),
                        self.cancel.clone(),
                    );
                    backend::spawn_traffic(
                        handle,
                        session.clone(),
                        self.ui_tx.clone(),
                        self.cancel.clone(),
                    );
                }
            }
            self.telemetry_rx = self.telemetry_tx.subscribe();
            self.telemetry = self.telemetry_rx.borrow().clone();
            self.reload_open_windows();
        }
    }

    fn switch_to(&mut self, target: Option<usize>) {
        if self.active_tab == target {
            return;
        }
        self.park_active();
        match target {
            Some(index) => self.activate_tab(index),
            None => self.screen = AppScreen::Loader,
        }
    }

    fn close_tab(&mut self, index: usize, reason: Option<String>) {
        if index >= self.tabs.len() {
            return;
        }
        let was_active = self.active_tab == Some(index);
        if was_active {
            self.persist_geometry();
            self.park_active();
        } else {
            // Parked tabs keep their geometry in memory; write it before drop.
            let geometries = self.tabs[index]
                .windows
                .geometry_records(&self.tabs[index].geometry);
            let host = self.tabs[index].connected_host.clone();
            let mut config = self.config.clone();
            if let Some(profile) = config.routers.iter_mut().find(|router| router.host == host) {
                profile.windows = geometries;
                self.config = config.clone();
                let _ = ConfigStore::default_location().save(&config);
            }
        }

        let mut tab = self.tabs.remove(index);
        if let Some(cmd) = tab.supervisor_cmd.take() {
            let _ = cmd.send(SupervisorCmd::Cancel);
        }
        tab.cancel_guard.take();
        tab.cancel.cancel();
        tab.tasks.abort_all();
        if let Some(mut transport) = tab.terminal.transport.take() {
            self.runtime.block_on(transport.close());
        }

        if let Some(active) = self.active_tab {
            if index < active {
                self.active_tab = Some(active - 1);
            }
        }

        if was_active {
            if self.tabs.is_empty() {
                self.screen = AppScreen::Loader;
            } else {
                let next = index.min(self.tabs.len() - 1);
                self.activate_tab(next);
            }
            if let Some(reason) = reason {
                self.status = format!("Disconnected: {reason}");
            }
        }
    }

    fn tab_strip(&mut self, ui: &mut egui::Ui) {
        let mut switch: Option<Option<usize>> = None;
        let mut close: Option<usize> = None;

        egui::ScrollArea::horizontal().show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(self.active_tab.is_none(), "Loader")
                    .clicked()
                {
                    switch = Some(None);
                }
                for (index, tab) in self.tabs.iter().enumerate() {
                    let is_active = self.active_tab == Some(index);
                    let mut label = RichText::new(tab.display_label());
                    if tab.safe_mode {
                        label = label.color(egui::Color32::from_rgb(255, 170, 0));
                    }
                    let clicked = ui
                        .push_id(("router-tab", tab.id), |ui| {
                            ui.selectable_label(is_active, label)
                        })
                        .inner
                        .clicked();
                    if clicked {
                        switch = Some(Some(index));
                    }
                    if tab.session_state.is_reconnecting() {
                        ui.add(egui::Spinner::new().size(12.0));
                    }
                    if ui
                        .push_id(("router-tab-close", tab.id), |ui| ui.small_button("×"))
                        .inner
                        .clicked()
                    {
                        close = Some(index);
                    }
                }
                if ui.button("+").clicked() {
                    switch = Some(None);
                }
            });
        });

        if let Some(target) = switch {
            self.switch_to(target);
        }
        if let Some(index) = close {
            self.close_tab(index, None);
        }
    }

    fn drain_inactive_tabs(&mut self) {
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            if Some(index) == self.active_tab {
                continue;
            }
            while let Ok(event) = tab.ui_rx.try_recv() {
                match event {
                    UiEvent::Connected { session } => {
                        tab.session = Some(session);
                        tab.session_state = SessionState::Connected;
                    }
                    UiEvent::SessionState(state) => tab.session_state = state,
                    UiEvent::SafeMode(on) => tab.safe_mode = on,
                    UiEvent::TerminalReady(transport) => {
                        tab.terminal.transport = Some(transport);
                        tab.terminal.connected = true;
                    }
                    UiEvent::TerminalFailed(message) => {
                        tab.terminal.append(&format!("\r\n[{message}]\r\n"));
                        tab.terminal.connected = false;
                        tab.status = message;
                    }
                    UiEvent::Toast(message) => tab.status = message,
                    UiEvent::Disconnected(reason) => {
                        tab.session_state = SessionState::Dead {
                            reason: reason.clone(),
                        };
                        tab.status = reason;
                    }
                    _ => {}
                }
            }

            let latest = tab.telemetry_tx.borrow().clone();
            if !latest.identity.is_empty() {
                tab.label = latest.identity;
            }
        }
    }

    fn sync_active_tab_meta(&mut self) {
        let Some(index) = self.active_tab else {
            return;
        };
        let label = if self.telemetry.identity.is_empty() {
            self.connected_host.clone()
        } else {
            self.telemetry.identity.clone()
        };
        let mode = self.tab_mode();
        let tab = &mut self.tabs[index];
        tab.label = label;
        tab.mode = mode;
        tab.session_state = self.session_state.clone();
        tab.safe_mode = self.safe_mode;
        tab.status = self.status.clone();
    }

    fn poll_events(&mut self) {
        while let Ok(agents) = self.romon_l2_rx.try_recv() {
            for agent in agents {
                if let Some(existing) = self
                    .romon_agents
                    .iter_mut()
                    .find(|existing| existing.romon_id == agent.romon_id)
                {
                    *existing = agent;
                } else {
                    self.romon_agents.push(agent);
                }
            }
            cap_vec(&mut self.romon_agents, 256);
        }

        while let Ok(event) = self.batch_rx.try_recv() {
            match event {
                BatchEvent::Log(line) => {
                    self.batch.log.push(line);
                    cap_vec(&mut self.batch.log, 2000);
                }
                BatchEvent::Done(label) => {
                    self.batch.log.push(format!("[{label}] finished"));
                    cap_vec(&mut self.batch.log, 2000);
                    self.batch.outstanding = self.batch.outstanding.saturating_sub(1);
                    if self.batch.outstanding == 0 {
                        self.batch.running = false;
                    }
                }
            }
        }

        while let Ok(event) = self.discovery_events.try_recv() {
            match event {
                DiscoveryEvent::Neighbor(record) => {
                    self.neighbors.insert(record.key.clone(), *record);
                }
                DiscoveryEvent::Expired(key) => {
                    self.neighbors.remove(&key);
                }
                DiscoveryEvent::Malformed { source, error } => {
                    self.status = format!("Malformed MNDP from {source}: {error}");
                }
                DiscoveryEvent::Error { message } => self.status = message,
            }
        }

        let mut disconnected = None;
        while let Ok(event) = self.ui_events.try_recv() {
            match event {
                UiEvent::Connected { session } => self.on_connected(session),
                UiEvent::SessionState(state) => {
                    self.session_state = state.clone();
                    match &state {
                        SessionState::Connecting => {
                            self.connecting = true;
                            self.status = String::from("Connecting...");
                        }
                        SessionState::Reconnecting {
                            attempt,
                            retry_after,
                        } => {
                            self.connecting = true;
                            self.status = format!(
                                "Connection lost — reconnecting (attempt {attempt}, retry in {}s)",
                                retry_after.as_secs_f64()
                            );
                            self.persist_geometry();
                        }
                        SessionState::Connected => {
                            self.connecting = false;
                        }
                        SessionState::Dead { reason } => {
                            self.connecting = false;
                            self.status = format!("Disconnected: {reason}");
                        }
                        SessionState::Disconnected => {
                            self.connecting = false;
                        }
                    }
                }
                UiEvent::Interfaces {
                    rows,
                    records,
                    status,
                    ..
                } => {
                    let router_key = self.reference_router_key();
                    self.reference_resolver
                        .invalidate_kind(&router_key, model::ReferenceKind::Interface);
                    self.interfaces = rows;
                    self.interface_records = records;
                    self.interfaces_complete =
                        status == rustbox_protocol::domain::CollectionStatus::Complete;
                    self.interfaces_updated_at = Some(std::time::Instant::now());
                    if let Some(selected) = &self.selected_interface {
                        if !self.interfaces.iter().any(|row| &row.id == selected) {
                            self.selected_interface = None;
                        }
                    }
                }
                UiEvent::Traffic(rates) => {
                    for (name, (rx, tx)) in &rates {
                        self.traffic_history
                            .entry(name.clone())
                            .or_default()
                            .push(*rx, *tx);
                    }
                    self.traffic = rates;
                }
                UiEvent::Addresses {
                    rows,
                    records,
                    status,
                    ..
                } => {
                    self.addresses = rows;
                    self.address_records = records;
                    self.address_view.mark_status(status);
                    if let Some(selected) = &self.selected_address {
                        if !self.addresses.iter().any(|row| &row.id == selected) {
                            self.selected_address = None;
                        }
                    }
                }
                UiEvent::Routes {
                    rows,
                    records,
                    status,
                    ..
                } => {
                    let present: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
                    self.routes = rows;
                    self.route_records = records;
                    self.route_view.mark_status(status);
                    model::reconcile_selection(&mut self.selected_route, &present);
                    model::reconcile_selection(&mut self.route_view.selected_id, &present);
                }
                UiEvent::Toast(message) => self.status = message,
                UiEvent::Disconnected(message) => disconnected = Some(message),
                UiEvent::Refresh(kind) => self.refresh(kind),
                UiEvent::LogSnapshot {
                    records,
                    rows,
                    typed,
                    status,
                } => {
                    let present: Vec<String> = model::table_rows(&records)
                        .iter()
                        .map(|r| r.id.clone())
                        .collect();
                    self.log_records = records;
                    self.logs = rows;
                    self.log_typed = typed;
                    self.log_view.mark_status(status);
                    model::reconcile_selection(&mut self.log_view.selected_id, &present);
                }
                UiEvent::Firewall {
                    rows: received,
                    chain: received_chain,
                    records,
                    status,
                } => {
                    let path = rustbox_protocol::commands::firewall_path(received_chain);
                    let present: Vec<String> = received.iter().map(|row| row.id.clone()).collect();
                    self.firewall_rules.insert(path, received);
                    self.firewall_records.insert(path, records);
                    if received_chain == self.firewall_chain {
                        self.firewall_view.mark_status(status);
                        model::reconcile_selection(&mut self.selected_firewall, &present);
                        model::reconcile_selection(&mut self.firewall_view.selected_id, &present);
                    }
                }
                UiEvent::DhcpLeases {
                    rows,
                    records,
                    status,
                    ..
                } => {
                    let present: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
                    self.leases = rows;
                    self.lease_records = records;
                    self.lease_view.mark_status(status);
                    model::reconcile_selection(&mut self.selected_lease, &present);
                    model::reconcile_selection(&mut self.lease_view.selected_id, &present);
                }
                UiEvent::Bridges {
                    rows,
                    records,
                    status,
                } => {
                    let router_key = self.reference_router_key();
                    self.reference_resolver
                        .invalidate_kind(&router_key, model::ReferenceKind::Bridge);
                    let present: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
                    self.bridges = rows;
                    self.bridge_records = records;
                    self.bridge_view.mark_status(status);
                    model::reconcile_selection(&mut self.bridge_view.selected_id, &present);
                }
                UiEvent::BridgePorts {
                    rows,
                    records,
                    status,
                } => {
                    let present: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
                    self.bridge_ports = rows;
                    self.bridge_port_records = records;
                    self.bridge_port_view.mark_status(status);
                    model::reconcile_selection(&mut self.bridge_port_view.selected_id, &present);
                }
                UiEvent::Files {
                    rows,
                    records,
                    status,
                } => {
                    self.file_tree = model::build_file_tree(&model::file_tree_inputs(&records));
                    model::prune_collapsed(&self.file_tree, &mut self.file_collapsed);
                    // Selection reconciles against generation-correct
                    // tree identities (File2 uses its `id` field), not
                    // API row ids which native File2 records may lack.
                    let present: Vec<String> = if records.is_empty() {
                        rows.iter().map(|row| row.id.clone()).collect()
                    } else {
                        self.file_tree.order.clone()
                    };
                    self.file_records = records;
                    self.file_view.mark_status(status);
                    model::reconcile_selection(&mut self.file_view.selected_id, &present);
                    self.files = rows;
                    if let Some(selected) = &self.selected_file {
                        if !present.contains(selected) {
                            self.selected_file = None;
                        }
                    }
                }
                UiEvent::Exported(text) => self.export_to_file(text),
                UiEvent::TorchRow(row) => {
                    self.torch.rows.push(row);
                    cap_vec(&mut self.torch.rows, 200);
                }
                UiEvent::TorchStopped => {
                    self.torch.running = false;
                    self.torch.stop_tx = None;
                }
                UiEvent::PingReply(row) => {
                    self.ping.rows.push(row);
                    cap_vec(&mut self.ping.rows, 200);
                }
                UiEvent::PingStopped => {
                    self.ping.running = false;
                    self.ping.stop_tx = None;
                }
                UiEvent::TraceRow(row) => {
                    if row.hop.is_empty() {
                        let next = self.ping.trace_rows.len() + 1;
                        let mut row = row;
                        row.hop = next.to_string();
                        self.ping.trace_rows.push(row);
                    } else {
                        self.ping.trace_rows.push(row);
                    }
                    cap_vec(&mut self.ping.trace_rows, 200);
                }
                UiEvent::TraceStopped => {
                    self.ping.running = false;
                    self.ping.stop_tx = None;
                }
                UiEvent::Queues {
                    rows,
                    records,
                    status,
                } => {
                    let present: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
                    let table_present: Vec<String> = model::table_rows(&records)
                        .iter()
                        .map(|r| r.id.clone())
                        .collect();
                    self.queue_rows = rows;
                    self.queue_records = records;
                    self.queue_view.mark_status(status);
                    model::reconcile_selection(&mut self.queue_view.selected_id, &table_present);
                    if let Some(selected) = &self.selected_queue {
                        if !present.contains(selected) {
                            self.selected_queue = None;
                        }
                    }
                }
                UiEvent::SafeMode(on) => {
                    self.safe_mode = on;
                }
                UiEvent::M2TraceHandle(trace) => {
                    self.m2_trace_handle = Some(trace);
                }
                UiEvent::RomonAgents(agents) => {
                    self.romon_discovering = false;
                    self.romon_agents = agents;
                    self.status = format!("{} RoMON agent(s) discovered", self.romon_agents.len());
                }
                UiEvent::Wireguard {
                    interfaces,
                    peers,
                    iface_records,
                    peer_records,
                    iface_status,
                    peer_status,
                } => {
                    let iface_present: Vec<String> =
                        interfaces.iter().map(|row| row.id.clone()).collect();
                    let peer_present: Vec<String> =
                        peers.iter().map(|row| row.id.clone()).collect();
                    self.wireguard_ifaces = interfaces;
                    self.wireguard_peers = peers;
                    self.wg_iface_records = iface_records;
                    self.wg_peer_records = peer_records;
                    self.wg_iface_view.mark_status(iface_status);
                    self.wg_peer_view.mark_status(peer_status);
                    model::reconcile_selection(&mut self.wg_iface_view.selected_id, &iface_present);
                    model::reconcile_selection(&mut self.wg_peer_view.selected_id, &peer_present);
                    if let Some(sel) = &self.selected_wg_iface {
                        if !iface_present.contains(sel) {
                            self.selected_wg_iface = None;
                        }
                    }
                    if let Some(sel) = &self.selected_wg_peer {
                        if !peer_present.contains(sel) {
                            self.selected_wg_peer = None;
                        }
                    }
                }
                UiEvent::ArpDns {
                    arp,
                    dns,
                    arp_records,
                    dns_records,
                    arp_status,
                    dns_status,
                } => {
                    let arp_present: Vec<String> = arp.iter().map(|row| row.id.clone()).collect();
                    let dns_present: Vec<String> = dns.iter().map(|row| row.id.clone()).collect();
                    self.arp_records = arp_records;
                    self.dns_records = dns_records;
                    self.arp_view.mark_status(arp_status);
                    self.dns_view.mark_status(dns_status);
                    model::reconcile_selection(&mut self.selected_arp, &arp_present);
                    model::reconcile_selection(&mut self.arp_view.selected_id, &arp_present);
                    model::reconcile_selection(&mut self.selected_dns, &dns_present);
                    model::reconcile_selection(&mut self.dns_view.selected_id, &dns_present);
                    self.arp_rows = arp;
                    self.dns_rows = dns;
                }
                UiEvent::BackupState {
                    backups,
                    packages,
                    routerboard,
                    backup_records,
                    package_records,
                    backup_status,
                    package_status,
                } => {
                    let backup_present: Vec<String> =
                        backups.iter().map(|row| row.id.clone()).collect();
                    self.backup_rows = backups;
                    self.backup_records = backup_records;
                    self.backup_view.mark_status(backup_status);
                    model::reconcile_selection(&mut self.backup_view.selected_id, &backup_present);
                    if let Some(sel) = &self.selected_backup {
                        if !backup_present.contains(sel) {
                            self.selected_backup = None;
                        }
                    }
                    self.packages = packages;
                    self.package_records = package_records;
                    self.package_view.mark_status(package_status);
                    self.routerboard = routerboard;
                }
                UiEvent::Ipv6 {
                    addresses,
                    routes,
                    neighbors,
                    address_records,
                    route_records,
                    neighbor_records,
                    address_status,
                    route_status,
                    neighbor_status,
                    diagnostics,
                } => {
                    let address_present: Vec<String> =
                        addresses.iter().map(|row| row.id.clone()).collect();
                    let route_present: Vec<String> =
                        routes.iter().map(|row| row.id.clone()).collect();
                    let neighbor_present: Vec<String> =
                        neighbors.iter().map(|row| row.id.clone()).collect();
                    self.ipv6.address_view.mark_status(address_status);
                    self.ipv6.route_view.mark_status(route_status);
                    self.ipv6.neighbor_view.mark_status(neighbor_status);
                    model::reconcile_selection(
                        &mut self.ipv6.address_view.selected_id,
                        &address_present,
                    );
                    model::reconcile_selection(
                        &mut self.ipv6.route_view.selected_id,
                        &route_present,
                    );
                    model::reconcile_selection(
                        &mut self.ipv6.neighbor_view.selected_id,
                        &neighbor_present,
                    );
                    // Legacy shared selection survives only while the
                    // active tab's row still exists.
                    let active_present = match self.ipv6.tab {
                        0 => &address_present,
                        1 => &route_present,
                        _ => &neighbor_present,
                    };
                    model::reconcile_selection(&mut self.ipv6.selected, active_present);
                    self.ipv6.addresses = addresses;
                    self.ipv6.routes = routes;
                    self.ipv6.neighbors = neighbors;
                    self.ipv6.address_records = address_records;
                    self.ipv6.route_records = route_records;
                    self.ipv6.neighbor_records = neighbor_records;
                    self.ipv6.diagnostics = diagnostics;
                }
                UiEvent::Wifi {
                    interfaces,
                    registrations,
                    generation,
                    records,
                    registration_records,
                    registration_diagnostic,
                    status,
                    registration_status,
                } => {
                    let present: Vec<String> =
                        interfaces.iter().map(|row| row.id.clone()).collect();
                    let registration_present: Vec<String> =
                        registrations.iter().map(|row| row.id.clone()).collect();
                    self.wifi_records = records;
                    self.wifi_view.mark_status(status);
                    model::reconcile_selection(&mut self.wifi_view.selected_id, &present);
                    self.wifi_registration_records = registration_records;
                    self.wifi_registration_view.mark_status(registration_status);
                    model::reconcile_selection(
                        &mut self.wifi_registration_view.selected_id,
                        &registration_present,
                    );
                    self.wifi.interfaces = interfaces;
                    self.wifi.clients = registrations;
                    self.wifi.generation = generation;
                    self.wifi.registration_diagnostic = registration_diagnostic;
                }
                UiEvent::ReferenceResolved {
                    router_key,
                    generation,
                    outcome,
                } => {
                    let outcome = *outcome;
                    let key = model::ReferenceKey {
                        router_key: router_key.clone(),
                        kind: outcome.kind(),
                        reference: outcome.reference().clone(),
                    };
                    let kind = key.kind;
                    let current = router_key == self.reference_router_key()
                        && self.reference_resolver.router_key() == router_key;
                    let stored = current
                        && self.reference_resolver.store_outcome(
                            key.clone(),
                            generation,
                            outcome.clone(),
                        );
                    if self
                        .reference_pending
                        .as_ref()
                        .is_some_and(|(pending_key, pending_gen)| {
                            pending_key == &key && *pending_gen == generation
                        })
                    {
                        self.reference_pending = None;
                    }
                    if stored {
                        self.reference_status = outcome.message();
                        if let model::ReferenceResolution::Resolved { candidate, .. } = outcome {
                            self.apply_reference_candidate(kind, *candidate);
                        }
                    } else {
                        self.reference_resolver.finish_lookup(&key, generation);
                    }
                }
                UiEvent::Routing {
                    routes,
                    bgp,
                    ospf_instances,
                    ospf_areas,
                    ospf_neighbors,
                    version,
                    diagnostics,
                    typed,
                } => {
                    fn mark_from_diagnostic(
                        view: &mut model::DomainViewState,
                        diagnostic: Option<&String>,
                    ) {
                        let diag = diagnostic.map(String::as_str).unwrap_or_default();
                        if diag.contains("unsupported") {
                            view.mark_unsupported();
                        } else if diag.contains("timed out") {
                            view.mark_timed_out();
                        } else if diag.contains("failed") {
                            view.mark_failed();
                        } else if diag.contains("(partial)") || diag.contains("completion unknown")
                        {
                            view.mark_loaded(false);
                        } else {
                            view.mark_loaded(true);
                        }
                    }
                    let route_present: Vec<String> =
                        routes.iter().map(|row| row.id.clone()).collect();
                    let bgp_present: Vec<String> = bgp.iter().map(|row| row.id.clone()).collect();
                    let inst_present: Vec<String> =
                        ospf_instances.iter().map(|row| row.id.clone()).collect();
                    let area_present: Vec<String> =
                        ospf_areas.iter().map(|row| row.id.clone()).collect();
                    let neighbor_present: Vec<String> =
                        ospf_neighbors.iter().map(|row| row.id.clone()).collect();
                    mark_from_diagnostic(&mut self.routing.route_view, diagnostics.first());
                    mark_from_diagnostic(&mut self.routing.bgp_view, diagnostics.get(1));
                    mark_from_diagnostic(&mut self.routing.ospf_instance_view, diagnostics.get(2));
                    mark_from_diagnostic(&mut self.routing.ospf_area_view, diagnostics.get(3));
                    mark_from_diagnostic(&mut self.routing.ospf_neighbor_view, diagnostics.get(4));
                    model::reconcile_selection(&mut self.routing.selected_route, &route_present);
                    model::reconcile_selection(
                        &mut self.routing.route_view.selected_id,
                        &route_present,
                    );
                    model::reconcile_selection(&mut self.routing.selected_bgp, &bgp_present);
                    model::reconcile_selection(
                        &mut self.routing.bgp_view.selected_id,
                        &bgp_present,
                    );
                    model::reconcile_selection(
                        &mut self.routing.ospf_instance_view.selected_id,
                        &inst_present,
                    );
                    model::reconcile_selection(
                        &mut self.routing.ospf_area_view.selected_id,
                        &area_present,
                    );
                    model::reconcile_selection(
                        &mut self.routing.ospf_neighbor_view.selected_id,
                        &neighbor_present,
                    );
                    self.routing.diagnostics = diagnostics;
                    self.routing.typed = typed
                        .into_iter()
                        .collect::<std::collections::HashMap<_, _>>();
                    self.routing.routes = routes;
                    self.routing.bgp = bgp;
                    self.routing.ospf_instances = ospf_instances;
                    self.routing.ospf_areas = ospf_areas;
                    self.routing.ospf_neighbors = ospf_neighbors;
                    self.routing.version = version;
                }
                UiEvent::Capsman {
                    status,
                    radios,
                    registrations,
                    provisioning,
                    generation,
                    radio_records,
                    provisioning_records,
                    radio_status,
                    provisioning_status,
                    diagnostics,
                    registration_records,
                    registration_status,
                    remote_records,
                    remote_status,
                } => {
                    let radio_present: Vec<String> =
                        radios.iter().map(|row| row.id.clone()).collect();
                    let provisioning_present: Vec<String> =
                        provisioning.iter().map(|row| row.id.clone()).collect();
                    self.capsman.radio_view.mark_status(radio_status);
                    self.capsman
                        .provisioning_view
                        .mark_status(provisioning_status);
                    model::reconcile_selection(&mut self.capsman.selected_radio, &radio_present);
                    model::reconcile_selection(
                        &mut self.capsman.radio_view.selected_id,
                        &radio_present,
                    );
                    model::reconcile_selection(
                        &mut self.capsman.provisioning_view.selected_id,
                        &provisioning_present,
                    );
                    self.capsman.status = status;
                    self.capsman.radios = radios;
                    self.capsman.registrations = registrations;
                    self.capsman.provisioning = provisioning;
                    self.capsman.generation = generation;
                    self.capsman.radio_records = radio_records;
                    self.capsman.provisioning_records = provisioning_records;
                    self.capsman.diagnostics = diagnostics;
                    self.capsman
                        .registration_view
                        .mark_status(registration_status);
                    self.capsman.remote_view.mark_status(remote_status);
                    let registration_present: Vec<String> = self
                        .capsman
                        .registrations
                        .iter()
                        .map(|row| row.id.clone())
                        .collect();
                    model::reconcile_selection(
                        &mut self.capsman.selected_client,
                        &registration_present,
                    );
                    model::reconcile_selection(
                        &mut self.capsman.registration_view.selected_id,
                        &registration_present,
                    );
                    let remote_present: Vec<String> = remote_records
                        .iter()
                        .filter_map(|record| record.id())
                        .collect();
                    model::reconcile_selection(
                        &mut self.capsman.remote_view.selected_id,
                        &remote_present,
                    );
                    self.capsman.registration_records = registration_records;
                    self.capsman.remote_records = remote_records;
                }
                UiEvent::ConfigExport { side, text } => {
                    if side == 0 {
                        self.config_diff.left_text = text;
                    } else {
                        self.config_diff.right_text = text;
                    }
                    self.recompute_config_diff();
                }
                UiEvent::TerminalReady(transport) => {
                    self.terminal.transport = Some(transport);
                    self.terminal.connected = true;
                }
                UiEvent::TerminalFailed(message) => {
                    self.terminal.append(&format!("\r\n[{message}]\r\n"));
                    self.terminal.connected = false;
                    self.status = message;
                }
                UiEvent::TlsPrompt { observed, expected } => {
                    self.connecting = false;
                    let prompt = TlsPromptState {
                        host: self.connected_host.clone(),
                        port: self.connected_port,
                        username: self.connected_user.clone(),
                        password: self.connected_password.clone(),
                        observed,
                        expected,
                    };
                    // The provisional tab never connected; drop it, then ask.
                    if let Some(index) = self.active_tab {
                        self.close_tab(index, None);
                    }
                    self.tls_prompt = Some(prompt);
                }
                UiEvent::PasswordLoaded(password) => {
                    self.password = Zeroizing::new(password.expose_secret().to_string());
                    self.status = String::from("Password loaded from keychain");
                }
            }
        }

        if let Some(reason) = disconnected {
            self.disconnect(Some(reason));
        }
    }

    fn on_connected(&mut self, session: Arc<dyn RouterBackend>) {
        self.connecting = false;
        self.session_state = SessionState::Connected;
        self.l2_mode = false;
        self.l2_mac = None;
        self.log_started = false;
        self.logs.clear();
        self.traffic_history.clear();
        self.firewall_rules.clear();
        self.focus_stack.clear();
        self.pending_confirm = None;
        self.safe_mode = false;
        self.queues_started = false;
        self.torch.rows.clear();
        self.ping.rows.clear();
        self.ping.trace_rows.clear();
        self.queue_rows.clear();
        self.stop_torch();
        self.stop_ping();
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        if let Some(index) = self.active_tab {
            self.tabs[index].cancel = self.cancel.clone();
        }
        let _ = self.telemetry_tx.send(Telemetry::default());
        self.session = Some(session.clone());
        self.screen = AppScreen::Workspace;
        self.status = String::from("Connected");

        if self.keep_password && !self.connected_password.expose_secret().is_empty() {
            let host = self.connected_host.clone();
            let password = self.connected_password.clone();
            let events = self.ui_tx.clone();
            self.runtime.spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    SecretStore::for_rustbox().set_password(&host, &password)
                })
                .await;
                let message = match result {
                    Ok(Ok(())) => String::from("Password saved to the OS keychain"),
                    Ok(Err(err)) => format!("OS keyring unavailable or locked: {err}"),
                    Err(err) => format!("OS keyring task failed: {err}"),
                };
                let _ = events.send(UiEvent::Toast(message));
            });
        }

        let handle = self.runtime.handle();
        backend::spawn_telemetry(
            handle,
            session.clone(),
            self.ui_tx.clone(),
            self.telemetry_tx.clone(),
            self.cancel.clone(),
        );
        backend::spawn_traffic(
            handle,
            session.clone(),
            self.ui_tx.clone(),
            self.cancel.clone(),
        );
        self.restore_window_flags();
    }

    fn disconnect(&mut self, reason: Option<String>) {
        if let Some(index) = self.active_tab {
            self.close_tab(index, reason);
        } else {
            self.screen = AppScreen::Loader;
            if let Some(reason) = reason {
                self.status = format!("Disconnected: {reason}");
            }
        }
    }

    fn start_connect(&mut self) {
        if let Some(mac) = parse_mac(&self.host) {
            self.start_l2_connect(mac);
            return;
        }

        let (host, explicit_port) = match parse_target(&self.host) {
            Ok(target) => target,
            Err(message) => {
                self.status = message;
                return;
            }
        };

        let protocol = if explicit_port == Some(8291) {
            ProtocolMode::Winbox
        } else {
            self.protocol
        };
        if protocol == ProtocolMode::L2 {
            self.status = String::from("L2 mode needs a MAC address in Connect To");
            return;
        }

        let (port, use_tls, mode) = match protocol {
            ProtocolMode::Winbox => (explicit_port.unwrap_or(8291), false, TabMode::Winbox),
            ProtocolMode::ApiTls => (explicit_port.unwrap_or(8729), true, TabMode::Tls),
            ProtocolMode::Api => (explicit_port.unwrap_or(8728), false, TabMode::Api),
            ProtocolMode::L2 | ProtocolMode::Auto => (
                explicit_port.unwrap_or(if self.tls { 8729 } else { 8728 }),
                self.tls,
                if self.tls { TabMode::Tls } else { TabMode::Api },
            ),
        };

        let (ui_tx, ui_rx) = tokio::sync::mpsc::unbounded_channel();
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        self.tabs
            .push(RouterTab::new(id, &host, mode, ui_tx, ui_rx));
        let index = self.tabs.len() - 1;
        self.switch_to(Some(index));

        self.connected_host = host.clone();
        self.connected_port = port;
        self.connected_user = self.login.clone();
        self.connected_password = SecretString::new(Box::from(self.password.as_str()));
        self.connected_tls = use_tls;
        self.winbox_mode = mode == TabMode::Winbox;
        self.connecting = true;
        self.session_state = SessionState::Connecting;
        self.status = format!("Connecting to {host}:{port}...");

        if mode == TabMode::Winbox {
            let runtime_handle = self.runtime.handle().clone();
            if let Some(tab) = self.tabs.get_mut(index) {
                backend::connect_winbox(
                    &mut tab.tasks,
                    &runtime_handle,
                    host,
                    port,
                    self.login.clone(),
                    self.password.as_str().to_string(),
                    self.ui_tx.clone(),
                );
            }
            return;
        }

        let tls_fingerprint = self
            .config
            .routers
            .iter()
            .find(|router| router.host == host)
            .and_then(|router| router.tls_fingerprint_sha256.clone());

        self.supervisor_cmd = Some(backend::spawn_supervisor(
            self.runtime.handle(),
            backend::ConnectSpec {
                host,
                port,
                tls: use_tls,
                tls_fingerprint,
                username: self.login.clone(),
                password: self.password.as_str().to_string(),
            },
            self.ui_tx.clone(),
        ));
    }

    fn start_l2_connect(&mut self, mac: MacAddr) {
        let host = self.host.trim().to_string();
        let (ui_tx, ui_rx) = tokio::sync::mpsc::unbounded_channel();
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        self.tabs
            .push(RouterTab::new(id, &host, TabMode::L2, ui_tx, ui_rx));
        let index = self.tabs.len() - 1;
        self.switch_to(Some(index));

        self.connected_host = host;
        self.connected_user = self.login.clone();
        self.connected_password = SecretString::new(Box::from(self.password.as_str()));
        self.connected_tls = false;
        self.terminal = TerminalState::default();
        self.telemetry = Telemetry::default();
        self.l2_mode = true;
        self.l2_mac = Some(mac);
        self.romon_mode = self.romon;
        if self.romon && self.hop_path.is_none() {
            self.hop_path = Some(format!("GW -> RoMON [{mac}]"));
        }
        self.l2_interface = self.l2_pending_interface.take();
        self.session = None;
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        let _ = self.telemetry_tx.send(Telemetry::default());
        self.connecting = false;
        self.windows = Windows {
            terminal: true,
            ..Windows::default()
        };
        self.status = format!("L2 MAC-Telnet to {mac}");
        if self.romon_mode {
            self.start_terminal();
        } else {
            self.start_mac_terminal(mac);
        }
    }

    fn start_mac_terminal(&mut self, mac: MacAddr) {
        let username = self.connected_user.clone();
        let password = self.connected_password.clone();
        let events = self.ui_tx.clone();

        self.terminal.connected = true;
        self.terminal
            .append(&format!("Connecting MAC-Telnet to {mac}...\r\n"));

        let interface = self.l2_interface.clone();
        let handle = self.runtime.handle().clone();
        self.tasks.spawn_on(
            async move {
                let result = match interface.as_deref() {
                    Some(interface) => {
                        MacTelnetSession::connect_on_interface(
                            interface,
                            mac,
                            &username,
                            password.expose_secret(),
                            100,
                            30,
                        )
                        .await
                    }
                    None => {
                        MacTelnetSession::connect(mac, &username, password.expose_secret(), 100, 30)
                            .await
                    }
                };
                match result {
                    Ok(session) => {
                        let _ = events.send(UiEvent::TerminalReady(Box::new(session)));
                    }
                    Err(err) => {
                        let _ = events.send(UiEvent::TerminalFailed(format!(
                            "MAC-Telnet connect failed: {err}"
                        )));
                    }
                }
            },
            &handle,
        );
    }

    fn refresh(&self, kind: RefreshKind) {
        let Some(session) = &self.session else {
            return;
        };
        let handle = self.runtime.handle();
        let events = self.ui_tx.clone();
        match kind {
            RefreshKind::Interfaces => backend::refresh_interfaces(handle, session.clone(), events),
            RefreshKind::Addresses => backend::refresh_addresses(handle, session.clone(), events),
            RefreshKind::Routes => backend::refresh_routes(handle, session.clone(), events),
            RefreshKind::DhcpLeases => {
                backend::refresh_dhcp_leases(handle, session.clone(), events)
            }
            RefreshKind::Bridges => backend::refresh_bridges(handle, session.clone(), events),
            RefreshKind::BridgePorts => {
                backend::refresh_bridge_ports(handle, session.clone(), events)
            }
            RefreshKind::Files => backend::refresh_files(handle, session.clone(), events),
            RefreshKind::FirewallFilter => {
                backend::refresh_firewall(handle, session.clone(), events, FirewallChain::Filter)
            }
            RefreshKind::FirewallNat => {
                backend::refresh_firewall(handle, session.clone(), events, FirewallChain::Nat)
            }
            RefreshKind::FirewallMangle => {
                backend::refresh_firewall(handle, session.clone(), events, FirewallChain::Mangle)
            }
            RefreshKind::Queues => backend::refresh_queues(handle, session.clone(), events),
            RefreshKind::Wireguard => backend::refresh_wireguard(handle, session.clone(), events),
            RefreshKind::ArpDns => backend::refresh_arp_dns(handle, session.clone(), events),
            RefreshKind::Backup => backend::refresh_backup(handle, session.clone(), events),
            RefreshKind::Ipv6 => backend::refresh_ipv6(handle, session.clone(), events),
            RefreshKind::Wifi => backend::refresh_wifi(handle, session.clone(), events),
            RefreshKind::Routing => backend::refresh_routing(handle, session.clone(), events),
            RefreshKind::Capsman => backend::refresh_capsman(handle, session.clone(), events),
        }
    }

    fn start_queue_poller(&mut self) {
        if self.queues_started {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        self.queues_started = true;
        backend::spawn_queue_poller(
            self.runtime.handle(),
            session.clone(),
            self.ui_tx.clone(),
            self.cancel.clone(),
        );
    }

    fn start_torch(&mut self) {
        if self.torch.running {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let iface = if self.torch.iface.trim().is_empty() {
            self.interfaces
                .first()
                .map(|row| row.name.clone())
                .unwrap_or_else(|| String::from("all"))
        } else {
            self.torch.iface.trim().to_string()
        };
        self.torch.iface = iface.clone();
        self.torch.rows.clear();
        let (stop_tx, stop_rx) = tokio::sync::mpsc::unbounded_channel();
        self.torch.stop_tx = Some(stop_tx);
        self.torch.running = true;
        backend::spawn_stream(
            self.runtime.handle(),
            session.clone(),
            rustbox_protocol::diagnostics::torch_words(&iface),
            DiagKind::Torch,
            stop_rx,
            self.ui_tx.clone(),
        );
    }

    fn stop_torch(&mut self) {
        if let Some(stop_tx) = self.torch.stop_tx.take() {
            let _ = stop_tx.send(());
        }
    }

    fn start_ping(&mut self) {
        if self.ping.running {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        let target = self.ping.target.trim().to_string();
        if target.is_empty() {
            self.status = String::from("Enter a target host or IP");
            return;
        }
        let count: u32 = self.ping.count.trim().parse().unwrap_or(10);
        let size: u32 = self.ping.size.trim().parse().unwrap_or(56);
        self.ping.rows.clear();
        self.ping.trace_rows.clear();
        let (stop_tx, stop_rx) = tokio::sync::mpsc::unbounded_channel();
        self.ping.stop_tx = Some(stop_tx);
        self.ping.running = true;
        if self.ping.show_trace {
            backend::spawn_stream(
                self.runtime.handle(),
                session.clone(),
                rustbox_protocol::diagnostics::traceroute_words(&target),
                DiagKind::Traceroute,
                stop_rx,
                self.ui_tx.clone(),
            );
        } else {
            backend::spawn_stream(
                self.runtime.handle(),
                session.clone(),
                rustbox_protocol::diagnostics::ping_words(&target, count, size),
                DiagKind::Ping,
                stop_rx,
                self.ui_tx.clone(),
            );
        }
    }

    fn stop_ping(&mut self) {
        if let Some(stop_tx) = self.ping.stop_tx.take() {
            let _ = stop_tx.send(());
        }
    }

    fn toggle_safe_mode(&mut self) {
        if self.l2_mode {
            self.status = String::from("Safe Mode needs a Layer 3 API session");
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        backend::set_safe_mode(
            self.runtime.handle(),
            session.clone(),
            self.ui_tx.clone(),
            !self.safe_mode,
        );
    }

    fn toggle_theme(&mut self) {
        self.dark_theme = !self.dark_theme;
        self.config.theme = Some(if self.dark_theme { "dark" } else { "light" }.to_string());
        let _ = ConfigStore::default_location().save(&self.config);
    }

    fn firewall_refresh(&self, chain: FirewallChain) {
        let kind = match chain {
            FirewallChain::Filter => RefreshKind::FirewallFilter,
            FirewallChain::Nat => RefreshKind::FirewallNat,
            FirewallChain::Mangle => RefreshKind::FirewallMangle,
        };
        self.refresh(kind);
    }

    /// Persist MDI window open flags and geometry for this router.
    fn persist_geometry(&mut self) {
        if self.connected_host.is_empty() {
            return;
        }
        let geometries: Vec<WindowGeometry> = self.windows.geometry_records(&self.geometry);

        let host_port = parse_target(&self.connected_host)
            .ok()
            .and_then(|(_, port)| port)
            .unwrap_or(if self.tls { 8729 } else { 8728 });

        let mut config = self.config.clone();
        if let Some(existing) = config
            .routers
            .iter_mut()
            .find(|router| router.host == self.connected_host)
        {
            existing.windows = geometries;
        } else {
            config.routers.push(RouterProfile {
                id: self.connected_host.clone(),
                label: self.connected_host.clone(),
                host: self.connected_host.clone(),
                api_port: host_port,
                winbox_port: 8291,
                username: self.connected_user.clone(),
                use_tls: self.tls,
                tls_fingerprint_sha256: None,
                protocol: None,
                ca_cert_path: None,
                windows: geometries,
            });
        }
        self.config = config.clone();
        let _ = ConfigStore::default_location().save(&config);
    }

    fn restore_window_flags(&mut self) {
        let profile = self
            .config
            .routers
            .iter()
            .find(|router| router.host == self.connected_host)
            .cloned();
        let Some(profile) = profile else {
            self.windows.interfaces = true;
            self.refresh(RefreshKind::Interfaces);
            return;
        };
        self.geometry.clear();
        let stored: Vec<WindowGeometry> = profile.windows.clone();
        for entry in &stored {
            self.geometry.insert(entry.name.clone(), entry.clone());
            if entry.open {
                self.windows.set_open(&entry.name);
            }
        }
        self.reload_open_windows();
    }

    /// Re-fetch data for every open MDI window (used after tab activation).
    fn reload_open_windows(&mut self) {
        if self.windows.interfaces {
            self.refresh(RefreshKind::Interfaces);
        }
        if self.windows.addresses {
            self.refresh(RefreshKind::Addresses);
        }
        if self.windows.routes {
            self.refresh(RefreshKind::Routes);
        }
        if self.windows.firewall {
            self.firewall_refresh(self.firewall_chain);
        }
        if self.windows.dhcp {
            self.refresh(RefreshKind::DhcpLeases);
        }
        if self.windows.bridge {
            self.refresh(RefreshKind::Bridges);
            self.refresh(RefreshKind::BridgePorts);
        }
        if self.windows.files {
            self.refresh(RefreshKind::Files);
        }
        if self.windows.log {
            self.start_log_poller();
        }
        if self.windows.terminal {
            self.start_terminal();
        }
        if self.windows.queues {
            self.start_queue_poller();
        }
        if self.windows.wireguard {
            self.refresh(RefreshKind::Wireguard);
        }
        if self.windows.arp_dns {
            self.refresh(RefreshKind::ArpDns);
        }
        if self.windows.backup {
            self.refresh(RefreshKind::Backup);
        }
        if self.windows.ipv6 {
            self.refresh(RefreshKind::Ipv6);
        }
        if self.windows.wifi {
            self.refresh(RefreshKind::Wifi);
        }
        if self.windows.routing {
            self.refresh(RefreshKind::Routing);
        }
        if self.windows.capsman {
            self.refresh(RefreshKind::Capsman);
        }
        if self.windows.config_diff {
            self.load_config_diff_snapshots();
        }
    }

    /// Stored (or fallback) position for a window.
    fn win_pos(&self, name: &str, fallback: [f32; 2]) -> [f32; 2] {
        self.geometry.get(name).map(|g| g.pos()).unwrap_or(fallback)
    }

    /// Stored (or fallback) size for a window.
    fn win_size(&self, name: &str, fallback: [f32; 2]) -> [f32; 2] {
        match self.geometry.get(name) {
            Some(g) if g.width > 0.0 && g.height > 0.0 => g.size(),
            _ => fallback,
        }
    }

    /// Record the latest rect of a shown window for later persistence.
    fn track_geometry(&mut self, name: &str, rect: egui::Rect, open: bool) {
        self.geometry.insert(
            name.to_string(),
            WindowGeometry::new(
                name,
                open,
                rect.min.x,
                rect.min.y,
                rect.width(),
                rect.height(),
            ),
        );
    }

    fn copy_table_csv(
        &mut self,
        ctx: &egui::Context,
        label: &str,
        headers: &[&str],
        rows: &[Vec<String>],
    ) {
        ctx.copy_text(csv_text(headers, rows));
        self.status = format!("{label} copied as CSV");
    }

    fn export_table_csv(&mut self, label: &str, headers: &[&str], rows: &[Vec<String>]) {
        let text = csv_text(headers, rows);
        let Some(path) = rfd::FileDialog::new()
            .add_filter("CSV", &["csv"])
            .set_file_name(format!("{label}.csv"))
            .save_file()
        else {
            self.status = String::from("CSV export cancelled");
            return;
        };
        match std::fs::write(&path, text) {
            Ok(()) => self.status = format!("CSV saved to {}", path.display()),
            Err(err) => self.status = format!("CSV save failed: {err}"),
        }
    }

    fn export_to_file(&mut self, text: String) {
        let host = if self.connected_host.is_empty() {
            "router".to_string()
        } else {
            self.connected_host.clone()
        };
        let Some(path) = rfd::FileDialog::new()
            .add_filter("RouterOS script", &["rsc"])
            .set_file_name(format!("{host}.rsc"))
            .save_file()
        else {
            self.status = String::from("Export cancelled");
            return;
        };

        match std::fs::write(&path, text.as_bytes()) {
            Ok(()) => self.status = format!("Export saved to {}", path.display()),
            Err(err) => self.status = format!("Export save failed: {err}"),
        }
    }

    fn load_config_diff_snapshots(&mut self) {
        if self.connected_host.is_empty() {
            self.config_diff.snapshots.clear();
            return;
        }
        match SnapshotStore::default_location().list(&self.connected_host) {
            Ok(snapshots) => self.config_diff.snapshots = snapshots,
            Err(err) => self.status = format!("Snapshot list failed: {err}"),
        }
    }

    fn recompute_config_diff(&mut self) {
        let left = normalize_rsc_export(&self.config_diff.left_text);
        let right = normalize_rsc_export(&self.config_diff.right_text);
        self.config_diff.diff = diff_rsc(&left, &right);
        self.config_diff.patch = generate_patch(&self.config_diff.diff);
        self.config_diff.risk_ack = false;
    }

    fn fetch_diff_side(&mut self, side: u8, source: DiffSource) {
        match source {
            DiffSource::Live => {
                if let Some(session) = &self.session {
                    backend::export_for_diff(
                        self.runtime.handle(),
                        session.clone(),
                        side,
                        self.ui_tx.clone(),
                    );
                }
            }
            DiffSource::Tab(id) => {
                let session = if let Some(index) = self.active_tab {
                    if self.tabs[index].id == id {
                        self.session.clone()
                    } else {
                        self.tabs
                            .iter()
                            .find(|tab| tab.id == id)
                            .and_then(|tab| tab.session.clone())
                    }
                } else {
                    self.tabs
                        .iter()
                        .find(|tab| tab.id == id)
                        .and_then(|tab| tab.session.clone())
                };
                match session {
                    Some(session) => backend::export_for_diff(
                        self.runtime.handle(),
                        session,
                        side,
                        self.ui_tx.clone(),
                    ),
                    None => self.status = String::from("Selected tab has no live session"),
                }
            }
            DiffSource::Snapshot(timestamp) => {
                match SnapshotStore::default_location().load(&self.connected_host, timestamp) {
                    Ok(snapshot) => {
                        if side == 0 {
                            self.config_diff.left_text = snapshot.rsc;
                        } else {
                            self.config_diff.right_text = snapshot.rsc;
                        }
                        self.recompute_config_diff();
                    }
                    Err(err) => self.status = format!("Snapshot load failed: {err}"),
                }
            }
        }
    }

    fn start_log_poller(&mut self) {
        if self.log_started {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        self.log_started = true;
        backend::spawn_log(
            self.runtime.handle(),
            session.clone(),
            self.ui_tx.clone(),
            self.cancel.clone(),
        );
    }

    fn push_focus(&mut self, id: egui::Id) {
        self.focus_stack.retain(|existing| *existing != id);
        self.focus_stack.push(id);
        if self.focus_stack.len() > 16 {
            self.focus_stack.drain(..self.focus_stack.len() - 16);
        }
    }

    fn run_command(&self, words: Vec<Vec<u8>>, success: &'static str, refresh: RefreshKind) {
        let Some(session) = &self.session else {
            return;
        };
        backend::run_command(
            self.runtime.handle(),
            session.clone(),
            self.ui_tx.clone(),
            words,
            success,
            refresh,
        );
    }

    fn start_terminal(&mut self) {
        if self.terminal.connected {
            return;
        }

        if self.romon_mode {
            let gateway = if self.romon_gateway.trim().is_empty() {
                self.connected_host.clone()
            } else {
                self.romon_gateway.trim().to_string()
            };
            let target = self
                .l2_mac
                .map(|mac| mac.to_string())
                .unwrap_or_else(|| self.connected_host.clone());
            let command = format!(
                "/tool/romon/ssh address={target} user={}\n",
                self.connected_user
            );
            self.terminal.connected = true;
            self.terminal
                .append(&format!("Opening RoMON bridge via {gateway}: {command}"));
            self.terminal.transport = Some(Box::new(spawn_ssh_terminal(
                self.runtime.handle(),
                gateway,
                22,
                self.connected_user.clone(),
                self.connected_password.clone(),
                Some(command),
            )));
            return;
        }

        if self.l2_mode {
            if let Some(mac) = self.l2_mac {
                self.start_mac_terminal(mac);
            }
            return;
        }

        self.terminal.connected = true;
        self.terminal.append("Connecting SSH terminal...\r\n");
        self.terminal.transport = Some(Box::new(spawn_ssh_terminal(
            self.runtime.handle(),
            self.connected_host.clone(),
            22,
            self.connected_user.clone(),
            self.connected_password.clone(),
            None,
        )));
    }

    fn pump_terminal(&mut self) {
        let mut closed = false;
        if let Some(transport) = self.terminal.transport.as_mut() {
            while let Some(bytes) = transport.try_recv() {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                append_capped(&mut self.terminal.output, &text);
            }
            closed = transport.is_closed();
        }
        if closed {
            self.terminal.connected = false;
        }
    }

    fn connection_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Connect To");
            ui.add(
                egui::TextEdit::singleline(&mut self.host)
                    .desired_width(150.0)
                    .hint_text("IP, host:port or MAC"),
            );
            ui.label("Protocol");
            egui::ComboBox::from_id_salt("protocol-selector")
                .selected_text(self.protocol.label())
                .show_ui(ui, |ui| {
                    for mode in [
                        ProtocolMode::Auto,
                        ProtocolMode::Api,
                        ProtocolMode::ApiTls,
                        ProtocolMode::Winbox,
                        ProtocolMode::L2,
                    ] {
                        ui.selectable_value(&mut self.protocol, mode, mode.label());
                    }
                });
            ui.label("Login");
            ui.add(TextEdit::singleline(&mut self.login).desired_width(100.0));
            ui.label("Password");
            ui.add(
                TextEdit::singleline(&mut *self.password)
                    .password(true)
                    .desired_width(100.0),
            );
            ui.checkbox(&mut self.tls, "TLS");
            ui.checkbox(&mut self.romon, "Via RoMON");
            ui.checkbox(&mut self.keep_password, "Keep Password");

            if ui
                .add_enabled(!self.connecting, egui::Button::new("Connect"))
                .clicked()
            {
                self.start_connect();
            }
            if self.connecting {
                ui.spinner();
            }
            if self.session_state.is_reconnecting() {
                let label = match &self.session_state {
                    SessionState::Reconnecting { attempt, .. } => {
                        format!("Reconnecting (attempt {attempt})")
                    }
                    _ => String::from("Reconnecting"),
                };
                ui.label(RichText::new(label).color(egui::Color32::from_rgb(255, 170, 0)));
                if ui.button("Cancel").clicked() {
                    self.disconnect(None);
                }
            }
        });

        if self.romon {
            ui.horizontal(|ui| {
                ui.label("Gateway");
                ui.add(
                    TextEdit::singleline(&mut self.romon_gateway)
                        .desired_width(140.0)
                        .hint_text("gateway IP or host"),
                );
                if ui
                    .add_enabled(!self.romon_discovering, egui::Button::new("Discover"))
                    .clicked()
                {
                    let gateway = if self.romon_gateway.trim().is_empty() {
                        self.host.trim().to_string()
                    } else {
                        self.romon_gateway.trim().to_string()
                    };
                    self.romon_gateway = gateway.clone();
                    let port = parse_target(&gateway)
                        .ok()
                        .and_then(|(_, port)| port)
                        .unwrap_or(if self.tls { 8729 } else { 8728 });
                    let fingerprint = self
                        .config
                        .routers
                        .iter()
                        .find(|router| router.host == gateway)
                        .and_then(|router| router.tls_fingerprint_sha256.clone());
                    self.romon_discovering = true;
                    self.status = format!("Discovering RoMON agents via {gateway}...");
                    backend::discover_romon(
                        self.runtime.handle(),
                        backend::RomonDiscoverSpec {
                            gateway,
                            port,
                            tls: self.tls,
                            tls_fingerprint: fingerprint,
                            username: self.login.clone(),
                            password: self.password.as_str().to_string(),
                        },
                        self.ui_tx.clone(),
                    );
                }
                if self.romon_discovering {
                    ui.spinner();
                }

                ui.label("Agent");
                let agents = self.romon_agents.clone();
                let mut selected = self.selected_romon;
                egui::ComboBox::from_id_salt("romon-agent")
                    .selected_text(match selected.and_then(|index| agents.get(index)) {
                        Some(agent) => format!("{} [{}]", agent.identity, agent.romon_id),
                        None => String::from("select agent"),
                    })
                    .show_ui(ui, |ui| {
                        for (index, agent) in agents.iter().enumerate() {
                            ui.selectable_value(
                                &mut selected,
                                Some(index),
                                format!(
                                    "{} [{}] {}{}",
                                    agent.identity,
                                    agent.romon_id,
                                    if agent.board.is_empty() {
                                        String::new()
                                    } else {
                                        format!("({})", agent.board)
                                    },
                                    if agent.path.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" {} hop", agent.path.len())
                                    }
                                ),
                            );
                        }
                    });
                if selected != self.selected_romon {
                    self.selected_romon = selected;
                    if let Some(agent) = selected.and_then(|index| agents.get(index)) {
                        self.host = agent.romon_id.to_string();
                        self.hop_path = Some(format!("GW -> {}", agent.hop_display()));
                    }
                }
            });
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new(&self.status).weak());
        });
    }

    fn loader(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("loader-connection").show(ui, |ui| {
            ui.add_space(4.0);
            ui.heading("RustBox");
            self.connection_bar(ui);
            ui.add_space(4.0);
        });

        egui::Panel::bottom("loader-summary").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("{} neighbor(s)", self.neighbors.len()));
                ui.separator();
                ui.label(format!("{} RoMON agent(s)", self.romon_agents.len()));
                ui.separator();
                ui.label(format!("{} saved router(s)", self.config.routers.len()));
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, LoaderTab::Managed, "Managed");
                ui.selectable_value(&mut self.tab, LoaderTab::Neighbors, "Neighbors");
            });
            ui.separator();

            match self.tab {
                LoaderTab::Managed => self.managed_table(ui),
                LoaderTab::Neighbors => self.neighbors_table(ui),
            }
        });
    }

    fn tls_prompt_dialog(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.tls_prompt.clone() else {
            return;
        };
        let mut trust = false;
        let mut cancel = false;

        egui::Window::new("TLS certificate")
            .id(egui::Id::unique("rustbox-tls-prompt"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Router {} presented certificate:", prompt.host));
                ui.monospace(&prompt.observed);
                if let Some(expected) = &prompt.expected {
                    if !expected.eq_ignore_ascii_case(&prompt.observed) {
                        ui.colored_label(
                            egui::Color32::RED,
                            "WARNING: fingerprint changed from the pinned value",
                        );
                        ui.label(format!("Pinned: {expected}"));
                    }
                } else {
                    ui.label("First connection to this router (trust on first use).");
                }
                ui.label("Trust this certificate and connect?");
                ui.horizontal(|ui| {
                    if ui.button("Trust & Connect").clicked() {
                        trust = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.tls_prompt = None;
            self.connecting = false;
            self.status = String::from("TLS connection cancelled");
        }
        if trust {
            self.tls_prompt = None;
            let mut config = self.config.clone();
            if let Some(profile) = config
                .routers
                .iter_mut()
                .find(|router| router.host == prompt.host)
            {
                profile.tls_fingerprint_sha256 = Some(prompt.observed.clone());
                profile.use_tls = true;
                profile.api_port = prompt.port;
            } else {
                config.routers.push(RouterProfile {
                    id: prompt.host.clone(),
                    label: prompt.host.clone(),
                    host: prompt.host.clone(),
                    api_port: prompt.port,
                    winbox_port: 8291,
                    username: prompt.username.clone(),
                    use_tls: true,
                    tls_fingerprint_sha256: Some(prompt.observed.clone()),
                    protocol: Some(String::from("api-tls")),
                    ca_cert_path: None,
                    windows: Vec::new(),
                });
            }
            self.config = config.clone();
            let _ = ConfigStore::default_location().save(&config);

            self.host = prompt.host;
            self.login = prompt.username;
            self.password = Zeroizing::new(prompt.password.expose_secret().to_string());
            self.tls = true;
            self.start_connect();
        }
    }

    fn managed_table(&mut self, ui: &mut egui::Ui) {
        let mut save = false;
        let mut remove = false;
        let mut load: Option<RouterProfile> = None;
        let mut selected = self.selected_managed.clone();

        ui.horizontal(|ui| {
            if ui.button("Save current").clicked() {
                save = true;
            }
            if ui
                .add_enabled(selected.is_some(), egui::Button::new("Load"))
                .clicked()
            {
                load = self
                    .config
                    .routers
                    .iter()
                    .find(|router| Some(&router.id) == selected.as_ref())
                    .cloned();
            }
            if ui
                .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                .clicked()
            {
                remove = true;
            }
            ui.label(
                RichText::new("Passwords live in the OS keychain, never in config.toml")
                    .small()
                    .weak(),
            );
        });
        ui.separator();

        if self.config.routers.is_empty() {
            ui.label("No saved routers yet. Fill the connection bar and press Save current.");
        } else {
            let routers = self.config.routers.clone();
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("managed-routers")
                    .striped(true)
                    .min_col_width(90.0)
                    .show(ui, |ui| {
                        ui.strong("Name");
                        ui.strong("Host");
                        ui.strong("Login");
                        ui.strong("API");
                        ui.strong("TLS");
                        ui.end_row();

                        for router in &routers {
                            let response = ui.selectable_label(
                                selected.as_deref() == Some(&router.id),
                                &router.label,
                            );
                            if response.clicked() {
                                selected = Some(router.id.clone());
                            }
                            if response.double_clicked() {
                                load = Some(router.clone());
                            }
                            ui.label(&router.host);
                            ui.label(&router.username);
                            ui.label(router.api_port.to_string());
                            ui.label(if router.use_tls { "yes" } else { "no" });
                            ui.end_row();
                        }
                    });
            });
        }

        self.selected_managed = selected;
        if save {
            self.save_current_router();
        }
        if remove {
            self.remove_selected_router();
        }
        if let Some(router) = load {
            self.load_managed_router(router);
        }
    }

    fn save_current_router(&mut self) {
        let host = self.host.trim().to_string();
        if host.is_empty() {
            self.status = String::from("Connect To is empty");
            return;
        }

        let api_port = parse_target(&host)
            .ok()
            .and_then(|(_, port)| port)
            .unwrap_or(if self.tls { 8729 } else { 8728 });
        let profile = RouterProfile {
            id: host.clone(),
            label: host.clone(),
            host,
            api_port,
            winbox_port: 8291,
            username: self.login.clone(),
            use_tls: self.tls,
            tls_fingerprint_sha256: None,
            protocol: Some(self.protocol.as_str().to_string()),
            ca_cert_path: None,
            windows: Vec::new(),
        };

        let mut config = self.config.clone();
        if let Some(existing) = config
            .routers
            .iter_mut()
            .find(|router| router.id == profile.id)
        {
            let windows = existing.windows.clone();
            let fingerprint = existing.tls_fingerprint_sha256.clone();
            let ca_cert_path = existing.ca_cert_path.clone();
            *existing = profile.clone();
            existing.windows = windows;
            existing.tls_fingerprint_sha256 = fingerprint;
            existing.ca_cert_path = ca_cert_path;
        } else {
            config.routers.push(profile.clone());
        }

        match ConfigStore::default_location().save(&config) {
            Ok(()) => {
                self.config = config;
                self.selected_managed = Some(profile.id.clone());
                self.status = format!("Saved {}", profile.label);
                if self.keep_password && !self.password.is_empty() {
                    self.store_password(
                        profile.id,
                        SecretString::new(Box::from(self.password.as_str())),
                    );
                }
            }
            Err(err) => self.status = format!("Save failed: {err}"),
        }
    }

    fn store_password(&self, id: String, password: SecretString) {
        let events = self.ui_tx.clone();
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                SecretStore::for_rustbox().set_password(&id, &password)
            })
            .await;
            let message = match result {
                Ok(Ok(())) => String::from("Password saved to the OS keychain"),
                Ok(Err(err)) => format!("OS keyring unavailable or locked: {err}"),
                Err(err) => format!("OS keyring task failed: {err}"),
            };
            let _ = events.send(UiEvent::Toast(message));
        });
    }

    fn load_managed_router(&mut self, router: RouterProfile) {
        self.host = router.host;
        self.login = router.username;
        self.tls = router.use_tls;
        self.protocol = ProtocolMode::from_str(router.protocol.as_deref().unwrap_or("auto"));
        self.password.clear();
        self.selected_managed = Some(router.id.clone());

        let id = router.id;
        let events = self.ui_tx.clone();
        self.runtime.spawn(async move {
            let result =
                tokio::task::spawn_blocking(move || SecretStore::for_rustbox().get_password(&id))
                    .await;
            match result {
                Ok(Ok(Some(password))) => {
                    let _ = events.send(UiEvent::PasswordLoaded(password));
                }
                Ok(Ok(None)) => {}
                Ok(Err(err)) => {
                    let _ = events.send(UiEvent::Toast(format!(
                        "OS keyring unavailable or locked: {err}"
                    )));
                }
                Err(err) => {
                    let _ = events.send(UiEvent::Toast(format!("OS keyring task failed: {err}")));
                }
            }
        });
    }

    fn remove_selected_router(&mut self) {
        let Some(id) = self.selected_managed.clone() else {
            return;
        };
        self.config.routers.retain(|router| router.id != id);
        if let Err(err) = ConfigStore::default_location().save(&self.config) {
            self.status = format!("Save failed: {err}");
            return;
        }
        self.selected_managed = None;

        let events = self.ui_tx.clone();
        self.runtime.spawn(async move {
            let delete_id = id.clone();
            let result = tokio::task::spawn_blocking(move || {
                SecretStore::for_rustbox().delete_password(&delete_id)
            })
            .await;
            let message = match result {
                Ok(Ok(())) => format!("Removed {id}"),
                Ok(Err(err)) => format!("Removed {id}; OS keyring unavailable or locked: {err}"),
                Err(err) => format!("Removed {id}; OS keyring task failed: {err}"),
            };
            let _ = events.send(UiEvent::Toast(message));
        });
    }

    fn neighbors_table(&mut self, ui: &mut egui::Ui) {
        if self.neighbors.is_empty() && self.romon_agents.is_empty() {
            ui.label("No neighbors yet. Broadcasts repeat every 30 seconds.");
            return;
        }

        let mut rows: Vec<NeighborRecord> = self.neighbors.values().cloned().collect();
        rows.sort_by_key(|record| record.label().to_lowercase());
        let mut connect_mac: Option<(MacAddr, Option<String>)> = None;
        let mut connect_romon: Option<RomonAgent> = None;

        let headers = [
            "Identity", "MAC", "IPv4", "IPv6", "Ingress", "Version", "Board", "Uptime",
        ];
        let csv_rows: Vec<Vec<String>> = rows
            .iter()
            .map(|record| {
                vec![
                    record.label(),
                    record.mac_string().unwrap_or_default(),
                    join_display(&record.ipv4),
                    join_display(&record.ipv6),
                    record
                        .ingress_interface
                        .as_deref()
                        .map(rustbox_discovery::l2::nic_display_name)
                        .unwrap_or_default(),
                    record.version.clone().unwrap_or_default(),
                    record.board.clone().unwrap_or_default(),
                    format_uptime(record.uptime_secs),
                ]
            })
            .collect();
        ui.horizontal(|ui| {
            if ui.button("Copy CSV").clicked() {
                self.copy_table_csv(ui.ctx(), "neighbors", &headers, &csv_rows);
            }
            if ui.button("Export CSV").clicked() {
                self.export_table_csv("neighbors", &headers, &csv_rows);
            }
        });
        ui.separator();

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("mndp-neighbors")
                .striped(true)
                .min_col_width(70.0)
                .show(ui, |ui| {
                    ui.strong("Identity");
                    ui.strong("MAC");
                    ui.strong("IPv4");
                    ui.strong("IPv6");
                    ui.strong("Ingress");
                    ui.strong("Version");
                    ui.strong("Board");
                    ui.strong("Uptime");
                    ui.strong("Action");
                    ui.end_row();

                    for record in &rows {
                        ui.label(record.label());
                        ui.label(record.mac_string().unwrap_or_default());
                        ui.label(join_display(&record.ipv4));
                        ui.label(join_display(&record.ipv6));
                        ui.label(
                            record
                                .ingress_interface
                                .as_deref()
                                .map(rustbox_discovery::l2::nic_display_name)
                                .unwrap_or_default(),
                        );
                        ui.label(record.version.as_deref().unwrap_or_default());
                        ui.label(record.board.as_deref().unwrap_or_default());
                        ui.label(format_uptime(record.uptime_secs));
                        if let Some(mac) = record.mac {
                            let mac = MacAddr::new(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                            if ui.small_button("Connect MAC").clicked() {
                                connect_mac = Some((mac, record.ingress_interface.clone()));
                            }
                        } else {
                            ui.label("");
                        }
                        ui.end_row();
                    }
                });
        });

        if !self.romon_agents.is_empty() {
            ui.separator();
            ui.heading("RoMON agents");
            egui::ScrollArea::vertical()
                .id_salt("romon-agent-table")
                .max_height(180.0)
                .show(ui, |ui| {
                    egui::Grid::new("romon-agents")
                        .striped(true)
                        .min_col_width(70.0)
                        .show(ui, |ui| {
                            ui.strong("Identity");
                            ui.strong("RoMON ID");
                            ui.strong("Board");
                            ui.strong("Cost");
                            ui.strong("Path");
                            ui.strong("Action");
                            ui.end_row();

                            for agent in &self.romon_agents {
                                ui.label(&agent.identity);
                                ui.label(agent.romon_id.to_string());
                                ui.label(&agent.board);
                                ui.label(agent.cost.to_string());
                                ui.label(if agent.ingress_nic.is_some() {
                                    "RoMON L2"
                                } else {
                                    "Gateway"
                                });
                                ui.label((agent.path.len() + 1).to_string());
                                ui.label(if agent.path.is_empty() {
                                    String::from("-")
                                } else {
                                    agent.hop_display()
                                });
                                if ui.small_button("Connect").clicked() {
                                    connect_romon = Some(agent.clone());
                                }
                                ui.end_row();
                            }
                        });
                });
        }

        if let Some((mac, interface)) = connect_mac {
            self.host = mac.to_string();
            self.l2_pending_interface = interface;
            self.start_connect();
        }
        if let Some(agent) = connect_romon {
            self.host = agent.romon_id.to_string();
            self.romon = true;
            self.l2_pending_interface = agent.ingress_nic.clone();
            self.hop_path = Some(if agent.ingress_nic.is_some() {
                format!("L2 -> {}", agent.hop_display())
            } else {
                format!("GW -> {}", agent.hop_display())
            });
            self.start_connect();
        }
    }

    fn workspace(&mut self, ui: &mut egui::Ui) {
        let mut disconnect = false;
        let mut toggle_safe = false;
        let mut toggle_theme = false;

        egui::Panel::top("telemetry").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                if self.l2_mode {
                    ui.strong(if self.connected_host.is_empty() {
                        "L2 session"
                    } else {
                        &self.connected_host
                    });
                    ui.separator();
                    ui.label(
                        RichText::new("L2 MAC-Telnet Mode")
                            .strong()
                            .color(egui::Color32::from_rgb(255, 150, 0)),
                    );
                    ui.separator();
                    ui.label("RouterOS API telemetry needs an IP session");
                    if let Some(path) = &self.hop_path {
                        ui.separator();
                        ui.label(RichText::new(path).small());
                    }
                } else {
                    let identity = if self.telemetry.identity.is_empty() {
                        "RustBox"
                    } else {
                        &self.telemetry.identity
                    };
                    ui.strong(identity);
                    ui.separator();
                    ui.label(format!(
                        "RouterOS {}",
                        if self.telemetry.version.is_empty() {
                            "-"
                        } else {
                            &self.telemetry.version
                        }
                    ));
                    ui.separator();
                    ui.label(format!("CPU {}%", empty_dash(&self.telemetry.cpu_load)));
                    ui.separator();
                    ui.label(format!("Mem {}", self.telemetry.memory_label()));
                    ui.separator();
                    ui.label(format!("Uptime {}", empty_dash(&self.telemetry.uptime)));

                    if let SessionState::Reconnecting {
                        attempt,
                        retry_after,
                    } = &self.session_state
                    {
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "Reconnecting (attempt {attempt}, retry in {}s)",
                                retry_after.as_secs_f64()
                            ))
                            .color(egui::Color32::from_rgb(255, 170, 0)),
                        );
                        if ui.button("Cancel").clicked() {
                            disconnect = true;
                        }
                    }
                    if self.safe_mode {
                        ui.separator();
                        ui.label(
                            RichText::new("Safe Mode")
                                .strong()
                                .color(egui::Color32::from_rgb(255, 170, 0)),
                        );
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Disconnect").clicked() {
                        disconnect = true;
                    }
                    let theme_label = if self.dark_theme {
                        "Light theme"
                    } else {
                        "Dark theme"
                    };
                    if ui.button(theme_label).clicked() {
                        toggle_theme = true;
                    }
                    if !self.l2_mode {
                        let safe_label = if self.safe_mode {
                            "Safe Mode: ON (Ctrl+B)"
                        } else {
                            "Safe Mode (Ctrl+B)"
                        };
                        if ui.button(safe_label).clicked() {
                            toggle_safe = true;
                        }
                    }
                });
            });
            ui.add_space(3.0);
        });

        if disconnect {
            self.disconnect(None);
            return;
        }
        if toggle_safe {
            self.toggle_safe_mode();
        }
        if toggle_theme {
            self.toggle_theme();
        }

        egui::Panel::left("sidebar").show(ui, |ui| {
            ui.add_space(6.0);
            ui.heading("Menu");
            ui.separator();
            ui.label(RichText::new("Ctrl+K opens a window").small().weak());
            ui.separator();

            let mut reboot = false;
            let mut shutdown = false;

            ui.add_enabled_ui(!self.l2_mode, |ui| {
                if ui
                    .selectable_label(self.windows.interfaces, "Interfaces")
                    .clicked()
                {
                    self.windows.interfaces = true;
                    self.refresh(RefreshKind::Interfaces);
                }
                if ui
                    .selectable_label(self.windows.addresses, "IP -> Addresses")
                    .clicked()
                {
                    self.windows.addresses = true;
                    self.refresh(RefreshKind::Addresses);
                }
                if ui
                    .selectable_label(self.windows.routes, "IP -> Routes")
                    .clicked()
                {
                    self.windows.routes = true;
                    self.refresh(RefreshKind::Routes);
                }
                if ui
                    .selectable_label(self.windows.firewall, "IP -> Firewall")
                    .clicked()
                {
                    self.windows.firewall = true;
                    self.firewall_refresh(self.firewall_chain);
                }
                if ui
                    .selectable_label(self.windows.dhcp, "IP -> DHCP Leases")
                    .clicked()
                {
                    self.windows.dhcp = true;
                    self.refresh(RefreshKind::DhcpLeases);
                }
                if ui.selectable_label(self.windows.bridge, "Bridge").clicked() {
                    self.windows.bridge = true;
                    self.refresh(RefreshKind::Bridges);
                    self.refresh(RefreshKind::BridgePorts);
                }
                if ui.selectable_label(self.windows.files, "Files").clicked() {
                    self.windows.files = true;
                    self.refresh(RefreshKind::Files);
                }
                if ui.selectable_label(self.windows.log, "Log").clicked() {
                    self.windows.log = true;
                    self.start_log_poller();
                }

                ui.separator();
                ui.label("Routing");
                if ui
                    .selectable_label(self.windows.routing, "BGP / OSPF / RIB")
                    .clicked()
                {
                    self.windows.routing = true;
                    self.refresh(RefreshKind::Routing);
                }
                ui.label("Wireless");
                if ui
                    .selectable_label(self.windows.capsman, "CapsMAN")
                    .clicked()
                {
                    self.windows.capsman = true;
                    self.refresh(RefreshKind::Capsman);
                }

                ui.separator();
                ui.label("Tools");
                if ui.selectable_label(self.windows.torch, "Torch").clicked() {
                    self.windows.torch = true;
                }
                if ui
                    .selectable_label(self.windows.ping, "Ping & Traceroute")
                    .clicked()
                {
                    self.windows.ping = true;
                }
                if ui.selectable_label(self.windows.queues, "Queues").clicked() {
                    self.windows.queues = true;
                    self.start_queue_poller();
                }
                if ui
                    .selectable_label(self.windows.wireguard, "WireGuard")
                    .clicked()
                {
                    self.windows.wireguard = true;
                    self.refresh(RefreshKind::Wireguard);
                }
                if ui
                    .selectable_label(self.windows.arp_dns, "ARP / DNS")
                    .clicked()
                {
                    self.windows.arp_dns = true;
                    self.refresh(RefreshKind::ArpDns);
                }
                if ui
                    .selectable_label(self.windows.backup, "Backup & Updates")
                    .clicked()
                {
                    self.windows.backup = true;
                    self.refresh(RefreshKind::Backup);
                }
                if ui.selectable_label(self.windows.ipv6, "IPv6").clicked() {
                    self.windows.ipv6 = true;
                    self.refresh(RefreshKind::Ipv6);
                }
                if ui
                    .selectable_label(self.windows.wifi, "WiFi / Wireless")
                    .clicked()
                {
                    self.windows.wifi = true;
                    self.refresh(RefreshKind::Wifi);
                }
                if ui
                    .selectable_label(self.windows.batch, "Tools -> Batch Script")
                    .clicked()
                {
                    self.windows.batch = true;
                }
                if ui
                    .selectable_label(self.windows.config_diff, "Config Diff")
                    .clicked()
                {
                    self.windows.config_diff = true;
                    self.load_config_diff_snapshots();
                }

                ui.separator();
                ui.label("System");
                if ui.button("Reboot Router").clicked() {
                    reboot = true;
                }
                if ui.button("Shutdown Router").clicked() {
                    shutdown = true;
                }
            });

            if ui
                .selectable_label(self.windows.terminal, "New Terminal")
                .clicked()
            {
                self.windows.terminal = true;
            }

            if self.l2_mode {
                ui.separator();
                ui.label(
                    RichText::new("L2 mode: API windows need an IP session")
                        .small()
                        .weak(),
                );
            }

            if reboot {
                self.pending_confirm = Some(PendingAction {
                    label: String::from("Reboot this router?"),
                    command: "/system/reboot",
                    args: Vec::new(),
                    success: "Reboot sent",
                    refresh: None,
                });
            }
            if shutdown {
                self.pending_confirm = Some(PendingAction {
                    label: String::from("Shutdown this router?"),
                    command: "/system/shutdown",
                    args: Vec::new(),
                    success: "Shutdown sent",
                    refresh: None,
                });
            }
        });

        egui::Panel::bottom("workspace-status").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status).weak());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(format!("{} interface(s)", self.interfaces.len()));
                });
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("MDI workspace: open windows from the left menu")
                        .weak()
                        .italics(),
                );
            });
        });

        let ctx = ui.ctx().clone();
        self.show_windows(&ctx);
    }

    fn show_windows(&mut self, ctx: &egui::Context) {
        let mut open = self.windows.interfaces;
        self.interfaces_window(ctx, &mut open);
        self.windows.interfaces = open;
        if self.windows.interfaces {
            self.push_focus(egui::Id::unique("rustbox-window-interfaces"));
        }
        if !open {
            self.selected_interface = None;
        }

        let mut open = self.windows.addresses;
        self.addresses_window(ctx, &mut open);
        self.windows.addresses = open;
        if self.windows.addresses {
            self.push_focus(egui::Id::unique("rustbox-window-addresses"));
        }
        if !open {
            self.selected_address = None;
            self.address_form.open = false;
        }

        let mut open = self.windows.routes;
        self.routes_window(ctx, &mut open);
        self.windows.routes = open;
        if self.windows.routes {
            self.push_focus(egui::Id::unique("rustbox-window-routes"));
        }
        if !open {
            self.selected_route = None;
            self.route_form.open = false;
        }

        let mut open = self.windows.terminal;
        self.terminal_window(ctx, &mut open);
        self.windows.terminal = open;
        if self.windows.terminal {
            self.push_focus(egui::Id::unique("rustbox-window-terminal"));
        }

        let mut open = self.windows.log;
        self.log_window(ctx, &mut open);
        self.windows.log = open;
        if self.windows.log {
            self.push_focus(egui::Id::unique("rustbox-window-log"));
        }

        let mut open = self.windows.firewall;
        self.firewall_window(ctx, &mut open);
        self.windows.firewall = open;
        if self.windows.firewall {
            self.push_focus(egui::Id::unique("rustbox-window-firewall"));
        }
        if !open {
            self.selected_firewall = None;
            self.firewall_form.open = false;
        }

        let mut open = self.windows.dhcp;
        self.dhcp_window(ctx, &mut open);
        self.windows.dhcp = open;
        if self.windows.dhcp {
            self.push_focus(egui::Id::unique("rustbox-window-dhcp"));
        }
        if !open {
            self.selected_lease = None;
        }

        let mut open = self.windows.bridge;
        self.bridge_window(ctx, &mut open);
        self.windows.bridge = open;
        if self.windows.bridge {
            self.push_focus(egui::Id::unique("rustbox-window-bridge"));
        }

        let mut open = self.windows.files;
        self.files_window(ctx, &mut open);
        self.windows.files = open;
        if self.windows.files {
            self.push_focus(egui::Id::unique("rustbox-window-files"));
        }
        if !open {
            self.selected_file = None;
        }

        let mut open = self.windows.torch;
        self.torch_window(ctx, &mut open);
        self.windows.torch = open;
        if self.windows.torch {
            self.push_focus(egui::Id::unique("rustbox-window-torch"));
        }
        if !open {
            // Closing the window must cancel the /tool/torch stream.
            self.stop_torch();
        }

        let mut open = self.windows.ping;
        self.ping_window(ctx, &mut open);
        self.windows.ping = open;
        if self.windows.ping {
            self.push_focus(egui::Id::unique("rustbox-window-ping"));
        }
        if !open {
            self.stop_ping();
        }

        let mut open = self.windows.queues;
        self.queues_window(ctx, &mut open);
        self.windows.queues = open;
        if self.windows.queues {
            self.push_focus(egui::Id::unique("rustbox-window-queues"));
        }
        if !open {
            self.selected_queue = None;
            self.queue_form.open = false;
        }

        let mut open = self.windows.wireguard;
        self.wireguard_window(ctx, &mut open);
        self.windows.wireguard = open;
        if self.windows.wireguard {
            self.push_focus(egui::Id::unique("rustbox-window-wireguard"));
        }

        let mut open = self.windows.arp_dns;
        self.arp_dns_window(ctx, &mut open);
        self.windows.arp_dns = open;
        if self.windows.arp_dns {
            self.push_focus(egui::Id::unique("rustbox-window-arp-dns"));
        }

        let mut open = self.windows.backup;
        self.backup_window(ctx, &mut open);
        self.windows.backup = open;
        if self.windows.backup {
            self.push_focus(egui::Id::unique("rustbox-window-backup"));
        }

        let mut open = self.windows.routing;
        self.routing_window(ctx, &mut open);
        self.windows.routing = open;
        if self.windows.routing {
            self.push_focus(egui::Id::unique("rustbox-window-routing"));
        }

        let mut open = self.windows.capsman;
        self.capsman_window(ctx, &mut open);
        self.windows.capsman = open;
        if self.windows.capsman {
            self.push_focus(egui::Id::unique("rustbox-window-capsman"));
        }

        let mut open = self.windows.config_diff;
        self.config_diff_window(ctx, &mut open);
        self.windows.config_diff = open;
        if self.windows.config_diff {
            self.push_focus(egui::Id::unique("rustbox-window-config-diff"));
        }

        let mut open = self.windows.ipv6;
        self.ipv6_window(ctx, &mut open);
        self.windows.ipv6 = open;
        if self.windows.ipv6 {
            self.push_focus(egui::Id::unique("rustbox-window-ipv6"));
        }

        let mut open = self.windows.wifi;
        self.wifi_window(ctx, &mut open);
        self.windows.wifi = open;
        if self.windows.wifi {
            self.push_focus(egui::Id::unique("rustbox-window-wifi"));
        }

        let mut open = self.windows.batch;
        self.batch_window(ctx, &mut open);
        self.windows.batch = open;
        if self.windows.batch {
            self.push_focus(egui::Id::unique("rustbox-window-batch"));
        }

        self.palette_window(ctx);
        self.confirm_dialog(ctx);
        self.workspace_shortcuts(ctx);
    }

    fn workspace_shortcuts(&mut self, ctx: &egui::Context) {
        let ctrl_k = ctx.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::K));
        if ctrl_k {
            self.palette.open = !self.palette.open;
        }

        let text_focused = ctx.egui_wants_keyboard_input();

        let ctrl_b = ctx.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::B));
        if ctrl_b && !text_focused && !self.l2_mode && self.session.is_some() {
            self.toggle_safe_mode();
        }

        let escape = ctx.input(|input| input.key_pressed(egui::Key::Escape));
        if escape {
            if self.palette.open {
                self.palette.open = false;
                return;
            }
            if self.pending_confirm.is_some() {
                self.pending_confirm = None;
                return;
            }
            if !text_focused {
                if let Some(id) = self.focus_stack.last().copied() {
                    self.windows.close_focused(&id);
                }
            }
        }
    }

    fn palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette.open {
            return;
        }

        let mut chosen: Option<String> = None;
        let mut close = false;

        egui::Window::new("Quick Jump")
            .id(egui::Id::unique("rustbox-palette"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("Search windows, press Enter to open the first match");
                let response = ui.add(
                    TextEdit::singleline(&mut self.palette.query)
                        .id(egui::Id::unique("rustbox-palette-input"))
                        .desired_width(320.0)
                        .hint_text("Firewall, DHCP, Files..."),
                );
                if !response.has_focus() {
                    response.request_focus();
                }
                let query = self.palette.query.clone();

                for (name, _) in Windows::default_entries() {
                    if name
                        .to_ascii_lowercase()
                        .contains(&query.to_ascii_lowercase())
                        && ui.selectable_label(false, *name).clicked()
                    {
                        chosen = Some(name.to_string());
                    }
                }

                if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                    if let Some((name, _)) = Windows::default_entries().iter().find(|(entry, _)| {
                        entry
                            .to_ascii_lowercase()
                            .contains(&query.to_ascii_lowercase())
                    }) {
                        chosen = Some(name.to_string());
                    }
                }

                if ui.button("Close").clicked() {
                    close = true;
                }
            });

        if close {
            self.palette.open = false;
        }
        if let Some(name) = chosen {
            self.open_window_by_name(&name);
            self.palette.open = false;
        }
    }

    fn open_window_by_name(&mut self, name: &str) {
        self.windows.set_open(name);
        match name {
            "Interfaces" => self.refresh(RefreshKind::Interfaces),
            "IP Addresses" => self.refresh(RefreshKind::Addresses),
            "IP Routes" => self.refresh(RefreshKind::Routes),
            "Firewall" => self.firewall_refresh(self.firewall_chain),
            "DHCP Leases" => self.refresh(RefreshKind::DhcpLeases),
            "Bridge" => {
                self.refresh(RefreshKind::Bridges);
                self.refresh(RefreshKind::BridgePorts);
            }
            "Files" => self.refresh(RefreshKind::Files),
            "Log" => self.start_log_poller(),
            "New Terminal" => self.start_terminal(),
            "Queues" => self.start_queue_poller(),
            "WireGuard" => self.refresh(RefreshKind::Wireguard),
            "ARP / DNS" => self.refresh(RefreshKind::ArpDns),
            "Backup & Updates" => self.refresh(RefreshKind::Backup),
            "IPv6" => self.refresh(RefreshKind::Ipv6),
            "WiFi / Wireless" => self.refresh(RefreshKind::Wifi),
            "Routing" => self.refresh(RefreshKind::Routing),
            "CapsMAN" => self.refresh(RefreshKind::Capsman),
            "Config Diff" => self.load_config_diff_snapshots(),
            _ => {}
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(label) = self
            .pending_confirm
            .as_ref()
            .map(|action| action.label.clone())
        else {
            return;
        };

        let mut cancelled = false;
        let mut confirmed = false;

        egui::Window::new("Confirm")
            .id(egui::Id::unique("rustbox-confirm"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(&label);
                ui.label("This cannot be undone remotely.");
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancelled = true;
                    }
                    if ui
                        .button(RichText::new("Confirm").color(egui::Color32::RED))
                        .clicked()
                    {
                        confirmed = true;
                    }
                });
            });

        if cancelled {
            self.pending_confirm = None;
            self.status = String::from("Action cancelled");
        }
        if confirmed {
            if let Some(action) = self.pending_confirm.take() {
                let mut words = vec![action.command.as_bytes().to_vec()];
                words.extend(action.args);
                self.status = format!("Sending {}...", action.command);
                self.run_command(
                    words,
                    action.success,
                    action.refresh.unwrap_or(RefreshKind::Interfaces),
                );
            }
        }
    }

    /// Insert a computed cell at the front of every row (first match
    /// wins in `TableRow::cell`), e.g. a synthesized flags column.
    fn inject_cell(rows: &mut [model::TableRow], field: &str, values: Vec<String>) {
        for (row, value) in rows.iter_mut().zip(values) {
            row.values.insert(0, (field.to_string(), value));
        }
    }

    /// Winbox-style flags from exact boolean fields (`X` disabled
    /// etc.); missing fields contribute nothing.
    fn typed_flags(
        record: &rustbox_protocol::domain::DomainRecord,
        specs: &[(&str, char)],
    ) -> String {
        specs
            .iter()
            .filter(|(name, _)| record.bool_value(name) == Some(true))
            .map(|(_, flag)| *flag)
            .collect()
    }

    /// Shared typed record table: metadata columns, click-to-sort
    /// headers, stable `.id` selection, local search/sort state.
    /// `rows` must already be filtered/sorted via the view state.
    fn record_table(
        ui: &mut egui::Ui,
        grid_id: &str,
        columns: &[(&str, &str)],
        rows: &[model::TableRow],
        view: &mut model::DomainViewState,
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new(grid_id)
                .striped(true)
                .min_col_width(80.0)
                .show(ui, |ui| {
                    for (field, label) in columns {
                        let active = view.sort_field.as_deref() == Some(*field);
                        let text = if active {
                            format!("{}{}", label, if view.descending { " ▾" } else { " ▴" })
                        } else {
                            (*label).to_string()
                        };
                        if ui.button(text).clicked() {
                            if active {
                                view.descending = !view.descending;
                            } else {
                                view.sort_field = Some((*field).to_string());
                                view.descending = false;
                            }
                        }
                    }
                    ui.end_row();
                    for row in rows {
                        for (index, (field, _)) in columns.iter().enumerate() {
                            let text = row.cell(field).unwrap_or("");
                            if index == 0 {
                                let response = ui.selectable_label(
                                    view.selected_id.as_deref() == Some(row.id.as_str()),
                                    text,
                                );
                                if response.clicked() {
                                    view.selected_id = Some(row.id.clone());
                                }
                            } else {
                                ui.label(text);
                            }
                        }
                        ui.end_row();
                    }
                });
        });
    }

    /// Typed property inspector over one domain record: canonical
    /// name, formatted value, semantic type, numeric key. Unknown
    /// fields are shown with their numeric identity, never dropped.
    fn record_inspector_typed(
        &mut self,
        ui: &mut egui::Ui,
        title: &str,
        record: &rustbox_protocol::domain::DomainRecord,
    ) {
        ui.label(RichText::new(title.to_string()).strong());
        // Defense in depth: never render WireGuard secret values
        // (private-key/preshared-key/client-config) in any typed
        // inspector, regardless of the producing window/path.
        let mut scrubbed = record.clone();
        crate::model::scrub_wireguard_secrets(std::slice::from_mut(&mut scrubbed));
        let record = &scrubbed;
        let mut navigate_to: Option<(&'static str, String)> = None;
        egui::Grid::new(ui.make_persistent_id(format!("typed-inspector-{title}")))
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Field");
                ui.strong("Value");
                ui.strong("Raw");
                ui.strong("Type");
                ui.strong("Key");
                ui.end_row();
                for field in &record.record.fields {
                    let name = field
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("key_{}", field.key_id));
                    let value = record
                        .attributes
                        .get(&name)
                        .cloned()
                        .or_else(|| field.formatted(record.clock.as_ref()))
                        .or_else(|| field.value.as_string())
                        .unwrap_or_default();
                    let raw = field.value.as_string().unwrap_or_default();
                    let ty = match &field.def {
                        Some(def) => {
                            let mut text = if def.ui_type.is_empty() {
                                String::from("-")
                            } else {
                                def.ui_type.clone()
                            };
                            if def.read_only {
                                text.push_str(" ro");
                            }
                            text
                        }
                        None => String::from("unknown"),
                    };
                    ui.label(&name);
                    if (name == "interface" || name == "bridge") && !value.is_empty() {
                        if ui.button(&value).clicked() {
                            navigate_to = Some((
                                if name == "bridge" {
                                    "bridge"
                                } else {
                                    "interface"
                                },
                                value.clone(),
                            ));
                        }
                    } else {
                        ui.label(&value);
                    }
                    ui.label(&raw);
                    ui.label(&ty);
                    ui.label(format!("{:#x}", field.key_id));
                    ui.end_row();
                }
            });
        // Exact reference navigation via ReferenceResolver: loaded
        // records first, otherwise one bounded async lookup. The
        // outcome is always reported in reference_status.
        if let Some((kind, target)) = navigate_to {
            self.navigate_reference(kind, target);
        }
        if !self.reference_status.is_empty() {
            ui.label(RichText::new(self.reference_status.clone()).small().weak());
        }
    }

    /// Stable per-router key for reference resolution. Tab identity
    /// wins while a tab is active; host/port/user is the fallback
    /// before tab activation.
    fn reference_router_key(&self) -> String {
        if let Some(index) = self.active_tab {
            if let Some(tab) = self.tabs.get(index) {
                return format!("tab:{}", tab.id);
            }
        }
        format!(
            "{}:{}:{}",
            self.connected_host, self.connected_port, self.connected_user
        )
    }

    fn loaded_reference_candidates(
        &self,
        kind: model::ReferenceKind,
    ) -> Vec<model::ReferenceCandidate> {
        fn legacy(id: &str, name: &str) -> model::ReferenceCandidate {
            model::ReferenceCandidate::new(
                (!id.is_empty()).then(|| id.to_string()),
                (!name.is_empty()).then(|| name.to_string()),
            )
        }
        match kind {
            model::ReferenceKind::Interface => {
                if !self.interface_records.is_empty() {
                    self.interface_records
                        .iter()
                        .map(model::ReferenceCandidate::from_domain_record)
                        .collect()
                } else {
                    self.interfaces
                        .iter()
                        .map(|row| legacy(&row.id, &row.name))
                        .collect()
                }
            }
            model::ReferenceKind::Bridge => {
                if !self.bridge_records.is_empty() {
                    self.bridge_records
                        .iter()
                        .map(model::ReferenceCandidate::from_domain_record)
                        .collect()
                } else {
                    self.bridges
                        .iter()
                        .map(|row| legacy(&row.id, &row.name))
                        .collect()
                }
            }
        }
    }

    fn navigate_reference(&mut self, kind: &str, target: String) {
        let kind = if kind == "bridge" {
            model::ReferenceKind::Bridge
        } else {
            model::ReferenceKind::Interface
        };
        let router_key = self.reference_router_key();
        let reference = model::ReferenceMatch::auto(target);
        let candidates = self.loaded_reference_candidates(kind);
        let outcome = self.reference_resolver.resolve_loaded(
            router_key.clone(),
            kind,
            reference.clone(),
            &candidates,
        );
        let status_text = outcome.message();
        match outcome {
            model::ReferenceResolution::Resolved { candidate, .. } => {
                self.reference_status = status_text;
                self.apply_reference_candidate(kind, *candidate);
            }
            model::ReferenceResolution::Ambiguous { .. } => {
                self.reference_status = status_text;
            }
            model::ReferenceResolution::NotFound { .. } => {
                self.dispatch_reference_lookup(router_key, kind, reference);
            }
            other => {
                self.reference_status = other.message();
            }
        }
    }

    fn dispatch_reference_lookup(
        &mut self,
        router_key: String,
        kind: model::ReferenceKind,
        reference: model::ReferenceMatch,
    ) {
        let Some(session) = self.session.clone() else {
            self.reference_status = format!(
                "Cannot resolve {} reference '{}': no active session",
                kind.label(),
                reference.value()
            );
            return;
        };
        let Some(generation) =
            self.reference_resolver
                .begin_lookup(router_key.clone(), kind, reference.clone())
        else {
            self.reference_status = format!(
                "Resolving {} reference '{}'...",
                kind.label(),
                reference.value()
            );
            return;
        };
        self.reference_pending = Some((
            model::ReferenceKey {
                router_key: router_key.clone(),
                kind,
                reference: reference.clone(),
            },
            generation,
        ));
        self.reference_status = format!(
            "Resolving {} reference '{}'...",
            kind.label(),
            reference.value()
        );
        backend::spawn_reference_lookup(
            self.runtime.handle(),
            session,
            self.ui_tx.clone(),
            router_key,
            generation,
            kind,
            reference,
        );
    }

    fn apply_reference_candidate(
        &mut self,
        kind: model::ReferenceKind,
        candidate: model::ReferenceCandidate,
    ) {
        match kind {
            model::ReferenceKind::Interface => {
                if let Some(record) = &candidate.record {
                    if let Some(id) = record.id() {
                        if let Some(existing) = self
                            .interface_records
                            .iter_mut()
                            .find(|existing| existing.id().as_deref() == Some(id.as_str()))
                        {
                            *existing = record.clone();
                        } else {
                            self.interface_records.push(record.clone());
                        }
                    }
                }
                if let Some(attributes) = &candidate.attributes {
                    let row = model::InterfaceRow::from_attributes(attributes);
                    if !row.id.is_empty() {
                        if let Some(existing) = self.interfaces.iter_mut().find(|r| r.id == row.id)
                        {
                            *existing = row;
                        } else {
                            self.interfaces.push(row);
                        }
                    }
                }
                let selected = candidate
                    .id
                    .clone()
                    .filter(|id| !id.is_empty())
                    .or_else(|| {
                        candidate.name.as_ref().and_then(|name| {
                            self.interfaces
                                .iter()
                                .find(|row| &row.name == name)
                                .map(|row| row.id.clone())
                        })
                    });
                if let Some(id) = selected {
                    self.windows.interfaces = true;
                    self.selected_interface = Some(id);
                }
            }
            model::ReferenceKind::Bridge => {
                if let Some(record) = &candidate.record {
                    if let Some(id) = record.id() {
                        if let Some(existing) = self
                            .bridge_records
                            .iter_mut()
                            .find(|existing| existing.id().as_deref() == Some(id.as_str()))
                        {
                            *existing = record.clone();
                        } else {
                            self.bridge_records.push(record.clone());
                        }
                    }
                }
                if let Some(attributes) = &candidate.attributes {
                    let row = BridgeRow::from_attributes(attributes);
                    if !row.id.is_empty() {
                        if let Some(existing) = self.bridges.iter_mut().find(|r| r.id == row.id) {
                            *existing = row;
                        } else {
                            self.bridges.push(row);
                        }
                    }
                }
                let selected = candidate
                    .id
                    .clone()
                    .filter(|id| !id.is_empty())
                    .or_else(|| {
                        candidate.name.as_ref().and_then(|name| {
                            self.bridges
                                .iter()
                                .find(|row| &row.name == name)
                                .map(|row| row.id.clone())
                        })
                    });
                if let Some(id) = selected {
                    self.windows.bridge = true;
                    self.bridge_show_ports = false;
                    self.bridge_view.selected_id = Some(id);
                }
            }
        }
    }

    /// Shared record property inspector used by management windows.
    fn record_inspector(&self, ui: &mut egui::Ui, title: &str, fields: &[(&str, String)]) {
        ui.label(RichText::new(title.to_string()).strong());
        egui::Grid::new(ui.make_persistent_id(title))
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                for (label, value) in fields {
                    ui.strong(*label);
                    ui.label(value);
                    ui.end_row();
                }
            });
    }

    fn interfaces_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut rows = self.interfaces.clone();
        model::sort_interface_rows(&mut rows, self.interface_sort);
        let rows: Vec<InterfaceRow> = model::filter_interface_rows(&rows, &self.interface_search)
            .into_iter()
            .cloned()
            .collect();
        let traffic = self.traffic.clone();
        let mut selected = self.selected_interface.clone();
        let mut toggle: Option<(String, bool)> = None;
        let mut refresh = false;

        let interface_headers = ["Flags", "Name", "Type", "MTU", "L2MTU", "MAC", "Rx", "Tx"];
        let interface_csv: Vec<Vec<String>> = rows
            .iter()
            .map(|row| {
                let (rx, tx) = traffic.get(&row.name).copied().unwrap_or((0, 0));
                vec![
                    row.flags(),
                    row.name.clone(),
                    row.kind.clone(),
                    row.mtu.clone(),
                    row.l2mtu.clone(),
                    row.mac.clone(),
                    format_rate(rx),
                    format_rate(tx),
                ]
            })
            .collect();

        let window_response = egui::Window::new("Interfaces")
            .id(egui::Id::unique("rustbox-window-interfaces"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Interfaces", [220.0, 80.0]))
            .default_size(self.win_size("Interfaces", [820.0, 340.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.interface_search)
                            .hint_text("Search name/type/MAC/id"),
                    );
                    for (label, key) in [
                        ("Name", model::InterfaceSortKey::Name),
                        ("Type", model::InterfaceSortKey::Type),
                        ("MAC", model::InterfaceSortKey::Mac),
                    ] {
                        if ui
                            .selectable_label(self.interface_sort == key, label)
                            .clicked()
                        {
                            self.interface_sort = key;
                        }
                    }
                    if !self.interfaces_complete {
                        ui.label(RichText::new("Partial results").strong());
                    }
                    if let Some(updated_at) = self.interfaces_updated_at {
                        ui.label(
                            RichText::new(format!(
                                "updated {}s ago",
                                updated_at.elapsed().as_secs()
                            ))
                            .small()
                            .weak(),
                        );
                    }
                    if ui.button("Copy CSV").clicked() {
                        self.copy_table_csv(
                            ui.ctx(),
                            "interfaces",
                            &interface_headers,
                            &interface_csv,
                        );
                    }
                    if ui.button("Export CSV").clicked() {
                        self.export_table_csv("interfaces", &interface_headers, &interface_csv);
                    }
                    let current = selected
                        .as_ref()
                        .and_then(|id| rows.iter().find(|row| &row.id == id));
                    let (enabled, label) = match current {
                        Some(row) if row.disabled => (true, "Enable"),
                        Some(_) => (true, "Disable"),
                        None => (false, "Disable"),
                    };
                    if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                        if let Some(row) = current {
                            toggle = Some((row.id.clone(), row.disabled));
                        }
                    }
                    ui.label(RichText::new("R = running, X = disabled").small().weak());
                });
                ui.separator();

                if let Some(selected_interface) = &selected {
                    if let Some(row) = rows.iter().find(|row| &row.id == selected_interface) {
                        if let Some(history) = self.traffic_history.get(&row.name) {
                            traffic_chart::traffic_sparkline(ui, &row.name, history);
                        } else {
                            ui.label("Waiting for traffic samples...");
                        }
                        ui.separator();
                    }
                }

                if let Some(selected_interface) = &selected {
                    if let Some(typed) = self
                        .interface_records
                        .iter()
                        .find(|record| record.id().as_deref() == Some(selected_interface.as_str()))
                        .cloned()
                    {
                        self.record_inspector_typed(ui, "Interface", &typed);
                        ui.separator();
                    } else if let Some(row) = rows.iter().find(|row| &row.id == selected_interface)
                    {
                        self.record_inspector(
                            ui,
                            "Interface",
                            &[
                                ("Name", row.name.clone()),
                                ("Type", row.kind.clone()),
                                ("MAC", row.mac.clone()),
                                ("MTU", row.mtu.clone()),
                                ("L2 MTU", row.l2mtu.clone()),
                                ("Running", row.running.to_string()),
                                ("Disabled", row.disabled.to_string()),
                                ("ID", row.id.clone()),
                            ],
                        );
                        ui.separator();
                    }
                }

                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("interface-rows")
                        .striped(true)
                        .min_col_width(54.0)
                        .show(ui, |ui| {
                            ui.strong("Flags");
                            ui.strong("Name");
                            ui.strong("Type");
                            ui.strong("MTU");
                            ui.strong("L2MTU");
                            ui.strong("MAC");
                            ui.strong("Rx");
                            ui.strong("Tx");
                            ui.end_row();

                            for row in &rows {
                                let response = ui.selectable_label(
                                    selected.as_deref() == Some(&row.id),
                                    row.flags(),
                                );
                                if response.clicked() {
                                    selected = Some(row.id.clone());
                                }
                                if response.double_clicked() {
                                    toggle = Some((row.id.clone(), row.disabled));
                                }
                                ui.label(&row.name);
                                ui.label(&row.kind);
                                ui.label(&row.mtu);
                                ui.label(&row.l2mtu);
                                ui.label(&row.mac);
                                let (rx, tx) = traffic.get(&row.name).copied().unwrap_or((0, 0));
                                ui.label(format_rate(rx));
                                ui.label(format_rate(tx));
                                ui.end_row();
                            }
                        });
                });
            });
        if let Some(inner) = window_response {
            self.track_geometry("Interfaces", inner.response.rect, *open);
        }

        self.selected_interface = selected;
        if refresh {
            self.refresh(RefreshKind::Interfaces);
        }
        if let Some((id, was_disabled)) = toggle {
            let command = if was_disabled {
                "/interface/enable"
            } else {
                "/interface/disable"
            };
            self.run_command(
                vec![
                    command.as_bytes().to_vec(),
                    format!("=.id={id}").into_bytes(),
                ],
                if was_disabled {
                    "Interface enabled"
                } else {
                    "Interface disabled"
                },
                RefreshKind::Interfaces,
            );
        }
    }

    fn addresses_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let rows = self.addresses.clone();
        let mut selected = self.selected_address.clone();
        let mut refresh = false;
        let mut action: Option<(Vec<u8>, &'static str)> = None;
        let mut submit_add = false;

        let window_response = egui::Window::new("IP -> Addresses")
            .id(egui::Id::unique("rustbox-window-addresses"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("IP Addresses", [260.0, 140.0]))
            .default_size(self.win_size("IP Addresses", [700.0, 320.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Add").clicked() {
                        self.address_form.open = !self.address_form.open;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.address_view.search)
                            .hint_text("Search address/interface/comment"),
                    );
                    let status = self.address_view.status(rows.len());
                    ui.label(RichText::new(status.label()).small().weak());
                    if let Some(fresh) = self.address_view.freshness() {
                        ui.label(RichText::new(fresh).small().weak());
                    }

                    let current = selected
                        .as_ref()
                        .and_then(|id| rows.iter().find(|row| &row.id == id));
                    let has_selection = current.is_some();
                    let disabled = current.map(|row| row.disabled).unwrap_or(false);

                    if ui
                        .add_enabled(
                            has_selection,
                            egui::Button::new(if disabled { "Enable" } else { "Disable" }),
                        )
                        .clicked()
                    {
                        if let Some(row) = current {
                            let command = if row.disabled {
                                "/ip/address/enable"
                            } else {
                                "/ip/address/disable"
                            };
                            action = Some((
                                format!("{command}\n=.id={}", row.id).into_bytes(),
                                if row.disabled {
                                    "Address enabled"
                                } else {
                                    "Address disabled"
                                },
                            ));
                        }
                    }
                    if ui
                        .add_enabled(has_selection, egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(row) = current {
                            action = Some((
                                format!("/ip/address/remove\n=.id={}", row.id).into_bytes(),
                                "Address removed",
                            ));
                        }
                    }
                });

                if self.address_form.open {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Address");
                        ui.add(
                            TextEdit::singleline(&mut self.address_form.address)
                                .desired_width(140.0)
                                .hint_text("192.168.88.2/24"),
                        );
                        ui.label("Interface");
                        ui.add(
                            TextEdit::singleline(&mut self.address_form.interface)
                                .desired_width(110.0)
                                .hint_text("ether1"),
                        );
                        ui.label("Comment");
                        ui.add(
                            TextEdit::singleline(&mut self.address_form.comment)
                                .desired_width(130.0),
                        );
                        if ui.button("Add").clicked() {
                            submit_add = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.address_form.open = false;
                        }
                    });
                }

                ui.separator();
                let table_rows = if self.address_records.is_empty() {
                    rows.iter()
                        .map(|row| model::TableRow {
                            id: row.id.clone(),
                            values: vec![
                                (
                                    String::from("disabled"),
                                    if row.disabled {
                                        String::from("X")
                                    } else {
                                        String::new()
                                    },
                                ),
                                (String::from("address"), row.address.clone()),
                                (String::from("network"), row.network.clone()),
                                (String::from("interface"), row.interface.clone()),
                                (String::from("comment"), row.comment.clone()),
                            ],
                        })
                        .collect()
                } else {
                    model::table_rows(&self.address_records)
                };
                let visible = model::visible_table_rows(
                    &table_rows,
                    &self.address_view,
                    &["address", "network", "interface", "comment"],
                );
                Self::record_table(
                    ui,
                    "address-rows",
                    &[
                        ("disabled", "X"),
                        ("address", "Address"),
                        ("network", "Network"),
                        ("interface", "Interface"),
                        ("comment", "Comment"),
                    ],
                    &visible,
                    &mut self.address_view,
                );
                if let Some(id) = self.address_view.selected_id.clone() {
                    selected = Some(id);
                }
                if let Some(sel) = &selected {
                    if let Some(record) = self
                        .address_records
                        .iter()
                        .find(|record| record.id().as_deref() == Some(sel.as_str()))
                        .cloned()
                    {
                        ui.separator();
                        self.record_inspector_typed(ui, "IP Address", &record);
                    }
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("IP Addresses", inner.response.rect, *open);
        }

        self.selected_address = selected;
        if refresh {
            self.refresh(RefreshKind::Addresses);
        }
        if let Some((bytes, success)) = action {
            let mut lines = bytes.split(|byte| *byte == b'\n');
            let command = lines.next().unwrap_or_default().to_vec();
            let mut words = vec![command];
            words.extend(lines.map(Vec::from));
            self.run_command(words, success, RefreshKind::Addresses);
        }
        if submit_add {
            if self.address_form.address.trim().is_empty()
                || self.address_form.interface.trim().is_empty()
            {
                self.status = String::from("Address and interface are required");
            } else {
                let mut words = vec![
                    b"/ip/address/add".to_vec(),
                    format!("=address={}", self.address_form.address.trim()).into_bytes(),
                    format!("=interface={}", self.address_form.interface.trim()).into_bytes(),
                ];
                if !self.address_form.comment.trim().is_empty() {
                    words.push(
                        format!("=comment={}", self.address_form.comment.trim()).into_bytes(),
                    );
                }
                self.address_form.open = false;
                self.address_form.address.clear();
                self.address_form.interface.clear();
                self.address_form.comment.clear();
                self.run_command(words, "Address added", RefreshKind::Addresses);
            }
        }
    }

    fn routes_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let rows = self.routes.clone();
        let mut selected = self.selected_route.clone();
        let mut refresh = false;
        let mut remove: Option<String> = None;
        let mut submit_add = false;

        let window_response = egui::Window::new("IP -> Routes")
            .id(egui::Id::unique("rustbox-window-routes"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("IP Routes", [300.0, 200.0]))
            .default_size(self.win_size("IP Routes", [760.0, 300.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Add").clicked() {
                        self.route_form.open = !self.route_form.open;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.route_view.search)
                            .hint_text("Search dst/gateway/table"),
                    );
                    let status = self.route_view.status(rows.len());
                    ui.label(RichText::new(status.label()).small().weak());
                    if let Some(fresh) = self.route_view.freshness() {
                        ui.label(RichText::new(fresh).small().weak());
                    }
                    if ui
                        .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                        .clicked()
                    {
                        remove = selected.clone();
                    }
                });

                if self.route_form.open {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Dst");
                        ui.add(
                            TextEdit::singleline(&mut self.route_form.dst_address)
                                .desired_width(140.0)
                                .hint_text("0.0.0.0/0"),
                        );
                        ui.label("Gateway");
                        ui.add(
                            TextEdit::singleline(&mut self.route_form.gateway).desired_width(120.0),
                        );
                        ui.label("Distance");
                        ui.add(
                            TextEdit::singleline(&mut self.route_form.distance).desired_width(40.0),
                        );
                        if ui.button("Add").clicked() {
                            submit_add = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.route_form.open = false;
                        }
                    });
                }

                ui.separator();
                let table_rows = if self.route_records.is_empty() {
                    rows.iter()
                        .map(|row| model::TableRow {
                            id: row.id.clone(),
                            values: vec![
                                (String::from("flags"), row.flags()),
                                (String::from("dst-address"), row.dst_address.clone()),
                                (String::from("gateway"), row.gateway.clone()),
                                (String::from("distance"), row.distance.clone()),
                                (String::from("routing-table"), row.routing_table.clone()),
                            ],
                        })
                        .collect::<Vec<_>>()
                } else {
                    let mut typed = model::table_rows(&self.route_records);
                    let flags = self
                        .route_records
                        .iter()
                        .map(|record| {
                            Self::typed_flags(
                                record,
                                &[
                                    ("active", 'A'),
                                    ("static", 'S'),
                                    ("dynamic", 'D'),
                                    ("disabled", 'X'),
                                ],
                            )
                        })
                        .collect();
                    Self::inject_cell(&mut typed, "flags", flags);
                    typed
                };
                if self.route_view.selected_id.is_none() {
                    self.route_view.selected_id = selected.clone();
                }
                let visible = model::visible_table_rows(
                    &table_rows,
                    &self.route_view,
                    &["dst-address", "gateway", "routing-table"],
                );
                Self::record_table(
                    ui,
                    "route-rows",
                    &[
                        ("flags", "Flags"),
                        ("dst-address", "Dst Address"),
                        ("gateway", "Gateway"),
                        ("distance", "Distance"),
                        ("routing-table", "Routing Table"),
                    ],
                    &visible,
                    &mut self.route_view,
                );
                if let Some(id) = self.route_view.selected_id.clone() {
                    selected = Some(id);
                }
                if let Some(sel) = &selected {
                    if let Some(record) = self
                        .route_records
                        .iter()
                        .find(|record| record.id().as_deref() == Some(sel.as_str()))
                        .cloned()
                    {
                        ui.separator();
                        self.record_inspector_typed(ui, "Route", &record);
                    }
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("IP Routes", inner.response.rect, *open);
        }

        self.selected_route = selected;
        if refresh {
            self.refresh(RefreshKind::Routes);
        }
        if let Some(id) = remove {
            self.run_command(
                vec![
                    b"/ip/route/remove".to_vec(),
                    format!("=.id={id}").into_bytes(),
                ],
                "Route removed",
                RefreshKind::Routes,
            );
        }
        if submit_add {
            if self.route_form.dst_address.trim().is_empty()
                || self.route_form.gateway.trim().is_empty()
            {
                self.status = String::from("Destination and gateway are required");
            } else {
                let mut words = vec![
                    b"/ip/route/add".to_vec(),
                    format!("=dst-address={}", self.route_form.dst_address.trim()).into_bytes(),
                    format!("=gateway={}", self.route_form.gateway.trim()).into_bytes(),
                ];
                if !self.route_form.distance.trim().is_empty() {
                    words.push(
                        format!("=distance={}", self.route_form.distance.trim()).into_bytes(),
                    );
                }
                self.route_form.open = false;
                self.route_form.dst_address.clear();
                self.route_form.gateway.clear();
                self.route_form.distance.clear();
                self.run_command(words, "Route added", RefreshKind::Routes);
            }
        }
    }

    fn firewall_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let window_response = egui::Window::new("IP -> Firewall")
            .id(egui::Id::unique("rustbox-window-firewall"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Firewall", [340.0, 140.0]))
            .default_size(self.win_size("Firewall", [900.0, 400.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(
                            self.firewall_chain == FirewallChain::Filter,
                            "Filter Rules",
                        )
                        .clicked()
                    {
                        self.firewall_chain = FirewallChain::Filter;
                        self.selected_firewall = None;
                        self.firewall_view.selected_id = None;
                        self.firewall_view.unsupported = false;
                        self.firewall_refresh(self.firewall_chain);
                    }
                    if ui
                        .selectable_label(self.firewall_chain == FirewallChain::Nat, "NAT")
                        .clicked()
                    {
                        self.firewall_chain = FirewallChain::Nat;
                        self.selected_firewall = None;
                        self.firewall_view.selected_id = None;
                        self.firewall_view.unsupported = false;
                        self.firewall_view.failed = false;
                        self.firewall_refresh(self.firewall_chain);
                    }
                    if ui
                        .selectable_label(self.firewall_chain == FirewallChain::Mangle, "Mangle")
                        .clicked()
                    {
                        self.firewall_chain = FirewallChain::Mangle;
                        self.selected_firewall = None;
                        self.firewall_view.selected_id = None;
                        self.firewall_view.unsupported = false;
                        self.firewall_refresh(self.firewall_chain);
                    }
                });
                ui.separator();

                if self.firewall_view.unsupported && self.firewall_chain == FirewallChain::Nat {
                    ui.label(
                        RichText::new(
                            "NAT: unsupported in JG catalog (no verified handler resolves in the live catalog).",
                        )
                        .small()
                        .weak(),
                    );
                }

                let path = rustbox_protocol::commands::firewall_path(self.firewall_chain);
                let rules = self.firewall_rules.get(path).cloned().unwrap_or_default();
                let mut selected = self.selected_firewall.clone();
                let mut refresh = false;
                let mut action: Option<(Vec<u8>, &'static str)> = None;
                let mut move_up = false;
                let mut move_down = false;
                let mut submit_add = false;
                let mut cancel_add = false;

                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Add").clicked() {
                        self.firewall_form.open = !self.firewall_form.open;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.firewall_view.search)
                            .hint_text("Search chain/action/protocol/comment"),
                    );
                    let status = self.firewall_view.status(rules.len());
                    ui.label(RichText::new(status.label()).small().weak());
                    if let Some(fresh) = self.firewall_view.freshness() {
                        ui.label(RichText::new(fresh).small().weak());
                    }

                    let current_idx = selected
                        .as_ref()
                        .and_then(|id| rules.iter().position(|rule| &rule.id == id));
                    let current = current_idx.and_then(|index| rules.get(index));

                    let has_selection = current.is_some();
                    let disabled = current.map(|rule| rule.disabled).unwrap_or(false);
                    let can_move_up = current_idx.is_some_and(|index| index > 0);
                    let can_move_down = current_idx.is_some_and(|index| index + 1 < rules.len());

                    if ui
                        .add_enabled(
                            has_selection,
                            egui::Button::new(if disabled { "Enable" } else { "Disable" }),
                        )
                        .clicked()
                    {
                        if let Some(rule) = current {
                            let command = if rule.disabled {
                                format!("{path}/enable")
                            } else {
                                format!("{path}/disable")
                            };
                            action = Some((
                                format!("{command}\n=.id={}", rule.id).into_bytes(),
                                if rule.disabled {
                                    "Rule enabled"
                                } else {
                                    "Rule disabled"
                                },
                            ));
                        }
                    }
                    if ui
                        .add_enabled(has_selection, egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(rule) = current {
                            action = Some((
                                format!("{path}/remove\n=.id={}", rule.id).into_bytes(),
                                "Rule removed",
                            ));
                        }
                    }
                    if ui
                        .add_enabled(can_move_up, egui::Button::new("Move Up"))
                        .clicked()
                    {
                        move_up = true;
                    }
                    if ui
                        .add_enabled(can_move_down, egui::Button::new("Move Down"))
                        .clicked()
                    {
                        move_down = true;
                    }
                });

                if self.firewall_form.open {
                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Chain");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.chain).desired_width(90.0),
                        );
                        ui.label("Action");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.action)
                                .desired_width(90.0),
                        );
                        ui.label("Protocol");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.protocol)
                                .desired_width(70.0),
                        );
                        ui.label("Src");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.src_address)
                                .desired_width(110.0),
                        );
                        ui.label("Dst");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.dst_address)
                                .desired_width(110.0),
                        );
                        ui.label("Dst Port");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.dst_port)
                                .desired_width(60.0),
                        );
                        ui.label("Comment");
                        ui.add(
                            TextEdit::singleline(&mut self.firewall_form.comment)
                                .desired_width(110.0),
                        );
                        if ui.button("Add Rule").clicked() {
                            submit_add = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_add = true;
                        }
                    });
                }

                ui.separator();
                let typed_records = self
                    .firewall_records
                    .get(path)
                    .cloned()
                    .unwrap_or_default();
                let table_rows = if typed_records.is_empty() {
                    rules
                        .iter()
                        .map(|rule| model::TableRow {
                            id: rule.id.clone(),
                            values: vec![
                                (String::from("index"), rule.index.to_string()),
                                (String::from("flags"), rule.flags()),
                                (String::from("chain"), rule.chain.clone()),
                                (String::from("action"), rule.action.clone()),
                                (String::from("protocol"), rule.protocol.clone()),
                                (String::from("src-address"), rule.src_address.clone()),
                                (String::from("dst-address"), rule.dst_address.clone()),
                                (String::from("dst-port"), rule.dst_port.clone()),
                                (String::from("bytes"), rule.bytes.clone()),
                                (String::from("packets"), rule.packets.clone()),
                                (String::from("comment"), rule.comment.clone()),
                            ],
                        })
                        .collect::<Vec<_>>()
                } else {
                    let mut typed = model::table_rows(&typed_records);
                    let flags = typed_records
                        .iter()
                        .map(|record| {
                            Self::typed_flags(
                                record,
                                &[("disabled", 'X'), ("invalid", 'I'), ("dynamic", 'D')],
                            )
                        })
                        .collect();
                    Self::inject_cell(&mut typed, "flags", flags);
                    let indexes = (0..typed_records.len()).map(|i| i.to_string()).collect();
                    Self::inject_cell(&mut typed, "index", indexes);
                    typed
                };
                if self.firewall_view.selected_id.is_none() {
                    self.firewall_view.selected_id = selected.clone();
                }
                let visible = model::visible_table_rows(
                    &table_rows,
                    &self.firewall_view,
                    &["chain", "action", "protocol", "src-address", "dst-address", "comment"],
                );
                Self::record_table(
                    ui,
                    "firewall-rows",
                    &[
                        ("index", "#"),
                        ("flags", "Flags"),
                        ("chain", "Chain"),
                        ("action", "Action"),
                        ("protocol", "Protocol"),
                        ("src-address", "Src Address"),
                        ("dst-address", "Dst Address"),
                        ("dst-port", "Dst Port"),
                        ("bytes", "Bytes"),
                        ("packets", "Packets"),
                        ("comment", "Comment"),
                    ],
                    &visible,
                    &mut self.firewall_view,
                );
                if let Some(id) = self.firewall_view.selected_id.clone() {
                    selected = Some(id);
                }
                if let Some(sel) = &selected {
                    if let Some(record) = typed_records
                        .iter()
                        .find(|record| record.id().as_deref() == Some(sel.as_str()))
                        .cloned()
                    {
                        ui.separator();
                        self.record_inspector_typed(ui, "Firewall Rule", &record);
                    }
                }
                self.selected_firewall = selected.clone();
                if refresh {
                    self.firewall_refresh(self.firewall_chain);
                }
                if let Some((bytes, success)) = action {
                    let mut lines = bytes.split(|byte| *byte == b'\n');
                    let command = lines.next().unwrap_or_default().to_vec();
                    let mut words = vec![command];
                    words.extend(lines.map(Vec::from));
                    let kind = match self.firewall_chain {
                        FirewallChain::Filter => RefreshKind::FirewallFilter,
                        FirewallChain::Nat => RefreshKind::FirewallNat,
                        FirewallChain::Mangle => RefreshKind::FirewallMangle,
                    };
                    self.run_command(words, success, kind);
                }
                if move_up {
                    let selected_snapshot = selected.clone();
                    if let Some(index) = selected_snapshot
                        .as_ref()
                        .and_then(|id| rules.iter().position(|rule| &rule.id == id))
                    {
                        if let Some(mut words) =
                            rustbox_protocol::commands::firewall_move_up(&rules, index)
                        {
                            words[0] = format!(
                                "{}/move",
                                rustbox_protocol::commands::firewall_path(self.firewall_chain)
                            )
                            .into_bytes();
                            let kind = match self.firewall_chain {
                                FirewallChain::Filter => RefreshKind::FirewallFilter,
                                FirewallChain::Nat => RefreshKind::FirewallNat,
                                FirewallChain::Mangle => RefreshKind::FirewallMangle,
                            };
                            self.run_command(words, "Rule moved up", kind);
                        }
                    }
                }
                if move_down {
                    let selected_snapshot = selected.clone();
                    if let Some(index) = selected_snapshot
                        .as_ref()
                        .and_then(|id| rules.iter().position(|rule| &rule.id == id))
                    {
                        if let Some(mut words) =
                            rustbox_protocol::commands::firewall_move_down(&rules, index)
                        {
                            words[0] = format!(
                                "{}/move",
                                rustbox_protocol::commands::firewall_path(self.firewall_chain)
                            )
                            .into_bytes();
                            let kind = match self.firewall_chain {
                                FirewallChain::Filter => RefreshKind::FirewallFilter,
                                FirewallChain::Nat => RefreshKind::FirewallNat,
                                FirewallChain::Mangle => RefreshKind::FirewallMangle,
                            };
                            self.run_command(words, "Rule moved down", kind);
                        }
                    }
                }
                if cancel_add {
                    self.firewall_form.open = false;
                }
                if submit_add {
                    if self.firewall_form.chain.trim().is_empty()
                        || self.firewall_form.action.trim().is_empty()
                    {
                        self.status = String::from("Chain and action are required");
                    } else {
                        let path = rustbox_protocol::commands::firewall_path(self.firewall_chain);
                        let mut words = vec![
                            format!("{path}/add").into_bytes(),
                            format!("=chain={}", self.firewall_form.chain.trim()).into_bytes(),
                            format!("=action={}", self.firewall_form.action.trim()).into_bytes(),
                        ];
                        if !self.firewall_form.protocol.trim().is_empty() {
                            words.push(
                                format!("=protocol={}", self.firewall_form.protocol.trim())
                                    .into_bytes(),
                            );
                        }
                        if !self.firewall_form.src_address.trim().is_empty() {
                            words.push(
                                format!("=src-address={}", self.firewall_form.src_address.trim())
                                    .into_bytes(),
                            );
                        }
                        if !self.firewall_form.dst_address.trim().is_empty() {
                            words.push(
                                format!("=dst-address={}", self.firewall_form.dst_address.trim())
                                    .into_bytes(),
                            );
                        }
                        if !self.firewall_form.dst_port.trim().is_empty() {
                            words.push(
                                format!("=dst-port={}", self.firewall_form.dst_port.trim())
                                    .into_bytes(),
                            );
                        }
                        if !self.firewall_form.comment.trim().is_empty() {
                            words.push(
                                format!("=comment={}", self.firewall_form.comment.trim())
                                    .into_bytes(),
                            );
                        }
                        self.firewall_form.open = false;
                        let kind = match self.firewall_chain {
                            FirewallChain::Filter => RefreshKind::FirewallFilter,
                            FirewallChain::Nat => RefreshKind::FirewallNat,
                            FirewallChain::Mangle => RefreshKind::FirewallMangle,
                        };
                        self.run_command(words, "Rule added", kind);
                    }
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("Firewall", inner.response.rect, *open);
        }
    }

    fn dhcp_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let window_response = egui::Window::new("IP -> DHCP Server")
            .id(egui::Id::unique("rustbox-window-dhcp"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("DHCP Leases", [300.0, 160.0]))
            .default_size(self.win_size("DHCP Leases", [820.0, 340.0]))
            .resizable(true)
            .show(ctx, |ui| {
                let rows = self.leases.clone();
                let mut selected = self.selected_lease.clone();
                let mut refresh = false;
                let mut action: Option<(Vec<u8>, &'static str)> = None;

                let lease_headers = [
                    "Flag",
                    "Address",
                    "MAC",
                    "Host Name",
                    "Server",
                    "Status",
                    "Expires After",
                ];
                let lease_csv: Vec<Vec<String>> = rows
                    .iter()
                    .map(|row| {
                        vec![
                            row.flag().to_string(),
                            row.address.clone(),
                            row.mac_address.clone(),
                            row.host_name.clone(),
                            row.server.clone(),
                            row.status.clone(),
                            row.expires_after.clone(),
                        ]
                    })
                    .collect();

                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Copy CSV").clicked() {
                        self.copy_table_csv(ui.ctx(), "dhcp-leases", &lease_headers, &lease_csv);
                    }
                    if ui.button("Export CSV").clicked() {
                        self.export_table_csv("dhcp-leases", &lease_headers, &lease_csv);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.lease_view.search)
                            .hint_text("Search address/MAC/host/server/status"),
                    );
                    let status = self.lease_view.status(rows.len());
                    ui.label(RichText::new(status.label()).small().weak());
                    if let Some(fresh) = self.lease_view.freshness() {
                        ui.label(RichText::new(fresh).small().weak());
                    }
                    let current = selected
                        .as_ref()
                        .and_then(|id| rows.iter().find(|row| &row.id == id));
                    let enabled = current.is_some();
                    if ui
                        .add_enabled(enabled, egui::Button::new("Make Static"))
                        .clicked()
                    {
                        if let Some(row) = current {
                            action = Some((
                                format!("/ip/dhcp-server/lease/make-static\n=.id={}", row.id)
                                    .into_bytes(),
                                "Lease made static",
                            ));
                        }
                    }
                    if ui
                        .add_enabled(enabled, egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(row) = current {
                            action = Some((
                                format!("/ip/dhcp-server/lease/remove\n=.id={}", row.id)
                                    .into_bytes(),
                                "Lease removed",
                            ));
                        }
                    }
                });
                ui.separator();
                let table_rows = if self.lease_records.is_empty() {
                    rows.iter()
                        .map(|row| model::TableRow {
                            id: row.id.clone(),
                            values: vec![
                                (String::from("flag"), row.flag().to_string()),
                                (String::from("address"), row.address.clone()),
                                (String::from("mac-address"), row.mac_address.clone()),
                                (String::from("host-name"), row.host_name.clone()),
                                (String::from("server"), row.server.clone()),
                                (String::from("status"), row.status.clone()),
                                (String::from("expires-after"), row.expires_after.clone()),
                            ],
                        })
                        .collect::<Vec<_>>()
                } else {
                    let mut typed = model::table_rows(&self.lease_records);
                    let flags = self
                        .lease_records
                        .iter()
                        .map(|record| {
                            if record.bool_value("dynamic") == Some(true) {
                                "D"
                            } else {
                                "S"
                            }
                            .to_string()
                        })
                        .collect();
                    Self::inject_cell(&mut typed, "flag", flags);
                    typed
                };
                if self.lease_view.selected_id.is_none() {
                    self.lease_view.selected_id = selected.clone();
                }
                let visible = model::visible_table_rows(
                    &table_rows,
                    &self.lease_view,
                    &["address", "mac-address", "host-name", "server", "status"],
                );
                Self::record_table(
                    ui,
                    "dhcp-rows",
                    &[
                        ("flag", "Flag"),
                        ("address", "Address"),
                        ("mac-address", "MAC"),
                        ("host-name", "Host Name"),
                        ("server", "Server"),
                        ("status", "Status"),
                        ("expires-after", "Expires After"),
                    ],
                    &visible,
                    &mut self.lease_view,
                );
                if let Some(id) = self.lease_view.selected_id.clone() {
                    selected = Some(id);
                }
                if let Some(sel) = &selected {
                    if let Some(record) = self
                        .lease_records
                        .iter()
                        .find(|record| record.id().as_deref() == Some(sel.as_str()))
                        .cloned()
                    {
                        ui.separator();
                        self.record_inspector_typed(ui, "DHCP Lease", &record);
                    }
                }

                self.selected_lease = selected;
                if refresh {
                    self.refresh(RefreshKind::DhcpLeases);
                }
                if let Some((bytes, success)) = action {
                    let mut lines = bytes.split(|byte| *byte == b'\n');
                    let command = lines.next().unwrap_or_default().to_vec();
                    let mut words = vec![command];
                    words.extend(lines.map(Vec::from));
                    self.run_command(words, success, RefreshKind::DhcpLeases);
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("DHCP Leases", inner.response.rect, *open);
        }
    }

    fn bridge_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let window_response = egui::Window::new("Bridge")
            .id(egui::Id::unique("rustbox-window-bridge"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Bridge", [360.0, 200.0]))
            .default_size(self.win_size("Bridge", [760.0, 340.0]))
            .resizable(true)
            .show(ctx, |ui| {
                let mut refresh = false;
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.bridge_show_ports, false, "Bridge");
                    ui.selectable_value(&mut self.bridge_show_ports, true, "Ports");
                    if self.bridge_show_ports {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.bridge_port_view.search)
                                .hint_text("Search interface/bridge"),
                        );
                        let status = self.bridge_port_view.status(self.bridge_ports.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.bridge_port_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    } else {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.bridge_view.search)
                                .hint_text("Search bridge name/MAC"),
                        );
                        let status = self.bridge_view.status(self.bridges.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.bridge_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                ui.separator();

                if self.bridge_show_ports {
                    let table_rows = if self.bridge_port_records.is_empty() {
                        self.bridge_ports
                            .iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (
                                        String::from("disabled"),
                                        if row.disabled {
                                            String::from("X")
                                        } else {
                                            String::new()
                                        },
                                    ),
                                    (String::from("interface"), row.interface.clone()),
                                    (String::from("bridge"), row.bridge.clone()),
                                    (String::from("pvid"), row.pvid.clone()),
                                    (String::from("hw"), row.hw.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.bridge_port_records);
                        let disabled = self
                            .bridge_port_records
                            .iter()
                            .map(|record| {
                                if record.bool_value("disabled") == Some(true) {
                                    "X"
                                } else {
                                    ""
                                }
                                .to_string()
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "disabled", disabled);
                        typed
                    };
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.bridge_port_view,
                        &["interface", "bridge"],
                    );
                    Self::record_table(
                        ui,
                        "bridge-port-rows",
                        &[
                            ("disabled", "X"),
                            ("interface", "Interface"),
                            ("bridge", "Bridge"),
                            ("pvid", "PVID"),
                            ("hw", "HW"),
                        ],
                        &visible,
                        &mut self.bridge_port_view,
                    );
                    if let Some(sel) = self.bridge_port_view.selected_id.clone() {
                        if let Some(record) = self
                            .bridge_port_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Bridge Port", &record);
                        }
                    }
                } else {
                    let table_rows = if self.bridge_records.is_empty() {
                        self.bridges
                            .iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (
                                        String::from("disabled"),
                                        if row.disabled {
                                            String::from("X")
                                        } else {
                                            String::new()
                                        },
                                    ),
                                    (String::from("name"), row.name.clone()),
                                    (String::from("mac-address"), row.mac.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.bridge_records);
                        let disabled = self
                            .bridge_records
                            .iter()
                            .map(|record| {
                                if record.bool_value("disabled") == Some(true) {
                                    "X"
                                } else {
                                    ""
                                }
                                .to_string()
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "disabled", disabled);
                        typed
                    };
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.bridge_view,
                        &["name", "mac-address"],
                    );
                    Self::record_table(
                        ui,
                        "bridge-rows",
                        &[
                            ("disabled", "X"),
                            ("name", "Name"),
                            ("mac-address", "MAC Address"),
                        ],
                        &visible,
                        &mut self.bridge_view,
                    );
                    if let Some(sel) = self.bridge_view.selected_id.clone() {
                        if let Some(record) = self
                            .bridge_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Bridge", &record);
                        }
                    }
                }

                if refresh {
                    self.refresh(RefreshKind::Bridges);
                    self.refresh(RefreshKind::BridgePorts);
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("Bridge", inner.response.rect, *open);
        }
    }

    fn files_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let window_response = egui::Window::new("Files")
            .id(egui::Id::unique("rustbox-window-files"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Files", [420.0, 220.0]))
            .default_size(self.win_size("Files", [720.0, 340.0]))
            .resizable(true)
            .show(ctx, |ui| {
                let rows = self.files.clone();
                let mut selected = self.selected_file.clone();
                let mut refresh = false;
                let mut action: Option<(Vec<u8>, &'static str)> = None;
                let mut export = false;

                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Export Config (.rsc)").clicked() {
                        export = true;
                    }
                    let current = selected
                        .as_ref()
                        .and_then(|id| rows.iter().find(|row| &row.id == id));
                    if ui
                        .add_enabled(current.is_some(), egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(row) = current {
                            action = Some((
                                format!("/file/remove\n=.id={}", row.id).into_bytes(),
                                "File removed",
                            ));
                        }
                    }
                    ui.label(
                        RichText::new("/export writes via save dialog")
                            .small()
                            .weak(),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.file_view.search)
                            .hint_text("Search file name/type/size"),
                    );
                    let status = self.file_view.status(rows.len());
                    ui.label(RichText::new(status.label()).small().weak());
                    if let Some(fresh) = self.file_view.freshness() {
                        ui.label(RichText::new(fresh).small().weak());
                    }
                    ui.selectable_value(&mut self.file_tree_mode, false, "Flat");
                    ui.selectable_value(&mut self.file_tree_mode, true, "Tree");
                    if self.file_tree_mode {
                        if ui.button("Expand all").clicked() {
                            self.file_collapsed.clear();
                        }
                        if ui.button("Collapse all").clicked() {
                            self.file_collapsed = self
                                .file_tree
                                .nodes
                                .values()
                                .filter(|node| !node.children.is_empty())
                                .map(|node| node.id.clone())
                                .collect();
                        }
                    }
                });
                ui.separator();

                if self.file_tree_mode && !self.file_records.is_empty() {
                    if self.file_view.loaded && !self.file_view.complete {
                        ui.label(
                            RichText::new(
                                "Partial collection — tree may be incomplete; missing parents may be artifacts",
                            )
                            .small()
                            .weak(),
                        );
                    }
                    if !self.file_tree.orphans.is_empty()
                        || !self.file_tree.cycles.is_empty()
                        || !self.file_tree.duplicates.is_empty()
                    {
                        ui.label(
                            RichText::new(format!(
                                "tree problems: {} orphan(s), {} cycle(s), {} duplicate(s)",
                                self.file_tree.orphans.len(),
                                self.file_tree.cycles.len(),
                                self.file_tree.duplicates.len()
                            ))
                            .small()
                            .weak(),
                        );
                    }
                    let visible_ids = model::visible_file_tree_ids(
                        &self.file_tree,
                        &self.file_collapsed,
                        &self.file_view.search.clone(),
                    );
                    let mut toggles: Vec<String> = Vec::new();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for id in &visible_ids {
                            let Some(node) = self.file_tree.nodes.get(id).cloned() else {
                                continue;
                            };
                            ui.horizontal(|ui| {
                                ui.add_space(node.depth as f32 * 18.0);
                                let is_dir = node.subtype == Some(5);
                                if is_dir && !node.children.is_empty() {
                                    let glyph = if self.file_collapsed.contains(&node.id) {
                                        "\u{25b8}"
                                    } else {
                                        "\u{25be}"
                                    };
                                    if ui.small_button(glyph).clicked() {
                                        toggles.push(node.id.clone());
                                    }
                                } else {
                                    ui.label("\u{00b7}");
                                }
                                let label =
                                    format!("{} ({})", node.name, node.subtype_label);
                                if ui
                                    .selectable_label(
                                        selected.as_deref() == Some(id.as_str()),
                                        label,
                                    )
                                    .clicked()
                                {
                                    selected = Some(id.clone());
                                }
                            });
                        }
                        if !self.file_tree.cycles.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "cycles (not shown in tree): {}",
                                    self.file_tree.cycles.join(", ")
                                ))
                                .small()
                                .weak(),
                            );
                        }
                    });
                    for id in toggles {
                        if !self.file_collapsed.remove(&id) {
                            self.file_collapsed.insert(id);
                        }
                    }
                    if let Some(id) = &selected {
                        self.file_view.selected_id = Some(id.clone());
                        if let Some(record) = self
                            .file_records
                            .iter()
                            .enumerate()
                            .find(|(index, record)| {
                                model::file_tree_record_id(record, *index) == *id
                            })
                            .map(|(_, record)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "File", &record);
                        }
                    }
                } else {
                    let table_rows = if self.file_records.is_empty() {
                        rows.iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (String::from("file-name"), row.name.clone()),
                                    (String::from("type-label"), row.kind.clone()),
                                    (String::from("size"), format_size(&row.size)),
                                    (String::from("last-modified"), row.creation_time.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.file_records);
                        let labels = self
                            .file_records
                            .iter()
                            .map(|record| match record.u64_value("type") {
                                Some(0) => String::from("Text"),
                                Some(1) => String::from("Package"),
                                Some(2) => String::from("Backup"),
                                Some(3) => String::from("Script"),
                                Some(4) => String::from("Support Info"),
                                Some(5) => String::from("Directory"),
                                Some(6) => String::from("SSH Key"),
                                Some(9) => String::from("Store"),
                                Some(other) => other.to_string(),
                                None => record.value("type").unwrap_or_default(),
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "type-label", labels);
                        // Row identity must match tree identity
                        // (File2 `id` field) so selection/inspector
                        // work when FE `.id` is absent.
                        for (row, (index, record)) in typed
                            .iter_mut()
                            .zip(self.file_records.iter().enumerate())
                        {
                            row.id = model::file_tree_record_id(record, index);
                        }
                        typed
                    };
                    if self.file_view.selected_id.is_none() {
                        self.file_view.selected_id = selected.clone();
                    }
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.file_view,
                        &["file-name", "type-label", "size"],
                    );
                    Self::record_table(
                        ui,
                        "file-rows",
                        &[
                            ("file-name", "Name"),
                            ("type-label", "Type"),
                            ("size", "Size"),
                            ("last-modified", "Creation Time"),
                        ],
                        &visible,
                        &mut self.file_view,
                    );
                    if let Some(id) = self.file_view.selected_id.clone() {
                        selected = Some(id);
                    }
                    if let Some(sel) = &selected {
                        if let Some(record) = self
                            .file_records
                            .iter()
                            .enumerate()
                            .find(|(index, record)| {
                                model::file_tree_record_id(record, *index) == *sel
                            })
                            .map(|(_, record)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "File", &record);
                        }
                    }
                }
                self.selected_file = selected;
                if refresh {
                    self.refresh(RefreshKind::Files);
                }
                if export {
                    if let Some(session) = &self.session {
                        backend::export_config(
                            self.runtime.handle(),
                            session.clone(),
                            self.ui_tx.clone(),
                        );
                        self.status = String::from("Exporting RouterOS config...");
                    } else {
                        self.status = String::from("No session — Export needs Layer 3");
                    }
                }
                if let Some((bytes, success)) = action {
                    let mut lines = bytes.split(|byte| *byte == b'\n');
                    let command = lines.next().unwrap_or_default().to_vec();
                    let mut words = vec![command];
                    words.extend(lines.map(Vec::from));
                    self.run_command(words, success, RefreshKind::Files);
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("Files", inner.response.rect, *open);
        }
    }

    fn torch_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut start = false;
        let mut stop = false;

        let window_response = egui::Window::new("Tools -> Torch")
            .id(egui::Id::unique("rustbox-window-torch"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Torch", [420.0, 160.0]))
            .default_size(self.win_size("Torch", [820.0, 380.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Interface");
                    let selected = if self.torch.iface.is_empty() {
                        "all".to_string()
                    } else {
                        self.torch.iface.clone()
                    };
                    egui::ComboBox::from_id_salt("torch-interface")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.torch.iface, "all".to_string(), "all");
                            let names: Vec<String> =
                                self.interfaces.iter().map(|row| row.name.clone()).collect();
                            for name in names {
                                ui.selectable_value(&mut self.torch.iface, name.clone(), &name);
                            }
                        });

                    if self.torch.running {
                        if ui.button("Stop").clicked() {
                            stop = true;
                        }
                        ui.label(RichText::new("streaming…").small().weak());
                    } else if ui.button("Start").clicked() {
                        start = true;
                    }
                    ui.label(RichText::new("Stop sends /cancel").small().weak());
                });
                ui.separator();

                if self.l2_mode {
                    ui.label("Torch needs a Layer 3 RouterOS API session.");
                    return;
                }

                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("torch-rows")
                        .striped(true)
                        .min_col_width(60.0)
                        .show(ui, |ui| {
                            ui.strong("#");
                            ui.strong("Src Address");
                            ui.strong("Dst Address");
                            ui.strong("Protocol");
                            ui.strong("Src Port");
                            ui.strong("Dst Port");
                            ui.strong("Tx");
                            ui.strong("Rx");
                            ui.strong("PPS");
                            ui.end_row();

                            for (index, row) in self.torch.rows.iter().rev().enumerate() {
                                ui.label((self.torch.rows.len() - index).to_string());
                                ui.label(&row.src_address);
                                ui.label(&row.dst_address);
                                ui.label(&row.protocol);
                                ui.label(&row.src_port);
                                ui.label(&row.dst_port);
                                ui.label(format_rate(row.tx_bps));
                                ui.label(format_rate(row.rx_bps));
                                ui.label(&row.packets_per_sec);
                                ui.end_row();
                            }
                        });
                });
            });

        if let Some(inner) = window_response {
            self.track_geometry("Torch", inner.response.rect, *open);
        }
        if start {
            self.start_torch();
        }
        if stop {
            self.stop_torch();
            self.torch.running = false;
        }
    }

    fn ping_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut start = false;
        let mut stop = false;

        let window_response = egui::Window::new("Tools -> Ping & Traceroute")
            .id(egui::Id::unique("rustbox-window-ping"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Ping & Traceroute", [460.0, 200.0]))
            .default_size(self.win_size("Ping & Traceroute", [760.0, 380.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.selectable_label(!self.ping.show_trace, "Ping").clicked() {
                        self.ping.show_trace = false;
                    }
                    if ui
                        .selectable_label(self.ping.show_trace, "Traceroute")
                        .clicked()
                    {
                        self.ping.show_trace = true;
                    }
                });
                ui.separator();

                ui.horizontal(|ui| {
                    ui.label("Target");
                    ui.add(
                        TextEdit::singleline(&mut self.ping.target)
                            .desired_width(160.0)
                            .hint_text("8.8.8.8 or host name"),
                    );
                    if !self.ping.show_trace {
                        ui.label("Count");
                        ui.add(TextEdit::singleline(&mut self.ping.count).desired_width(40.0));
                        ui.label("Size");
                        ui.add(TextEdit::singleline(&mut self.ping.size).desired_width(40.0));
                    }
                    if self.ping.running {
                        if ui.button("Stop").clicked() {
                            stop = true;
                        }
                    } else if ui.button("Start").clicked() {
                        start = true;
                    }
                });

                if self.ping.show_trace {
                    let replies = self.ping.trace_rows.len();
                    ui.label(format!("hops: {replies}"));
                } else {
                    let sent: u32 = self.ping.count.trim().parse().unwrap_or(10);
                    let received = self.ping.rows.iter().filter(|row| !row.timeout).count() as u32;
                    let loss = if sent == 0 {
                        0.0
                    } else {
                        (sent.saturating_sub(received) as f64 / sent as f64) * 100.0
                    };
                    ui.label(format!(
                        "sent: {sent}, received: {received}, loss: {loss:.0}%"
                    ));
                }
                ui.separator();

                if self.l2_mode {
                    ui.label("Diagnostics need a Layer 3 RouterOS API session.");
                    return;
                }

                if self.ping.show_trace {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("trace-rows")
                            .striped(true)
                            .min_col_width(70.0)
                            .show(ui, |ui| {
                                ui.strong("Hop");
                                ui.strong("Address");
                                ui.strong("Host");
                                ui.strong("Time");
                                ui.strong("TTL");
                                ui.strong("Loss");
                                ui.end_row();

                                for row in &self.ping.trace_rows {
                                    ui.label(&row.hop);
                                    ui.label(&row.address);
                                    ui.label(&row.host);
                                    ui.label(&row.time);
                                    ui.label(&row.ttl);
                                    ui.label(&row.loss);
                                    ui.end_row();
                                }
                            });
                    });
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("ping-rows")
                            .striped(true)
                            .min_col_width(60.0)
                            .show(ui, |ui| {
                                ui.strong("Seq");
                                ui.strong("Host");
                                ui.strong("Size");
                                ui.strong("TTL");
                                ui.strong("Time");
                                ui.strong("Status");
                                ui.end_row();

                                for row in &self.ping.rows {
                                    ui.label(&row.seq);
                                    ui.label(&row.host);
                                    ui.label(&row.size);
                                    ui.label(&row.ttl);
                                    ui.label(&row.time);
                                    ui.label(row.status());
                                    ui.end_row();
                                }
                            });
                    });
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("Ping & Traceroute", inner.response.rect, *open);
        }
        if start {
            self.start_ping();
        }
        if stop {
            self.stop_ping();
            self.ping.running = false;
        }
    }

    fn queues_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        egui::Window::new("Queues")
            .id(egui::Id::unique("rustbox-window-queues"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Queues", [500.0, 240.0]))
            .default_size(self.win_size("Queues", [780.0, 340.0]))
            .resizable(true)
            .show(ctx, |ui| {
                let rows = self.queue_rows.clone();
                let mut selected = self.selected_queue.clone();
                if self.queue_view.loaded {
                    if let Some(id) = &self.queue_view.selected_id {
                        selected = Some(id.clone());
                    }
                }
                let mut refresh = false;
                let mut action: Option<(Vec<u8>, &'static str)> = None;
                let mut submit_add = false;
                let mut cancel_add = false;

                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    if ui.button("Add").clicked() {
                        self.queue_form.open = !self.queue_form.open;
                    }
                    let current = selected
                        .as_ref()
                        .and_then(|id| rows.iter().find(|row| &row.id == id));
                    let enabled = current.is_some();
                    let disabled = current.map(|row| row.disabled).unwrap_or(false);
                    // Typed disabled state comes from the FE0008
                    // inactive flag (controlled lab differential,
                    // M21). The toggle is enabled only when the
                    // selected typed record actually carries it;
                    // unknown state stays guarded, never synthetic.
                    let typed_disabled_known = if self.queue_view.loaded {
                        match &selected {
                            Some(id) => {
                                let candidate_rows = model::table_rows(&self.queue_records);
                                self.queue_records
                                    .iter()
                                    .zip(candidate_rows.iter())
                                    .find(|(_, row)| &row.id == id)
                                    .is_some_and(|(record, _)| {
                                        model::queue_disabled_state(record).is_some()
                                    })
                            }
                            None => false,
                        }
                    } else {
                        true
                    };
                    let toggle_enabled = enabled && typed_disabled_known;
                    let toggle_response = ui
                        .add_enabled(
                            toggle_enabled,
                            egui::Button::new(if disabled { "Enable" } else { "Disable" }),
                        )
                        .on_disabled_hover_text(
                            "disabled state unknown for this record (FE0008 flag absent)",
                        );
                    if toggle_response.clicked() {
                        if let Some(row) = current {
                            let command = if row.disabled {
                                "/queue/simple/enable"
                            } else {
                                "/queue/simple/disable"
                            };
                            action = Some((
                                format!("{command}\n=.id={}", row.id).into_bytes(),
                                if row.disabled {
                                    "Queue enabled"
                                } else {
                                    "Queue disabled"
                                },
                            ));
                        }
                    }
                    if ui
                        .add_enabled(enabled, egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(row) = current {
                            action = Some((
                                format!("/queue/simple/remove\n=.id={}", row.id).into_bytes(),
                                "Queue removed",
                            ));
                        }
                    }
                    ui.label(RichText::new("1s live rates").small().weak());
                    if self.queue_view.loaded {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.queue_view.search)
                                .hint_text("Search name/target"),
                        );
                        let status = self.queue_view.status(self.queue_records.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.queue_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });

                if self.queue_form.open {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.add(
                            TextEdit::singleline(&mut self.queue_form.name).desired_width(100.0),
                        );
                        ui.label("Target");
                        ui.add(
                            TextEdit::singleline(&mut self.queue_form.target)
                                .desired_width(130.0)
                                .hint_text("192.168.88.0/24"),
                        );
                        ui.label("Up");
                        ui.add(
                            TextEdit::singleline(&mut self.queue_form.max_up)
                                .desired_width(60.0)
                                .hint_text("10M"),
                        );
                        ui.label("Down");
                        ui.add(
                            TextEdit::singleline(&mut self.queue_form.max_down)
                                .desired_width(60.0)
                                .hint_text("20M"),
                        );
                        if ui.button("Add Queue").clicked() {
                            submit_add = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_add = true;
                        }
                    });
                }

                ui.separator();
                if self.l2_mode {
                    ui.label("Simple Queues need a Layer 3 RouterOS API session.");
                    return;
                }

                if self.queue_view.loaded {
                    let all_queue_rows = model::table_rows(&self.queue_records);
                    let visible = model::visible_table_rows(
                        &all_queue_rows,
                        &self.queue_view,
                        &["name", "target"],
                    );
                    Self::record_table(
                        ui,
                        "queue-rows",
                        &[
                            ("name", "Name"),
                            ("target", "Target"),
                            ("upload-max-limit", "Up Limit"),
                            ("download-max-limit", "Down Limit"),
                            ("upload-avg-rate", "Rate Up"),
                            ("download-avg-rate", "Rate Down"),
                            ("total-bytes", "Bytes"),
                            ("disabled", "Disabled"),
                        ],
                        &visible,
                        &mut self.queue_view,
                    );
                    selected = self.queue_view.selected_id.clone().or(selected);
                    if let Some(id) = &selected {
                        if let Some(record) = self
                            .queue_records
                            .iter()
                            .zip(all_queue_rows.iter())
                            .find(|(_, row)| &row.id == id)
                            .map(|(record, _)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Simple Queue", &record);
                        }
                    }
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("queue-rows-legacy")
                            .striped(true)
                            .min_col_width(70.0)
                            .show(ui, |ui| {
                                ui.strong("X");
                                ui.strong("Name");
                                ui.strong("Target");
                                ui.strong("Max Limit");
                                ui.strong("Rate Up");
                                ui.strong("Rate Down");
                                ui.strong("Bytes");
                                ui.end_row();

                                for row in &rows {
                                    let flag = if row.disabled { "X" } else { "" };
                                    let response = ui.selectable_label(
                                        selected.as_deref() == Some(&row.id),
                                        flag,
                                    );
                                    if response.clicked() {
                                        selected = Some(row.id.clone());
                                    }
                                    ui.label(&row.name);
                                    ui.label(&row.target);
                                    ui.label(&row.max_limit);
                                    ui.label(&row.rate_up);
                                    ui.label(&row.rate_down);
                                    ui.label(format_size(&row.bytes));
                                    ui.end_row();
                                }
                            });
                    });
                }

                self.selected_queue = selected;
                if refresh {
                    self.refresh(RefreshKind::Queues);
                }
                if let Some((bytes, success)) = action {
                    let mut lines = bytes.split(|byte| *byte == b'\n');
                    let command = lines.next().unwrap_or_default().to_vec();
                    let mut words = vec![command];
                    words.extend(lines.map(Vec::from));
                    self.run_command(words, success, RefreshKind::Queues);
                }
                if cancel_add {
                    self.queue_form.open = false;
                }
                if submit_add {
                    if self.queue_form.name.trim().is_empty()
                        || self.queue_form.target.trim().is_empty()
                    {
                        self.status = String::from("Name and target are required");
                    } else {
                        let up = if self.queue_form.max_up.trim().is_empty() {
                            "0"
                        } else {
                            self.queue_form.max_up.trim()
                        };
                        let down = if self.queue_form.max_down.trim().is_empty() {
                            "0"
                        } else {
                            self.queue_form.max_down.trim()
                        };
                        let words = vec![
                            b"/queue/simple/add".to_vec(),
                            format!("=name={}", self.queue_form.name.trim()).into_bytes(),
                            format!("=target={}", self.queue_form.target.trim()).into_bytes(),
                            format!("=max-limit={up}/{down}").into_bytes(),
                        ];
                        self.queue_form.open = false;
                        self.queue_form.name.clear();
                        self.queue_form.target.clear();
                        self.queue_form.max_up.clear();
                        self.queue_form.max_down.clear();
                        self.run_command(words, "Queue added", RefreshKind::Queues);
                    }
                }
            });
    }

    fn wireguard_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut action: Option<(Vec<u8>, &'static str)> = None;
        let mut submit_interface = false;
        let mut submit_peer = false;

        let window_response = egui::Window::new("WireGuard")
            .id(egui::Id::unique("rustbox-window-wireguard"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("WireGuard", [380.0, 180.0]))
            .default_size(self.win_size("WireGuard", [860.0, 380.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.wireguard_show_peers, false, "Interfaces");
                    ui.selectable_value(&mut self.wireguard_show_peers, true, "Peers");
                });
                ui.separator();

                if self.l2_mode {
                    ui.label("WireGuard needs a Layer 3 RouterOS API session.");
                    return;
                }

                if self.wireguard_show_peers {
                    let rows = self.wireguard_peers.clone();
                    let mut selected = self.selected_wg_peer.clone();
                    if self.wg_peer_view.loaded {
                        if let Some(id) = &self.wg_peer_view.selected_id {
                            selected = Some(id.clone());
                        }
                    }

                    ui.horizontal(|ui| {
                        if ui.button("Add Peer").clicked() {
                            self.wg_form.peer_open = !self.wg_form.peer_open;
                        }
                        if ui
                            .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                            .clicked()
                        {
                            if let Some(id) = &selected {
                                action = Some((
                                    format!("/interface/wireguard/peers/remove\n=.id={id}")
                                        .into_bytes(),
                                    "WireGuard peer removed",
                                ));
                            }
                        }
                    });

                    if self.wg_form.peer_open {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Interface");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.peer_interface)
                                    .desired_width(90.0),
                            );
                            ui.label("Public Key");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.peer_public_key)
                                    .desired_width(180.0),
                            );
                            ui.label("Allowed");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.peer_allowed)
                                    .desired_width(130.0),
                            );
                            ui.label("Endpoint");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.peer_endpoint)
                                    .desired_width(130.0),
                            );
                            if ui.button("Add").clicked() {
                                submit_peer = true;
                            }
                        });
                    }

                    ui.separator();
                    if self.wg_peer_view.loaded {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.wg_peer_view.search)
                                    .hint_text("Search interface/key/endpoint"),
                            );
                            let status = self.wg_peer_view.status(self.wg_peer_records.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.wg_peer_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let all_peer_rows = model::table_rows(&self.wg_peer_records);
                        let visible = model::visible_table_rows(
                            &all_peer_rows,
                            &self.wg_peer_view,
                            &["interface", "public-key", "current-endpoint-address"],
                        );
                        Self::record_table(
                            ui,
                            "wg-peer-rows",
                            &[
                                ("interface", "Interface"),
                                ("public-key", "Public Key"),
                                ("current-endpoint-address", "Endpoint"),
                                ("allowed-address", "Allowed Address"),
                                ("last-handshake", "Last Handshake"),
                                ("rx", "Rx"),
                                ("tx", "Tx"),
                            ],
                            &visible,
                            &mut self.wg_peer_view,
                        );
                        selected = self.wg_peer_view.selected_id.clone().or(selected);
                        if let Some(id) = &selected {
                            if let Some(record) = self
                                .wg_peer_records
                                .iter()
                                .zip(all_peer_rows.iter())
                                .find(|(_, row)| &row.id == id)
                                .map(|(record, _)| record.clone())
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "WireGuard Peer", &record);
                            }
                        }
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            egui::Grid::new("wireguard-peer-rows")
                                .striped(true)
                                .min_col_width(60.0)
                                .show(ui, |ui| {
                                    ui.strong("X");
                                    ui.strong("Interface");
                                    ui.strong("Public Key");
                                    ui.strong("Endpoint");
                                    ui.strong("Allowed Address");
                                    ui.strong("Last Handshake");
                                    ui.strong("Rx");
                                    ui.strong("Tx");
                                    ui.end_row();

                                    for row in &rows {
                                        let flag = if row.disabled { "X" } else { "" };
                                        let response = ui.selectable_label(
                                            selected.as_deref() == Some(&row.id),
                                            flag,
                                        );
                                        if response.clicked() {
                                            selected = Some(row.id.clone());
                                        }
                                        ui.label(&row.interface);
                                        ui.label(&row.public_key);
                                        ui.label(&row.endpoint_address);
                                        ui.label(&row.allowed_address);
                                        ui.label(&row.last_handshake);
                                        ui.label(&row.rx);
                                        ui.label(&row.tx);
                                        ui.end_row();
                                    }
                                });
                        });
                    }
                    self.selected_wg_peer = selected;
                } else {
                    let rows = self.wireguard_ifaces.clone();
                    let mut selected = self.selected_wg_iface.clone();
                    if self.wg_iface_view.loaded {
                        if let Some(id) = &self.wg_iface_view.selected_id {
                            selected = Some(id.clone());
                        }
                    }

                    ui.horizontal(|ui| {
                        if ui.button("Add Interface").clicked() {
                            self.wg_form.interface_open = !self.wg_form.interface_open;
                        }
                        let current = selected
                            .as_ref()
                            .and_then(|id| rows.iter().find(|row| &row.id == id));
                        let enabled = current.is_some();
                        let disabled = current.map(|row| row.disabled).unwrap_or(false);
                        if ui
                            .add_enabled(
                                enabled,
                                egui::Button::new(if disabled { "Enable" } else { "Disable" }),
                            )
                            .clicked()
                        {
                            if let Some(row) = current {
                                let command = if row.disabled {
                                    "/interface/wireguard/enable"
                                } else {
                                    "/interface/wireguard/disable"
                                };
                                action = Some((
                                    format!("{command}\n=.id={}", row.id).into_bytes(),
                                    if row.disabled {
                                        "WireGuard enabled"
                                    } else {
                                        "WireGuard disabled"
                                    },
                                ));
                            }
                        }
                        if ui
                            .add_enabled(enabled, egui::Button::new("Remove"))
                            .clicked()
                        {
                            if let Some(row) = current {
                                action = Some((
                                    format!("/interface/wireguard/remove\n=.id={}", row.id)
                                        .into_bytes(),
                                    "WireGuard interface removed",
                                ));
                            }
                        }
                    });

                    if self.wg_form.interface_open {
                        ui.horizontal(|ui| {
                            ui.label("Name");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.interface_name)
                                    .desired_width(100.0),
                            );
                            ui.label("Listen Port");
                            ui.add(
                                TextEdit::singleline(&mut self.wg_form.interface_listen)
                                    .desired_width(70.0),
                            );
                            if ui.button("Add").clicked() {
                                submit_interface = true;
                            }
                        });
                    }

                    ui.separator();
                    if self.wg_iface_view.loaded {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.wg_iface_view.search)
                                    .hint_text("Search name/key"),
                            );
                            let status = self.wg_iface_view.status(self.wg_iface_records.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.wg_iface_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let all_iface_rows = model::table_rows(&self.wg_iface_records);
                        let visible = model::visible_table_rows(
                            &all_iface_rows,
                            &self.wg_iface_view,
                            &["name", "public-key"],
                        );
                        Self::record_table(
                            ui,
                            "wg-interface-rows",
                            &[
                                ("name", "Name"),
                                ("public-key", "Public Key"),
                                ("listen-port", "Listen Port"),
                                ("mtu", "MTU"),
                                ("disabled", "Disabled"),
                            ],
                            &visible,
                            &mut self.wg_iface_view,
                        );
                        selected = self.wg_iface_view.selected_id.clone().or(selected);
                        if let Some(id) = &selected {
                            if let Some(record) = self
                                .wg_iface_records
                                .iter()
                                .zip(all_iface_rows.iter())
                                .find(|(_, row)| &row.id == id)
                                .map(|(record, _)| record.clone())
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "WireGuard Interface", &record);
                            }
                        }
                    } else {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            egui::Grid::new("wireguard-interface-rows")
                                .striped(true)
                                .min_col_width(70.0)
                                .show(ui, |ui| {
                                    ui.strong("X");
                                    ui.strong("Name");
                                    ui.strong("Public Key");
                                    ui.strong("Listen Port");
                                    ui.strong("MTU");
                                    ui.end_row();

                                    for row in &rows {
                                        let flag = if row.disabled { "X" } else { "" };
                                        let response = ui.selectable_label(
                                            selected.as_deref() == Some(&row.id),
                                            flag,
                                        );
                                        if response.clicked() {
                                            selected = Some(row.id.clone());
                                        }
                                        ui.label(&row.name);
                                        ui.label(&row.public_key);
                                        ui.label(&row.listen_port);
                                        ui.label(&row.mtu);
                                        ui.end_row();
                                    }
                                });
                        });
                    }
                    self.selected_wg_iface = selected;
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("WireGuard", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Wireguard);
        }
        if let Some((bytes, success)) = action {
            self.run_command(words_from_lines(&bytes), success, RefreshKind::Wireguard);
        }
        if submit_interface {
            if self.wg_form.interface_name.trim().is_empty() {
                self.status = String::from("Interface name is required");
            } else {
                let mut words = vec![
                    b"/interface/wireguard/add".to_vec(),
                    format!("=name={}", self.wg_form.interface_name.trim()).into_bytes(),
                ];
                if !self.wg_form.interface_listen.trim().is_empty() {
                    words.push(
                        format!("=listen-port={}", self.wg_form.interface_listen.trim())
                            .into_bytes(),
                    );
                }
                self.wg_form.interface_open = false;
                self.run_command(words, "WireGuard interface added", RefreshKind::Wireguard);
            }
        }
        if submit_peer {
            if self.wg_form.peer_interface.trim().is_empty()
                || self.wg_form.peer_public_key.trim().is_empty()
            {
                self.status = String::from("Interface and public key are required");
            } else {
                let mut words = vec![
                    b"/interface/wireguard/peers/add".to_vec(),
                    format!("=interface={}", self.wg_form.peer_interface.trim()).into_bytes(),
                    format!("=public-key={}", self.wg_form.peer_public_key.trim()).into_bytes(),
                ];
                if !self.wg_form.peer_allowed.trim().is_empty() {
                    words.push(
                        format!("=allowed-address={}", self.wg_form.peer_allowed.trim())
                            .into_bytes(),
                    );
                }
                if !self.wg_form.peer_endpoint.trim().is_empty() {
                    words.push(
                        format!("=endpoint-address={}", self.wg_form.peer_endpoint.trim())
                            .into_bytes(),
                    );
                }
                self.wg_form.peer_open = false;
                self.run_command(words, "WireGuard peer added", RefreshKind::Wireguard);
            }
        }
    }

    fn arp_dns_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut action: Option<(Vec<u8>, &'static str)> = None;
        let mut flush_dns = false;
        let mut submit_dns = false;

        let window_response = egui::Window::new("ARP / DNS")
            .id(egui::Id::unique("rustbox-window-arp-dns"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("ARP / DNS", [400.0, 190.0]))
            .default_size(self.win_size("ARP / DNS", [840.0, 360.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.arp_dns_show_dns, false, "ARP");
                    ui.selectable_value(&mut self.arp_dns_show_dns, true, "DNS Static");
                    if self.arp_dns_show_dns {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.dns_view.search)
                                .hint_text("Search name/address/comment"),
                        );
                        let status = self.dns_view.status(self.dns_rows.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.dns_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    } else {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.arp_view.search)
                                .hint_text("Search address/MAC/interface"),
                        );
                        let status = self.arp_view.status(self.arp_rows.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.arp_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                ui.separator();

                if self.l2_mode {
                    ui.label("ARP/DNS needs a Layer 3 RouterOS API session.");
                    return;
                }

                if self.arp_dns_show_dns {
                    let rows = self.dns_rows.clone();
                    let mut selected = self.selected_dns.clone();

                    ui.horizontal(|ui| {
                        if ui.button("Add").clicked() {
                            self.dns_form.open = !self.dns_form.open;
                        }
                        if ui
                            .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                            .clicked()
                        {
                            if let Some(id) = &selected {
                                action = Some((
                                    format!("/ip/dns/static/remove\n=.id={id}").into_bytes(),
                                    "DNS entry removed",
                                ));
                            }
                        }
                        if ui.button("Flush DNS Cache").clicked() {
                            flush_dns = true;
                        }
                    });

                    if self.dns_form.open {
                        ui.horizontal(|ui| {
                            ui.label("Name");
                            ui.add(
                                TextEdit::singleline(&mut self.dns_form.name).desired_width(140.0),
                            );
                            ui.label("Address");
                            ui.add(
                                TextEdit::singleline(&mut self.dns_form.address)
                                    .desired_width(120.0),
                            );
                            ui.label("TTL");
                            ui.add(
                                TextEdit::singleline(&mut self.dns_form.ttl).desired_width(60.0),
                            );
                            if ui.button("Add Entry").clicked() {
                                submit_dns = true;
                            }
                        });
                    }

                    ui.separator();
                    let table_rows = if self.dns_records.is_empty() {
                        rows.iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (
                                        String::from("disabled"),
                                        if row.disabled {
                                            String::from("X")
                                        } else {
                                            String::new()
                                        },
                                    ),
                                    (String::from("name"), row.name.clone()),
                                    (String::from("address"), row.address.clone()),
                                    (String::from("ttl"), row.ttl.clone()),
                                    (String::from("comment"), row.comment.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.dns_records);
                        let disabled = self
                            .dns_records
                            .iter()
                            .map(|record| {
                                if record.bool_value("disabled") == Some(true) {
                                    "X"
                                } else {
                                    ""
                                }
                                .to_string()
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "disabled", disabled);
                        typed
                    };
                    if self.dns_view.selected_id.is_none() {
                        self.dns_view.selected_id = selected.clone();
                    }
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.dns_view,
                        &["name", "address", "comment"],
                    );
                    Self::record_table(
                        ui,
                        "dns-static-rows",
                        &[
                            ("disabled", "X"),
                            ("name", "Name"),
                            ("address", "Address"),
                            ("ttl", "TTL"),
                            ("comment", "Comment"),
                        ],
                        &visible,
                        &mut self.dns_view,
                    );
                    if let Some(id) = self.dns_view.selected_id.clone() {
                        selected = Some(id);
                    }
                    if let Some(sel) = &selected {
                        if let Some(record) = self
                            .dns_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "DNS Static", &record);
                        }
                    }
                    self.selected_dns = selected;
                } else {
                    let rows = self.arp_rows.clone();
                    let mut selected = self.selected_arp.clone();

                    ui.horizontal(|ui| {
                        let current = selected
                            .as_ref()
                            .and_then(|id| rows.iter().find(|row| &row.id == id));
                        if ui
                            .add_enabled(current.is_some(), egui::Button::new("Make Static"))
                            .clicked()
                        {
                            if let Some(row) = current {
                                action = Some((
                                    format!("/ip/arp/make-static\n=.id={}", row.id).into_bytes(),
                                    "ARP entry made static",
                                ));
                            }
                        }
                        if ui
                            .add_enabled(current.is_some(), egui::Button::new("Remove"))
                            .clicked()
                        {
                            if let Some(row) = current {
                                action = Some((
                                    format!("/ip/arp/remove\n=.id={}", row.id).into_bytes(),
                                    "ARP entry removed",
                                ));
                            }
                        }
                    });

                    ui.separator();
                    let table_rows = if self.arp_records.is_empty() {
                        rows.iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (String::from("flags"), row.flags()),
                                    (String::from("address"), row.address.clone()),
                                    (String::from("mac-address"), row.mac_address.clone()),
                                    (String::from("interface"), row.interface.clone()),
                                    (String::from("comment"), row.comment.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.arp_records);
                        let flags = self
                            .arp_records
                            .iter()
                            .map(|record| {
                                Self::typed_flags(
                                    record,
                                    &[("dynamic", 'D'), ("invalid", 'I'), ("complete", 'C')],
                                )
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "flags", flags);
                        typed
                    };
                    if self.arp_view.selected_id.is_none() {
                        self.arp_view.selected_id = selected.clone();
                    }
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.arp_view,
                        &["address", "mac-address", "interface", "comment"],
                    );
                    Self::record_table(
                        ui,
                        "arp-rows",
                        &[
                            ("flags", "Flags"),
                            ("address", "Address"),
                            ("mac-address", "MAC Address"),
                            ("interface", "Interface"),
                            ("comment", "Comment"),
                        ],
                        &visible,
                        &mut self.arp_view,
                    );
                    if let Some(id) = self.arp_view.selected_id.clone() {
                        selected = Some(id);
                    }
                    if let Some(sel) = &selected {
                        if let Some(record) = self
                            .arp_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "ARP Entry", &record);
                        }
                    }
                    self.selected_arp = selected;
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("ARP / DNS", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::ArpDns);
        }
        if let Some((bytes, success)) = action {
            self.run_command(words_from_lines(&bytes), success, RefreshKind::ArpDns);
        }
        if flush_dns {
            self.run_command(
                vec![b"/ip/dns/cache/flush".to_vec()],
                "DNS cache flushed",
                RefreshKind::ArpDns,
            );
        }
        if submit_dns {
            if self.dns_form.name.trim().is_empty() || self.dns_form.address.trim().is_empty() {
                self.status = String::from("DNS name and address are required");
            } else {
                let mut words = vec![
                    b"/ip/dns/static/add".to_vec(),
                    format!("=name={}", self.dns_form.name.trim()).into_bytes(),
                    format!("=address={}", self.dns_form.address.trim()).into_bytes(),
                ];
                if !self.dns_form.ttl.trim().is_empty() {
                    words.push(format!("=ttl={}", self.dns_form.ttl.trim()).into_bytes());
                }
                self.dns_form.open = false;
                self.run_command(words, "DNS entry added", RefreshKind::ArpDns);
            }
        }
    }

    fn backup_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut save_backup = false;
        let mut load_backup = false;
        let mut remove_file: Option<String> = None;

        let window_response = egui::Window::new("Backup & Updates")
            .id(egui::Id::unique("rustbox-window-backup"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Backup & Updates", [440.0, 210.0]))
            .default_size(self.win_size("Backup & Updates", [860.0, 420.0]))
            .resizable(true)
            .show(ctx, |ui| {
                let rows = self.backup_rows.clone();
                let mut selected = self.selected_backup.clone();
                if self.backup_view.loaded {
                    if let Some(id) = &self.backup_view.selected_id {
                        selected = Some(id.clone());
                    }
                }

                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.label("Name");
                    ui.add(TextEdit::singleline(&mut self.backup_name).desired_width(130.0));
                    ui.label("Password");
                    ui.add(
                        TextEdit::singleline(&mut *self.backup_password)
                            .password(true)
                            .desired_width(110.0),
                    );
                    if ui.button("Save Backup").clicked() {
                        save_backup = true;
                    }
                    if ui
                        .add_enabled(selected.is_some(), egui::Button::new("Load Backup"))
                        .clicked()
                    {
                        load_backup = true;
                    }
                    if ui
                        .add_enabled(selected.is_some(), egui::Button::new("Remove"))
                        .clicked()
                    {
                        remove_file = selected.clone();
                    }
                });
                ui.separator();

                if self.l2_mode {
                    ui.label("Backup & Packages need a Layer 3 RouterOS API session.");
                    return;
                }

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Backup files").strong());
                    if self.backup_view.loaded {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.backup_view.search)
                                .hint_text("Search name"),
                        );
                        let status = self.backup_view.status(self.backup_records.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.backup_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                if self.backup_view.loaded {
                    let all_backup_rows = model::table_rows(&self.backup_records);
                    let visible = model::visible_table_rows(
                        &all_backup_rows,
                        &self.backup_view,
                        &["file-name"],
                    );
                    Self::record_table(
                        ui,
                        "backup-file-rows",
                        &[
                            ("file-name", "Name"),
                            ("size", "Size"),
                            ("last-modified", "Creation Time"),
                        ],
                        &visible,
                        &mut self.backup_view,
                    );
                    selected = self.backup_view.selected_id.clone().or(selected);
                    if let Some(id) = &selected {
                        if let Some(record) = self
                            .backup_records
                            .iter()
                            .zip(all_backup_rows.iter())
                            .find(|(_, row)| &row.id == id)
                            .map(|(record, _)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Backup File", &record);
                        }
                    }
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("backup-files-scroll")
                        .max_height(140.0)
                        .show(ui, |ui| {
                            egui::Grid::new("backup-file-rows-legacy")
                                .striped(true)
                                .min_col_width(80.0)
                                .show(ui, |ui| {
                                    ui.strong("Name");
                                    ui.strong("Size");
                                    ui.strong("Creation Time");
                                    ui.end_row();

                                    for row in &rows {
                                        let response = ui.selectable_label(
                                            selected.as_deref() == Some(&row.id),
                                            &row.name,
                                        );
                                        if response.clicked() {
                                            selected = Some(row.id.clone());
                                        }
                                        ui.label(format_size(&row.size));
                                        ui.label(&row.creation_time);
                                        ui.end_row();
                                    }
                                });
                        });
                }

                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Packages").strong());
                    if self.package_view.loaded {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.package_view.search)
                                .hint_text("Search name/version"),
                        );
                        let status = self.package_view.status(self.package_records.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.package_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                if self.package_view.loaded {
                    let all_package_rows = model::table_rows(&self.package_records);
                    let visible = model::visible_table_rows(
                        &all_package_rows,
                        &self.package_view,
                        &["name", "version"],
                    );
                    // No `disabled` column: the [24,23] schema has
                    // no such field; absent must not render as false.
                    Self::record_table(
                        ui,
                        "package-rows",
                        &[
                            ("name", "Name"),
                            ("version", "Version"),
                            ("build-time", "Build Time"),
                        ],
                        &visible,
                        &mut self.package_view,
                    );
                    if let Some(id) = self.package_view.selected_id.clone() {
                        if let Some(record) = self
                            .package_records
                            .iter()
                            .zip(all_package_rows.iter())
                            .find(|(_, row)| row.id == id)
                            .map(|(record, _)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Package", &record);
                        }
                    }
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("package-scroll")
                        .max_height(120.0)
                        .show(ui, |ui| {
                            egui::Grid::new("package-rows-legacy")
                                .striped(true)
                                .min_col_width(80.0)
                                .show(ui, |ui| {
                                    ui.strong("Name");
                                    ui.strong("Version");
                                    ui.strong("Build Time");
                                    ui.end_row();

                                    for row in &self.packages {
                                        ui.label(&row.name);
                                        ui.label(&row.version);
                                        ui.label(&row.build_time);
                                        ui.end_row();
                                    }
                                });
                        });
                }

                ui.separator();
                ui.label(RichText::new("RouterBOARD firmware").strong());
                ui.horizontal(|ui| {
                    ui.label(format!("Model: {}", empty_dash(&self.routerboard.model)));
                    ui.separator();
                    ui.label(format!(
                        "Current: {}",
                        empty_dash(&self.routerboard.current_firmware)
                    ));
                    ui.separator();
                    ui.label(format!(
                        "Upgrade: {}",
                        empty_dash(&self.routerboard.upgrade_firmware)
                    ));
                    if self.routerboard.firmware_upgrade_available() {
                        ui.colored_label(
                            egui::Color32::from_rgb(255, 170, 0),
                            "upgrade pending reboot",
                        );
                    }
                });

                self.selected_backup = selected;
            });

        if let Some(inner) = window_response {
            self.track_geometry("Backup & Updates", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Backup);
        }
        if save_backup {
            let mut words = vec![b"/system/backup/save".to_vec()];
            if !self.backup_name.trim().is_empty() {
                words.push(format!("=name={}", self.backup_name.trim()).into_bytes());
            }
            if !self.backup_password.is_empty() {
                words.push(format!("=password={}", self.backup_password.as_str()).into_bytes());
            }
            self.run_command(words, "Backup saved", RefreshKind::Backup);
        }
        if load_backup {
            if let Some(id) = &self.selected_backup {
                if let Some(row) = self.backup_rows.iter().find(|row| &row.id == id) {
                    let mut args = vec![format!("=name={}", row.name).into_bytes()];
                    if !self.backup_password.is_empty() {
                        args.push(
                            format!("=password={}", self.backup_password.as_str()).into_bytes(),
                        );
                    }
                    self.pending_confirm = Some(PendingAction {
                        label: format!("Restore backup {} and reboot?", row.name),
                        command: "/system/backup/load",
                        args,
                        success: "Backup load sent",
                        refresh: Some(RefreshKind::Backup),
                    });
                }
            }
        }
        if let Some(id) = remove_file {
            self.run_command(
                vec![b"/file/remove".to_vec(), format!("=.id={id}").into_bytes()],
                "Backup file removed",
                RefreshKind::Backup,
            );
        }
    }

    fn ipv6_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut action: Option<(Vec<u8>, &'static str)> = None;
        let mut submit = false;

        let window_response = egui::Window::new("IPv6")
            .id(egui::Id::unique("rustbox-window-ipv6"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("IPv6", [420.0, 170.0]))
            .default_size(self.win_size("IPv6", [860.0, 380.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.ipv6.tab, 0, "Addresses");
                    ui.selectable_value(&mut self.ipv6.tab, 1, "Routes");
                    ui.selectable_value(&mut self.ipv6.tab, 2, "Neighbors");
                });
                ui.separator();
                for diagnostic in &self.ipv6.diagnostics {
                    ui.label(RichText::new(diagnostic.clone()).small().weak());
                }

                if self.l2_mode {
                    ui.label("IPv6 needs a Layer 3 RouterOS API session.");
                    return;
                }

                let base = match self.ipv6.tab {
                    0 => "/ipv6/address",
                    1 => "/ipv6/route",
                    _ => "/ipv6/neighbor",
                };

                ui.horizontal(|ui| {
                    if self.ipv6.tab != 2 {
                        if ui.button("Add").clicked() {
                            self.ipv6.form_open = !self.ipv6.form_open;
                        }
                        if ui
                            .add_enabled(
                                self.ipv6.selected.is_some(),
                                egui::Button::new("Enable/Disable"),
                            )
                            .clicked()
                        {
                            if let Some(id) = &self.ipv6.selected {
                                action = Some((
                                    format!("{base}/toggle\n=.id={id}").into_bytes(),
                                    "IPv6 entry toggled",
                                ));
                            }
                        }
                    }
                    if ui
                        .add_enabled(self.ipv6.selected.is_some(), egui::Button::new("Remove"))
                        .clicked()
                    {
                        if let Some(id) = &self.ipv6.selected {
                            action = Some((
                                format!("{base}/remove\n=.id={id}").into_bytes(),
                                "IPv6 entry removed",
                            ));
                        }
                    }
                    match self.ipv6.tab {
                        0 => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.ipv6.address_view.search)
                                    .hint_text("Search address/interface/comment"),
                            );
                            let status = self.ipv6.address_view.status(self.ipv6.addresses.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.ipv6.address_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        }
                        1 => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.ipv6.route_view.search)
                                    .hint_text("Search dst/gateway/distance"),
                            );
                            let status = self.ipv6.route_view.status(self.ipv6.routes.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.ipv6.route_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        }
                        _ => {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.ipv6.neighbor_view.search)
                                    .hint_text("Search address/MAC/interface/status"),
                            );
                            let status = self.ipv6.neighbor_view.status(self.ipv6.neighbors.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.ipv6.neighbor_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        }
                    }
                });

                if self.ipv6.form_open && self.ipv6.tab != 2 {
                    ui.horizontal(|ui| {
                        ui.label(if self.ipv6.tab == 0 {
                            "Address"
                        } else {
                            "Dst Address"
                        });
                        ui.add(TextEdit::singleline(&mut self.ipv6.form_a).desired_width(150.0));
                        ui.label(if self.ipv6.tab == 0 {
                            "Interface"
                        } else {
                            "Gateway"
                        });
                        ui.add(TextEdit::singleline(&mut self.ipv6.form_b).desired_width(130.0));
                        if ui.button("Add Entry").clicked() {
                            submit = true;
                        }
                    });
                }

                ui.separator();
                let mut selected = self.ipv6.selected.clone();
                match self.ipv6.tab {
                    0 => {
                        let table_rows = if self.ipv6.address_records.is_empty() {
                            self.ipv6
                                .addresses
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (
                                            String::from("disabled"),
                                            if row.disabled {
                                                String::from("X")
                                            } else {
                                                String::new()
                                            },
                                        ),
                                        (String::from("address"), row.address.clone()),
                                        (String::from("interface"), row.interface.clone()),
                                        (String::from("comment"), row.comment.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            let mut typed = model::table_rows(&self.ipv6.address_records);
                            let disabled = self
                                .ipv6
                                .address_records
                                .iter()
                                .map(|record| {
                                    if record.bool_value("disabled") == Some(true) {
                                        "X"
                                    } else {
                                        ""
                                    }
                                    .to_string()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "disabled", disabled);
                            typed
                        };
                        if self.ipv6.address_view.selected_id.is_none() {
                            self.ipv6.address_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.ipv6.address_view,
                            &["address", "interface", "comment"],
                        );
                        Self::record_table(
                            ui,
                            "ipv6-address-rows",
                            &[
                                ("disabled", "X"),
                                ("address", "Address"),
                                ("interface", "Interface"),
                                ("comment", "Comment"),
                            ],
                            &visible,
                            &mut self.ipv6.address_view,
                        );
                        if let Some(id) = self.ipv6.address_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = self
                                .ipv6
                                .address_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "IPv6 Address", &record);
                            }
                        }
                    }
                    1 => {
                        let table_rows = if self.ipv6.route_records.is_empty() {
                            self.ipv6
                                .routes
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("flags"), row.flags()),
                                        (String::from("dst-address"), row.dst_address.clone()),
                                        (String::from("gateway"), row.gateway.clone()),
                                        (String::from("distance"), row.distance.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            let mut typed = model::table_rows(&self.ipv6.route_records);
                            let flags = self
                                .ipv6
                                .route_records
                                .iter()
                                .map(|record| {
                                    Self::typed_flags(
                                        record,
                                        &[
                                            ("active", 'A'),
                                            ("static", 'S'),
                                            ("dynamic", 'D'),
                                            ("disabled", 'X'),
                                        ],
                                    )
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "flags", flags);
                            typed
                        };
                        if self.ipv6.route_view.selected_id.is_none() {
                            self.ipv6.route_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.ipv6.route_view,
                            &["dst-address", "gateway", "distance"],
                        );
                        Self::record_table(
                            ui,
                            "ipv6-route-rows",
                            &[
                                ("flags", "Flags"),
                                ("dst-address", "Dst Address"),
                                ("gateway", "Gateway"),
                                ("distance", "Distance"),
                            ],
                            &visible,
                            &mut self.ipv6.route_view,
                        );
                        if let Some(id) = self.ipv6.route_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = self
                                .ipv6
                                .route_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "IPv6 Route", &record);
                            }
                        }
                    }
                    _ => {
                        let table_rows = if self.ipv6.neighbor_records.is_empty() {
                            self.ipv6
                                .neighbors
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (
                                            String::from("dynamic"),
                                            if row.dynamic {
                                                String::from("D")
                                            } else {
                                                String::new()
                                            },
                                        ),
                                        (String::from("address"), row.address.clone()),
                                        (String::from("mac-address"), row.mac_address.clone()),
                                        (String::from("interface"), row.interface.clone()),
                                        (String::from("status"), row.status.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            let mut typed = model::table_rows(&self.ipv6.neighbor_records);
                            let dynamic = self
                                .ipv6
                                .neighbor_records
                                .iter()
                                .map(|record| {
                                    if record.bool_value("dynamic") == Some(true) {
                                        "D"
                                    } else {
                                        ""
                                    }
                                    .to_string()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "dynamic", dynamic);
                            typed
                        };
                        if self.ipv6.neighbor_view.selected_id.is_none() {
                            self.ipv6.neighbor_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.ipv6.neighbor_view,
                            &["address", "mac-address", "interface", "status"],
                        );
                        Self::record_table(
                            ui,
                            "ipv6-neighbor-rows",
                            &[
                                ("dynamic", "D"),
                                ("address", "Address"),
                                ("mac-address", "MAC"),
                                ("interface", "Interface"),
                                ("status", "Status"),
                            ],
                            &visible,
                            &mut self.ipv6.neighbor_view,
                        );
                        if let Some(id) = self.ipv6.neighbor_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = self
                                .ipv6
                                .neighbor_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "IPv6 Neighbor", &record);
                            }
                        }
                    }
                }
                self.ipv6.selected = selected;
            });

        if let Some(inner) = window_response {
            self.track_geometry("IPv6", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Ipv6);
        }
        if let Some((bytes, success)) = action {
            let mut words = words_from_lines(&bytes);
            // `toggle` is resolved using the selected row's disabled flag.
            if let Some(first) = words.first_mut() {
                let text = String::from_utf8_lossy(first).into_owned();
                if text.ends_with("/toggle") {
                    let base_path = text.trim_end_matches("/toggle");
                    let disabled = match self.ipv6.tab {
                        0 => self
                            .ipv6
                            .addresses
                            .iter()
                            .find(|row| Some(&row.id) == self.ipv6.selected.as_ref())
                            .map(|row| row.disabled)
                            .unwrap_or(false),
                        1 => self
                            .ipv6
                            .routes
                            .iter()
                            .find(|row| Some(&row.id) == self.ipv6.selected.as_ref())
                            .map(|row| row.disabled)
                            .unwrap_or(false),
                        _ => false,
                    };
                    *first = format!(
                        "{base_path}/{}",
                        if disabled { "enable" } else { "disable" }
                    )
                    .into_bytes();
                }
            }
            self.run_command(words, success, RefreshKind::Ipv6);
        }
        if submit {
            if self.ipv6.form_a.trim().is_empty() || self.ipv6.form_b.trim().is_empty() {
                self.status = String::from("Both IPv6 fields are required");
            } else {
                let words = if self.ipv6.tab == 0 {
                    vec![
                        b"/ipv6/address/add".to_vec(),
                        format!("=address={}", self.ipv6.form_a.trim()).into_bytes(),
                        format!("=interface={}", self.ipv6.form_b.trim()).into_bytes(),
                    ]
                } else {
                    vec![
                        b"/ipv6/route/add".to_vec(),
                        format!("=dst-address={}", self.ipv6.form_a.trim()).into_bytes(),
                        format!("=gateway={}", self.ipv6.form_b.trim()).into_bytes(),
                    ]
                };
                self.ipv6.form_open = false;
                self.ipv6.form_a.clear();
                self.ipv6.form_b.clear();
                self.run_command(words, "IPv6 entry added", RefreshKind::Ipv6);
            }
        }
    }

    fn wifi_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;

        let window_response = egui::Window::new("WiFi / Wireless")
            .id(egui::Id::unique("rustbox-window-wifi"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("WiFi / Wireless", [440.0, 200.0]))
            .default_size(self.win_size("WiFi / Wireless", [820.0, 360.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.wifi.show_clients, false, "Interfaces");
                    ui.selectable_value(&mut self.wifi.show_clients, true, "Registration Table");
                    if !self.wifi.generation.is_empty() {
                        ui.label(
                            RichText::new(format!("({})", self.wifi.generation))
                                .small()
                                .weak(),
                        );
                    }
                    if !self.wifi.show_clients {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.wifi_view.search)
                                .hint_text("Search name/SSID/band/channel"),
                        );
                        let status = self.wifi_view.status(self.wifi.interfaces.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.wifi_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                    if self.wifi.show_clients {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.wifi_registration_view.search)
                                .hint_text("Search interface/MAC/SSID"),
                        );
                        let status = self.wifi_registration_view.status(self.wifi.clients.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.wifi_registration_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                ui.separator();
                if self.wifi.show_clients && !self.wifi.registration_diagnostic.is_empty() {
                    ui.label(
                        RichText::new(self.wifi.registration_diagnostic.clone())
                            .small()
                            .weak(),
                    );
                }

                if self.l2_mode {
                    ui.label("WiFi needs a Layer 3 RouterOS API session.");
                    return;
                }

                if self.wifi.show_clients {
                    let table_rows = if self.wifi_registration_records.is_empty() {
                        self.wifi
                            .clients
                            .iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (String::from("interface"), row.interface.clone()),
                                    (String::from("mac-address"), row.mac_address.clone()),
                                    (String::from("signal"), row.signal_strength.clone()),
                                    (String::from("tx-rate"), row.tx_rate.clone()),
                                    (String::from("rx-rate"), row.rx_rate.clone()),
                                    (String::from("uptime"), row.uptime.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.wifi_registration_records);
                        let signals = self
                            .wifi_registration_records
                            .iter()
                            .map(|record| {
                                record
                                    .value("signal")
                                    .filter(|value| !value.is_empty())
                                    .or_else(|| record.value("signal-strength"))
                                    .unwrap_or_default()
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "signal", signals);
                        typed
                    };
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.wifi_registration_view,
                        &["interface", "mac-address", "ssid"],
                    );
                    Self::record_table(
                        ui,
                        "wifi-client-rows",
                        &[
                            ("interface", "Interface"),
                            ("mac-address", "MAC"),
                            ("signal", "Signal"),
                            ("tx-rate", "Tx Rate"),
                            ("rx-rate", "Rx Rate"),
                            ("uptime", "Uptime"),
                        ],
                        &visible,
                        &mut self.wifi_registration_view,
                    );
                    if let Some(sel) = self.wifi_registration_view.selected_id.clone() {
                        if let Some(record) = self
                            .wifi_registration_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "WiFi Registration", &record);
                        }
                    }
                } else {
                    let table_rows = if self.wifi_records.is_empty() {
                        self.wifi
                            .interfaces
                            .iter()
                            .map(|row| model::TableRow {
                                id: row.id.clone(),
                                values: vec![
                                    (String::from("flags"), row.flags()),
                                    (String::from("name"), row.name.clone()),
                                    (String::from("ssid"), row.ssid.clone()),
                                    (String::from("band"), row.band.clone()),
                                    (String::from("channel"), row.channel.clone()),
                                ],
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut typed = model::table_rows(&self.wifi_records);
                        let flags = self
                            .wifi_records
                            .iter()
                            .map(|record| {
                                Self::typed_flags(record, &[("running", 'R'), ("disabled", 'X')])
                            })
                            .collect();
                        Self::inject_cell(&mut typed, "flags", flags);
                        typed
                    };
                    let visible = model::visible_table_rows(
                        &table_rows,
                        &self.wifi_view,
                        &["name", "ssid", "band", "channel"],
                    );
                    Self::record_table(
                        ui,
                        "wifi-interface-rows",
                        &[
                            ("flags", "Flags"),
                            ("name", "Name"),
                            ("ssid", "SSID"),
                            ("band", "Band"),
                            ("channel", "Channel"),
                        ],
                        &visible,
                        &mut self.wifi_view,
                    );
                    if let Some(sel) = self.wifi_view.selected_id.clone() {
                        if let Some(record) = self
                            .wifi_records
                            .iter()
                            .find(|record| record.id().as_deref() == Some(sel.as_str()))
                            .cloned()
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Wireless Interface", &record);
                        }
                    }
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("WiFi / Wireless", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Wifi);
        }
    }

    fn batch_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut available: Vec<(u64, String)> = Vec::new();
        if let Some(index) = self.active_tab {
            if self.session.is_some() {
                available.push((self.tabs[index].id, self.tabs[index].label.clone()));
            }
        }
        for (index, tab) in self.tabs.iter().enumerate() {
            if Some(index) != self.active_tab && tab.session.is_some() {
                available.push((tab.id, tab.label.clone()));
            }
        }

        let mut selected = self.batch.selected.clone();
        let mut run = false;

        let window_response = egui::Window::new("Tools -> Batch Script")
            .id(egui::Id::unique("rustbox-window-batch"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Batch Script", [480.0, 220.0]))
            .default_size(self.win_size("Batch Script", [820.0, 420.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.label("RouterOS CLI snippet (one command per line):");
                ui.add(
                    TextEdit::multiline(&mut self.batch.script)
                        .code_editor()
                        .desired_rows(7)
                        .desired_width(f32::INFINITY),
                );
                ui.separator();
                ui.label("Target tabs:");
                ui.horizontal_wrapped(|ui| {
                    for (id, label) in &available {
                        let mut checked = selected.contains(id);
                        if ui.checkbox(&mut checked, label).changed() {
                            if checked {
                                selected.push(*id);
                            } else {
                                selected.retain(|existing| existing != id);
                            }
                        }
                    }
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!self.batch.running, egui::Button::new("Run"))
                        .clicked()
                    {
                        run = true;
                    }
                    if self.batch.running {
                        ui.spinner();
                        ui.label(format!("{} router(s) pending", self.batch.outstanding));
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height(ui.available_height())
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(self.batch.log.join("\n")).monospace())
                                .wrap(),
                        );
                    });
            });

        if let Some(inner) = window_response {
            self.track_geometry("Batch Script", inner.response.rect, *open);
        }
        self.batch.selected = selected;

        if run {
            let mut targets: Vec<(String, Arc<dyn RouterBackend>)> = Vec::new();
            if let Some(index) = self.active_tab {
                if self.batch.selected.contains(&self.tabs[index].id) {
                    if let Some(session) = &self.session {
                        targets.push((self.tabs[index].label.clone(), session.clone()));
                    }
                }
            }
            for (index, tab) in self.tabs.iter().enumerate() {
                if Some(index) != self.active_tab && self.batch.selected.contains(&tab.id) {
                    if let Some(session) = &tab.session {
                        targets.push((tab.label.clone(), session.clone()));
                    }
                }
            }

            if targets.is_empty() {
                self.batch
                    .log
                    .push(String::from("select at least one API router"));
                cap_vec(&mut self.batch.log, 2000);
            } else {
                self.batch.running = true;
                self.batch.outstanding = targets.len();
                backend::run_batch(
                    self.runtime.handle(),
                    targets,
                    self.batch.script.clone(),
                    self.batch_tx.clone(),
                );
            }
        }
    }

    fn routing_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut reset_bgp: Option<String> = None;

        let window_response = egui::Window::new("Routing (BGP / OSPF)")
            .id(egui::Id::unique("rustbox-window-routing"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Routing", [460.0, 170.0]))
            .default_size(self.win_size("Routing", [900.0, 420.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    ui.selectable_value(&mut self.routing.tab, 0, "Routes (RIB)");
                    ui.selectable_value(&mut self.routing.tab, 1, "BGP Sessions");
                    ui.selectable_value(&mut self.routing.tab, 2, "OSPF");
                    ui.label(
                        RichText::new(format!("RouterOS {:?}", self.routing.version))
                            .small()
                            .weak(),
                    );
                });
                ui.separator();

                for diagnostic in &self.routing.diagnostics {
                    ui.label(RichText::new(diagnostic.clone()).small().weak());
                }

                if self.l2_mode {
                    ui.label("Routing needs a Layer 3 RouterOS session.");
                    return;
                }

                match self.routing.tab {
                    0 => {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut self.routing.filter_bgp, "BGP");
                            ui.checkbox(&mut self.routing.filter_ospf, "OSPF");
                            ui.checkbox(&mut self.routing.filter_static, "Static");
                            ui.label("Prefix");
                            ui.add(
                                TextEdit::singleline(&mut self.routing.search)
                                    .desired_width(140.0)
                                    .hint_text("10.0.0.0/8"),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.routing.route_view.search)
                                    .desired_width(140.0)
                                    .hint_text("Search RIB"),
                            );
                            let status = self.routing.route_view.status(self.routing.routes.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.routing.route_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        ui.separator();
                        let any_filter = self.routing.filter_bgp
                            || self.routing.filter_ospf
                            || self.routing.filter_static;
                        let rib_search = self.routing.route_view.search.trim().to_ascii_lowercase();
                        let typed_records = self
                            .routing
                            .typed
                            .get("routes")
                            .cloned()
                            .unwrap_or_default();
                        if typed_records.is_empty() {
                            let rows: Vec<UnifiedRoute> = self
                                .routing
                                .routes
                                .iter()
                                .filter(|row| {
                                    !any_filter
                                        || (self.routing.filter_bgp && row.flags.bgp)
                                        || (self.routing.filter_ospf && row.flags.ospf)
                                        || (self.routing.filter_static && row.flags.is_static)
                                })
                                .filter(|row| row.matches_prefix(self.routing.search.trim()))
                                .filter(|row| {
                                    rib_search.is_empty()
                                        || row
                                            .dst_address
                                            .to_ascii_lowercase()
                                            .contains(&rib_search)
                                        || row.gateway.to_ascii_lowercase().contains(&rib_search)
                                        || row
                                            .routing_table
                                            .to_ascii_lowercase()
                                            .contains(&rib_search)
                                        || row
                                            .bgp_as_path
                                            .to_ascii_lowercase()
                                            .contains(&rib_search)
                                })
                                .cloned()
                                .collect();

                            egui::ScrollArea::vertical().show(ui, |ui| {
                                egui::Grid::new("routing-rib-rows")
                                    .striped(true)
                                    .min_col_width(70.0)
                                    .show(ui, |ui| {
                                        ui.strong("Flags");
                                        ui.strong("Dst Address");
                                        ui.strong("Gateway");
                                        ui.strong("Distance");
                                        ui.strong("Table");
                                        ui.strong("BGP AS Path");
                                        ui.end_row();
                                        for row in &rows {
                                            ui.label(row.flags.label());
                                            ui.label(&row.dst_address);
                                            ui.label(&row.gateway);
                                            ui.label(&row.distance);
                                            ui.label(&row.routing_table);
                                            ui.label(&row.bgp_as_path);
                                            ui.end_row();
                                        }
                                    });
                            });
                        } else {
                            let prefix = self.routing.search.trim().to_ascii_lowercase();
                            let filtered: Vec<rustbox_protocol::domain::DomainRecord> =
                                typed_records
                                    .iter()
                                    .filter(|record| {
                                        !any_filter
                                            || (self.routing.filter_bgp
                                                && record.bool_value("bgp") == Some(true))
                                            || (self.routing.filter_ospf
                                                && record.bool_value("ospf") == Some(true))
                                            || (self.routing.filter_static
                                                && record.bool_value("static") == Some(true))
                                    })
                                    .filter(|record| {
                                        prefix.is_empty()
                                            || record
                                                .value("dst-address")
                                                .unwrap_or_default()
                                                .to_ascii_lowercase()
                                                .contains(&prefix)
                                    })
                                    .cloned()
                                    .collect();
                            let mut table_rows = model::table_rows(&filtered);
                            let flags = filtered
                                .iter()
                                .map(|record| {
                                    Self::typed_flags(
                                        record,
                                        &[
                                            ("active", 'A'),
                                            ("static", 'S'),
                                            ("dynamic", 'D'),
                                            ("disabled", 'X'),
                                        ],
                                    )
                                })
                                .collect();
                            Self::inject_cell(&mut table_rows, "flags", flags);
                            if self.routing.route_view.selected_id.is_none() {
                                self.routing.route_view.selected_id =
                                    self.routing.selected_route.clone();
                            }
                            let visible = model::visible_table_rows(
                                &table_rows,
                                &self.routing.route_view,
                                &["dst-address", "gateway", "routing-table", "bgp-as-path"],
                            );
                            Self::record_table(
                                ui,
                                "routing-rib-rows",
                                &[
                                    ("flags", "Flags"),
                                    ("dst-address", "Dst Address"),
                                    ("gateway", "Gateway"),
                                    ("distance", "Distance"),
                                    ("routing-table", "Table"),
                                    ("bgp-as-path", "BGP AS Path"),
                                ],
                                &visible,
                                &mut self.routing.route_view,
                            );
                            self.routing.selected_route =
                                self.routing.route_view.selected_id.clone();
                            if let Some(sel) = self.routing.route_view.selected_id.clone() {
                                if let Some(record) = filtered
                                    .iter()
                                    .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                    .cloned()
                                {
                                    ui.separator();
                                    self.record_inspector_typed(ui, "RIB Route", &record);
                                }
                            }
                        }
                    }
                    1 => {
                        let rows = self.routing.bgp.clone();
                        let mut selected = self.routing.selected_bgp.clone();
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(selected.is_some(), egui::Button::new("Reset"))
                                .clicked()
                            {
                                reset_bgp = selected.clone();
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut self.routing.bgp_view.search)
                                    .hint_text("Search state/name/remote/AS"),
                            );
                            let status = self.routing.bgp_view.status(rows.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.routing.bgp_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        ui.separator();
                        let typed_records =
                            self.routing.typed.get("bgp").cloned().unwrap_or_default();
                        let table_rows = if typed_records.is_empty() {
                            rows.iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (
                                            String::from("state"),
                                            if row.state.is_empty() {
                                                String::from("unknown")
                                            } else {
                                                row.state.clone()
                                            },
                                        ),
                                        (String::from("name"), row.name.clone()),
                                        (
                                            String::from("remote-address"),
                                            row.remote_address.clone(),
                                        ),
                                        (String::from("remote-as"), row.remote_as.clone()),
                                        (String::from("uptime"), row.uptime.clone()),
                                        (String::from("prefix-count"), row.prefix_count.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            let mut typed = model::table_rows(&typed_records);
                            let states = typed_records
                                .iter()
                                .map(|record| {
                                    record
                                        .value("state")
                                        .filter(|value| !value.is_empty())
                                        .unwrap_or_else(|| String::from("unknown"))
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "state", states);
                            let names = typed_records
                                .iter()
                                .map(|record| {
                                    record
                                        .value("name")
                                        .filter(|value| !value.is_empty())
                                        .or_else(|| record.value("remote-address"))
                                        .or_else(|| record.value("address"))
                                        .unwrap_or_default()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "name", names);
                            let remotes = typed_records
                                .iter()
                                .map(|record| {
                                    record
                                        .value("remote-address")
                                        .filter(|value| !value.is_empty())
                                        .or_else(|| record.value("address"))
                                        .unwrap_or_default()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "remote-address", remotes);
                            let ases = typed_records
                                .iter()
                                .map(|record| {
                                    record
                                        .value("remote-as")
                                        .filter(|value| !value.is_empty())
                                        .or_else(|| record.value("as"))
                                        .unwrap_or_default()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "remote-as", ases);
                            let prefixes = typed_records
                                .iter()
                                .map(|record| {
                                    record
                                        .value("prefix-count")
                                        .filter(|value| !value.is_empty())
                                        .or_else(|| record.value("received-prefix-count"))
                                        .unwrap_or_default()
                                })
                                .collect();
                            Self::inject_cell(&mut typed, "prefix-count", prefixes);
                            typed
                        };
                        if self.routing.bgp_view.selected_id.is_none() {
                            self.routing.bgp_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.routing.bgp_view,
                            &["state", "name", "remote-address", "remote-as"],
                        );
                        Self::record_table(
                            ui,
                            "routing-bgp-rows",
                            &[
                                ("state", "State"),
                                ("name", "Name"),
                                ("remote-address", "Remote Address"),
                                ("remote-as", "Remote AS"),
                                ("uptime", "Uptime"),
                                ("prefix-count", "Prefixes"),
                            ],
                            &visible,
                            &mut self.routing.bgp_view,
                        );
                        if let Some(id) = self.routing.bgp_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = typed_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "BGP Session", &record);
                            }
                        }
                        self.routing.selected_bgp = selected;
                    }
                    _ => {
                        // Instances (typed when present, legacy rows on API).
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Instances").strong());
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.routing.ospf_instance_view.search,
                                )
                                .hint_text("Search instance/router-id"),
                            );
                            let status = self
                                .routing
                                .ospf_instance_view
                                .status(self.routing.ospf_instances.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.routing.ospf_instance_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let inst_typed = self
                            .routing
                            .typed
                            .get("ospf-instance")
                            .cloned()
                            .unwrap_or_default();
                        let inst_rows = if inst_typed.is_empty() {
                            self.routing
                                .ospf_instances
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("name"), row.name.clone()),
                                        (String::from("router-id"), row.router_id.clone()),
                                        (String::from("version"), row.version.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&inst_typed)
                        };
                        let inst_visible = model::visible_table_rows(
                            &inst_rows,
                            &self.routing.ospf_instance_view,
                            &["name", "router-id", "version"],
                        );
                        Self::record_table(
                            ui,
                            "ospf-instance-rows",
                            &[
                                ("name", "Name"),
                                ("router-id", "Router ID"),
                                ("version", "Version"),
                            ],
                            &inst_visible,
                            &mut self.routing.ospf_instance_view,
                        );
                        if let Some(sel) = self.routing.ospf_instance_view.selected_id.clone() {
                            if let Some(record) = inst_typed
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "OSPF Instance", &record);
                            }
                        }
                        ui.separator();
                        // Areas.
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Areas").strong());
                            ui.add(
                                egui::TextEdit::singleline(&mut self.routing.ospf_area_view.search)
                                    .hint_text("Search area/instance"),
                            );
                            let status = self
                                .routing
                                .ospf_area_view
                                .status(self.routing.ospf_areas.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.routing.ospf_area_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let area_typed = self
                            .routing
                            .typed
                            .get("ospf-area")
                            .cloned()
                            .unwrap_or_default();
                        let area_rows = if area_typed.is_empty() {
                            self.routing
                                .ospf_areas
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("name"), row.name.clone()),
                                        (String::from("area-id"), row.area_id.clone()),
                                        (String::from("instance"), row.instance.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&area_typed)
                        };
                        let area_visible = model::visible_table_rows(
                            &area_rows,
                            &self.routing.ospf_area_view,
                            &["name", "area-id", "instance"],
                        );
                        Self::record_table(
                            ui,
                            "ospf-area-rows",
                            &[
                                ("name", "Name"),
                                ("area-id", "Area ID"),
                                ("instance", "Instance"),
                            ],
                            &area_visible,
                            &mut self.routing.ospf_area_view,
                        );
                        if let Some(sel) = self.routing.ospf_area_view.selected_id.clone() {
                            if let Some(record) = area_typed
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "OSPF Area", &record);
                            }
                        }
                        ui.separator();
                        // Neighbors.
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Neighbors").strong());
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.routing.ospf_neighbor_view.search,
                                )
                                .hint_text("Search neighbor/interface"),
                            );
                            let status = self
                                .routing
                                .ospf_neighbor_view
                                .status(self.routing.ospf_neighbors.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.routing.ospf_neighbor_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let neighbor_typed = self
                            .routing
                            .typed
                            .get("ospf-neighbor")
                            .cloned()
                            .unwrap_or_default();
                        let neighbor_rows = if neighbor_typed.is_empty() {
                            self.routing
                                .ospf_neighbors
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("state"), row.state.clone()),
                                        (String::from("address"), row.address.clone()),
                                        (String::from("router-id"), row.router_id.clone()),
                                        (String::from("priority"), row.priority.clone()),
                                        (String::from("dead-time"), row.dead_time.clone()),
                                        (String::from("interface"), row.interface.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&neighbor_typed)
                        };
                        let neighbor_visible = model::visible_table_rows(
                            &neighbor_rows,
                            &self.routing.ospf_neighbor_view,
                            &["state", "address", "router-id", "interface"],
                        );
                        Self::record_table(
                            ui,
                            "ospf-neighbor-rows",
                            &[
                                ("state", "State"),
                                ("address", "Address"),
                                ("router-id", "Router ID"),
                                ("priority", "Priority"),
                                ("dead-time", "Dead Time"),
                                ("interface", "Interface"),
                            ],
                            &neighbor_visible,
                            &mut self.routing.ospf_neighbor_view,
                        );
                        if let Some(sel) = self.routing.ospf_neighbor_view.selected_id.clone() {
                            if let Some(record) = neighbor_typed
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "OSPF Neighbor", &record);
                            }
                        }
                    }
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("Routing", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Routing);
        }
        if let Some(id) = reset_bgp {
            self.run_command(
                rustbox_protocol::routing::bgp_reset_words(self.routing.version, &id),
                "BGP session reset",
                RefreshKind::Routing,
            );
        }
    }

    fn capsman_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut refresh = false;
        let mut kick: Option<String> = None;
        let mut provision: Option<String> = None;

        let paths = if self.capsman.generation == "wifi" {
            rustbox_protocol::capsman::capsman_paths(RouterVersion::V7, true)
        } else {
            rustbox_protocol::capsman::capsman_paths(RouterVersion::V6, false)
        };

        let window_response = egui::Window::new("CapsMAN")
            .id(egui::Id::unique("rustbox-window-capsman"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("CapsMAN", [480.0, 190.0]))
            .default_size(self.win_size("CapsMAN", [880.0, 400.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        refresh = true;
                    }
                    let enabled = if self.capsman.status.enabled {
                        RichText::new("Enabled").color(egui::Color32::from_rgb(80, 200, 120))
                    } else {
                        RichText::new("Disabled").color(egui::Color32::from_rgb(230, 80, 80))
                    };
                    ui.label(enabled);
                    ui.separator();
                    ui.label(format!("CAPs: {}", self.capsman.status.caps));
                    ui.label(format!("Radios: {}", self.capsman.radios.len()));
                    ui.label(format!("Clients: {}", self.capsman.registrations.len()));
                    ui.separator();
                    ui.label(RichText::new(&self.capsman.generation).small().weak());
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.capsman.tab, 0, "Radios");
                    ui.selectable_value(&mut self.capsman.tab, 1, "Registrations");
                    ui.selectable_value(&mut self.capsman.tab, 2, "Provisioning");
                    ui.selectable_value(&mut self.capsman.tab, 3, "Remote CAPs");
                });
                ui.separator();
                for diagnostic in &self.capsman.diagnostics {
                    ui.label(RichText::new(diagnostic.clone()).small().weak());
                }

                match self.capsman.tab {
                    0 => {
                        let rows = self.capsman.radios.clone();
                        let mut selected = self.capsman.selected_radio.clone();
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(selected.is_some(), egui::Button::new("Provision"))
                                .clicked()
                            {
                                provision = selected.clone();
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut self.capsman.radio_view.search)
                                    .hint_text("Search interface/MAC/band"),
                            );
                            let status = self.capsman.radio_view.status(rows.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.capsman.radio_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let table_rows = if self.capsman.radio_records.is_empty() {
                            rows.iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("interface"), row.name.clone()),
                                        (String::from("radio-mac"), row.address.clone()),
                                        (String::from("bands"), row.band.clone()),
                                        (String::from("current-channels"), row.channel.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&self.capsman.radio_records)
                        };
                        if self.capsman.radio_view.selected_id.is_none() {
                            self.capsman.radio_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.capsman.radio_view,
                            &["interface", "radio-mac", "bands"],
                        );
                        Self::record_table(
                            ui,
                            "capsman-radio-rows",
                            &[
                                ("interface", "Interface"),
                                ("radio-mac", "MAC"),
                                ("bands", "Bands"),
                                ("current-channels", "Channels"),
                            ],
                            &visible,
                            &mut self.capsman.radio_view,
                        );
                        if let Some(id) = self.capsman.radio_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = self
                                .capsman
                                .radio_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "CAPsMAN Radio", &record);
                            }
                        }
                        self.capsman.selected_radio = selected;
                    }
                    1 => {
                        let rows = self.capsman.registrations.clone();
                        let mut selected = self.capsman.selected_client.clone();
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(selected.is_some(), egui::Button::new("Kick"))
                                .clicked()
                            {
                                kick = selected.clone();
                            }
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.capsman.registration_view.search,
                                )
                                .hint_text("Search client/MAC/interface"),
                            );
                            let status = self.capsman.registration_view.status(rows.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.capsman.registration_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let table_rows = if self.capsman.registration_records.is_empty() {
                            rows.iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("signal"), row.signal.clone()),
                                        (String::from("ssid"), row.ssid.clone()),
                                        (String::from("mac-address"), row.mac_address.clone()),
                                        (String::from("interface"), row.interface.clone()),
                                        (String::from("tx-rate"), row.tx_rate.clone()),
                                        (String::from("rx-rate"), row.rx_rate.clone()),
                                        (String::from("uptime"), row.uptime.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&self.capsman.registration_records)
                        };
                        if self.capsman.registration_view.selected_id.is_none() {
                            self.capsman.registration_view.selected_id = selected.clone();
                        }
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.capsman.registration_view,
                            &["ssid", "mac-address", "interface"],
                        );
                        Self::record_table(
                            ui,
                            "capsman-client-rows",
                            &[
                                ("signal", "Signal"),
                                ("ssid", "SSID"),
                                ("mac-address", "MAC"),
                                ("interface", "Interface"),
                                ("tx-rate", "Tx Rate"),
                                ("rx-rate", "Rx Rate"),
                                ("uptime", "Uptime"),
                            ],
                            &visible,
                            &mut self.capsman.registration_view,
                        );
                        if let Some(id) = self.capsman.registration_view.selected_id.clone() {
                            selected = Some(id);
                        }
                        if let Some(sel) = &selected {
                            if let Some(record) = self
                                .capsman
                                .registration_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "CAPsMAN Registration", &record);
                            }
                        }
                        self.capsman.selected_client = selected;
                    }
                    3 => {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.capsman.remote_view.search)
                                    .hint_text("Search address/identity/serial"),
                            );
                            let status = self
                                .capsman
                                .remote_view
                                .status(self.capsman.remote_records.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.capsman.remote_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let table_rows = model::table_rows(&self.capsman.remote_records);
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.capsman.remote_view,
                            &["address", "identity", "serial", "state"],
                        );
                        Self::record_table(
                            ui,
                            "capsman-remote-rows",
                            &[
                                ("address", "Address"),
                                ("identity", "Identity"),
                                ("board", "Board"),
                                ("serial", "Serial"),
                                ("version", "Version"),
                                ("state", "State"),
                            ],
                            &visible,
                            &mut self.capsman.remote_view,
                        );
                        if let Some(sel) = self.capsman.remote_view.selected_id.clone() {
                            if let Some(record) = self
                                .capsman
                                .remote_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "Remote CAP", &record);
                            }
                        }
                    }
                    _ => {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.capsman.provisioning_view.search,
                                )
                                .hint_text("Search action/bands/comment"),
                            );
                            let status = self
                                .capsman
                                .provisioning_view
                                .status(self.capsman.provisioning.len());
                            ui.label(RichText::new(status.label()).small().weak());
                            if let Some(fresh) = self.capsman.provisioning_view.freshness() {
                                ui.label(RichText::new(fresh).small().weak());
                            }
                        });
                        let table_rows = if self.capsman.provisioning_records.is_empty() {
                            self.capsman
                                .provisioning
                                .iter()
                                .map(|row| model::TableRow {
                                    id: row.id.clone(),
                                    values: vec![
                                        (String::from("action"), row.action.clone()),
                                        (String::from("supported-bands"), row.hw_supported.clone()),
                                        (String::from("comment"), row.comment.clone()),
                                    ],
                                })
                                .collect::<Vec<_>>()
                        } else {
                            model::table_rows(&self.capsman.provisioning_records)
                        };
                        let visible = model::visible_table_rows(
                            &table_rows,
                            &self.capsman.provisioning_view,
                            &["action", "supported-bands", "comment"],
                        );
                        Self::record_table(
                            ui,
                            "capsman-provisioning-rows",
                            &[
                                ("action", "Action"),
                                ("supported-bands", "Supported Bands"),
                                ("comment", "Comment"),
                            ],
                            &visible,
                            &mut self.capsman.provisioning_view,
                        );
                        if let Some(sel) = self.capsman.provisioning_view.selected_id.clone() {
                            if let Some(record) = self
                                .capsman
                                .provisioning_records
                                .iter()
                                .find(|record| record.id().as_deref() == Some(sel.as_str()))
                                .cloned()
                            {
                                ui.separator();
                                self.record_inspector_typed(ui, "Provisioning Rule", &record);
                            }
                        }
                    }
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("CapsMAN", inner.response.rect, *open);
        }
        if refresh {
            self.refresh(RefreshKind::Capsman);
        }
        if let Some(id) = kick {
            self.run_command(
                rustbox_protocol::capsman::kick_client_words(paths, &id),
                "Client kicked",
                RefreshKind::Capsman,
            );
        }
        if let Some(id) = provision {
            self.run_command(
                rustbox_protocol::capsman::provision_radio_words(paths, &id),
                "Radio provisioned",
                RefreshKind::Capsman,
            );
        }
    }

    fn config_diff_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut compare = false;
        let mut save_snapshot = false;
        let mut apply_open = false;

        let mut sources: Vec<(DiffSource, String)> =
            vec![(DiffSource::Live, String::from("Live Router"))];
        for tab in &self.tabs {
            sources.push((DiffSource::Tab(tab.id), format!("Tab: {}", tab.label)));
        }
        for snapshot in &self.config_diff.snapshots {
            sources.push((
                DiffSource::Snapshot(snapshot.timestamp),
                format!(
                    "Snapshot {} ({})",
                    snapshot.timestamp, snapshot.routeros_version
                ),
            ));
        }

        let window_response = egui::Window::new("Config Diff")
            .id(egui::Id::unique("rustbox-window-config-diff"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Config Diff", [500.0, 210.0]))
            .default_size(self.win_size("Config Diff", [980.0, 520.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Left");
                    egui::ComboBox::from_id_salt("diff-left")
                        .selected_text(self.config_diff.left_source.label())
                        .show_ui(ui, |ui| {
                            for (source, label) in &sources {
                                ui.selectable_value(
                                    &mut self.config_diff.left_source,
                                    source.clone(),
                                    label,
                                );
                            }
                        });
                    ui.label("Right");
                    egui::ComboBox::from_id_salt("diff-right")
                        .selected_text(self.config_diff.right_source.label())
                        .show_ui(ui, |ui| {
                            for (source, label) in &sources {
                                ui.selectable_value(
                                    &mut self.config_diff.right_source,
                                    source.clone(),
                                    label,
                                );
                            }
                        });
                    if ui.button("Compare").clicked() {
                        compare = true;
                    }
                    if ui.button("Save Snapshot").clicked() {
                        save_snapshot = true;
                    }
                    ui.checkbox(&mut self.config_diff.unified, "Unified view");
                    if ui
                        .add_enabled(
                            !self.config_diff.patch.is_empty(),
                            egui::Button::new("Export / Apply Patch"),
                        )
                        .clicked()
                    {
                        apply_open = true;
                    }
                    if ui.button("Reload Snapshots").clicked() {
                        self.load_config_diff_snapshots();
                    }
                });
                ui.separator();

                if self.config_diff.diff.is_empty() {
                    ui.label("Choose sources and press Compare.");
                    return;
                }

                if self.config_diff.unified {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for entry in &self.config_diff.diff {
                            match entry.kind {
                                DiffKind::Unchanged => {
                                    ui.label(
                                        RichText::new(format!(
                                            "  {}",
                                            entry
                                                .left
                                                .as_ref()
                                                .map(|s| s.text.as_str())
                                                .unwrap_or_default()
                                        ))
                                        .weak(),
                                    );
                                }
                                DiffKind::Added => {
                                    if let Some(right) = &entry.right {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(80, 200, 120),
                                            format!("+ {}", right.text),
                                        );
                                    }
                                }
                                DiffKind::Removed => {
                                    if let Some(left) = &entry.left {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(230, 80, 80),
                                            format!("- {}", left.text),
                                        );
                                    }
                                }
                                DiffKind::Modified => {
                                    if let Some(left) = &entry.left {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(255, 180, 0),
                                            format!("~ {}", left.text),
                                        );
                                    }
                                    if let Some(right) = &entry.right {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(80, 200, 120),
                                            format!("+ {}", right.text),
                                        );
                                    }
                                }
                            }
                        }
                    });
                } else {
                    ui.columns(2, |columns| {
                        egui::ScrollArea::vertical().id_salt("diff-left-view").show(
                            &mut columns[0],
                            |ui| {
                                for entry in &self.config_diff.diff {
                                    if let Some(left) = &entry.left {
                                        let text = match entry.kind {
                                            DiffKind::Unchanged => RichText::new(&left.text).weak(),
                                            DiffKind::Removed => RichText::new(&left.text)
                                                .color(egui::Color32::from_rgb(230, 80, 80)),
                                            DiffKind::Modified => RichText::new(&left.text)
                                                .color(egui::Color32::from_rgb(255, 180, 0)),
                                            DiffKind::Added => continue,
                                        };
                                        ui.label(text);
                                    }
                                }
                            },
                        );
                        egui::ScrollArea::vertical()
                            .id_salt("diff-right-view")
                            .show(&mut columns[1], |ui| {
                                for entry in &self.config_diff.diff {
                                    if let Some(right) = &entry.right {
                                        let text = match entry.kind {
                                            DiffKind::Unchanged => {
                                                RichText::new(&right.text).weak()
                                            }
                                            DiffKind::Added => RichText::new(&right.text)
                                                .color(egui::Color32::from_rgb(80, 200, 120)),
                                            DiffKind::Modified => RichText::new(&right.text)
                                                .color(egui::Color32::from_rgb(80, 200, 120)),
                                            DiffKind::Removed => continue,
                                        };
                                        ui.label(text);
                                    }
                                }
                            });
                    });
                }
            });

        if let Some(inner) = window_response {
            self.track_geometry("Config Diff", inner.response.rect, *open);
        }

        if compare {
            let left = self.config_diff.left_source.clone();
            let right = self.config_diff.right_source.clone();
            self.fetch_diff_side(0, left);
            self.fetch_diff_side(1, right);
        }

        if save_snapshot {
            let text = if self.config_diff.right_text.is_empty() {
                self.config_diff.left_text.clone()
            } else {
                self.config_diff.right_text.clone()
            };
            if text.is_empty() {
                self.status = String::from("Nothing to save; compare or fetch a config first");
            } else {
                let timestamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0);
                let snapshot = RscSnapshot {
                    profile_id: self.connected_host.clone(),
                    timestamp,
                    routeros_version: self.telemetry.version.clone(),
                    rsc: text,
                };
                match SnapshotStore::default_location().save(&snapshot) {
                    Ok(path) => {
                        let _ = SnapshotStore::default_location().prune(&self.connected_host, 10);
                        self.status = format!("Snapshot saved to {}", path.display());
                        self.load_config_diff_snapshots();
                    }
                    Err(err) => self.status = format!("Snapshot save failed: {err}"),
                }
            }
        }

        if apply_open {
            self.config_diff.apply_open = true;
        }

        if self.config_diff.apply_open {
            let mut close = false;
            let mut export = false;
            let mut apply = false;
            let mut patch_edit = self.config_diff.patch.clone();
            egui::Window::new("Export / Apply Patch")
                .id(egui::Id::unique("rustbox-config-patch"))
                .collapsible(false)
                .resizable(true)
                .default_width(720.0)
                .show(ctx, |ui| {
                    ui.add(
                        TextEdit::multiline(&mut patch_edit)
                            .code_editor()
                            .desired_rows(12)
                            .desired_width(f32::INFINITY),
                    );
                    ui.checkbox(&mut self.config_diff.apply_safe_mode, "Run in Safe Mode");
                    let risks = rustbox_protocol::config_diff::high_risk_statements(
                        &self.config_diff.patch,
                    );
                    if !risks.is_empty() {
                        ui.colored_label(egui::Color32::RED, "High-risk commands detected:");
                        for risk in &risks {
                            ui.monospace(risk);
                        }
                        ui.checkbox(&mut self.config_diff.risk_ack, "I understand the risk");
                    }
                    let can_apply = risks.is_empty() || self.config_diff.risk_ack;
                    ui.horizontal(|ui| {
                        if ui.button("Export .rsc").clicked() {
                            export = true;
                        }
                        if ui
                            .add_enabled(can_apply, egui::Button::new("Apply to Active Router"))
                            .clicked()
                        {
                            apply = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });

            if export {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("RouterOS script", &["rsc"])
                    .set_file_name("rustbox-patch.rsc")
                    .save_file()
                {
                    match std::fs::write(&path, self.config_diff.patch.as_bytes()) {
                        Ok(()) => self.status = format!("Patch saved to {}", path.display()),
                        Err(err) => self.status = format!("Patch save failed: {err}"),
                    }
                }
            }
            if apply {
                if self.config_diff.apply_safe_mode && !self.safe_mode {
                    self.toggle_safe_mode();
                }
                if let Some(session) = &self.session {
                    self.batch.running = true;
                    self.batch.outstanding = 1;
                    backend::run_batch(
                        self.runtime.handle(),
                        vec![(self.connected_host.clone(), session.clone())],
                        self.config_diff.patch.clone(),
                        self.batch_tx.clone(),
                    );
                    self.status = String::from("Patch sent to batch runner (see Batch Script log)");
                    close = true;
                } else {
                    self.status = String::from("No active router session");
                }
            }
            self.config_diff.patch = patch_edit;
            if close {
                self.config_diff.apply_open = false;
            }
        }
    }

    fn log_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let window_response = egui::Window::new("Log")
            .id(egui::Id::unique("rustbox-window-log"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos(self.win_pos("Log", [320.0, 180.0]))
            .default_size(self.win_size("Log", [760.0, 360.0]))
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Filter");
                    ui.add(
                        TextEdit::singleline(&mut self.log_filter)
                            .desired_width(180.0)
                            .hint_text("topic or text"),
                    );
                    ui.checkbox(&mut self.log_auto_scroll, "Auto-scroll");
                    ui.checkbox(&mut self.m2_wire_trace, "Capture M2 Wire Trace");
                    if let Some(handle) = &self.m2_trace_handle {
                        handle.set_enabled(self.m2_wire_trace);
                    }
                    ui.label(RichText::new("1s polling").small().weak());
                    if self.log_typed {
                        let status = self.log_view.status(self.log_records.len());
                        ui.label(RichText::new(status.label()).small().weak());
                        if let Some(fresh) = self.log_view.freshness() {
                            ui.label(RichText::new(fresh).small().weak());
                        }
                    }
                });
                ui.separator();

                if self.l2_mode {
                    ui.label("Log viewer needs a Layer 3 RouterOS API session.");
                    return;
                }

                if self.log_typed {
                    // Typed path: shared table over paginated
                    // domain records; filter box drives view search.
                    // (Auto-scroll stick-to-bottom applies to the
                    // legacy/API grid below; typed records sort via
                    // the shared header controls.)
                    self.log_view.search = self.log_filter.clone();
                    let all_rows = model::table_rows(&self.log_records);
                    let visible = model::visible_table_rows(
                        &all_rows,
                        &self.log_view,
                        &["time", "topics", "message"],
                    );
                    Self::record_table(
                        ui,
                        "log-rows",
                        &[
                            ("time", "Time"),
                            ("topics", "Topics"),
                            ("message", "Message"),
                        ],
                        &visible,
                        &mut self.log_view,
                    );
                    if let Some(id) = self.log_view.selected_id.clone() {
                        if let Some(record) = self
                            .log_records
                            .iter()
                            .zip(all_rows.iter())
                            .find(|(_, row)| row.id == id)
                            .map(|(record, _)| record.clone())
                        {
                            ui.separator();
                            self.record_inspector_typed(ui, "Log Entry", &record);
                        }
                    }
                } else {
                    let rows: Vec<LogRow> = self
                        .logs
                        .iter()
                        .filter(|row| row.matches(&self.log_filter))
                        .cloned()
                        .collect();

                    egui::ScrollArea::vertical()
                        .stick_to_bottom(self.log_auto_scroll)
                        .show(ui, |ui| {
                            egui::Grid::new("log-rows-legacy")
                                .striped(true)
                                .min_col_width(70.0)
                                .show(ui, |ui| {
                                    ui.strong("Time");
                                    ui.strong("Topics");
                                    ui.strong("Message");
                                    ui.end_row();

                                    for row in &rows {
                                        ui.label(&row.time);
                                        ui.label(&row.topics);
                                        ui.label(&row.message);
                                        ui.end_row();
                                    }
                                });
                        });
                }

                if self.m2_wire_trace {
                    if let Some(handle) = &self.m2_trace_handle {
                        let lines = handle.lines();
                        ui.separator();
                        ui.label(RichText::new("M2 wire trace (hex)").strong());
                        egui::ScrollArea::vertical()
                            .id_salt("m2-wire-trace")
                            .max_height(120.0)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(RichText::new(lines.join("\n")).monospace())
                                        .wrap(),
                                );
                            });
                    }
                }
            });
        if let Some(inner) = window_response {
            self.track_geometry("Log", inner.response.rect, *open);
        }
    }

    fn terminal_window(&mut self, ctx: &egui::Context, open: &mut bool) {
        let mut connect = false;
        let mut close = false;
        let mut send: Option<Vec<u8>> = None;

        let window_response = egui::Window::new("New Terminal")
            .id(egui::Id::unique("rustbox-window-terminal"))
            .order(egui::Order::Foreground)
            .open(open)
            .default_pos([380.0, 120.0])
            .default_size([720.0, 420.0])
            .resizable(true)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if self.terminal.connected {
                        if ui.button("Close").clicked() {
                            close = true;
                        }
                        ui.label(
                            RichText::new(if self.l2_mode {
                                "MAC-Telnet session"
                            } else {
                                "SSH session"
                            })
                            .small()
                            .weak(),
                        );
                    } else if ui
                        .button(if self.l2_mode {
                            "Reconnect MAC-Telnet"
                        } else {
                            "Connect SSH"
                        })
                        .clicked()
                    {
                        connect = true;
                    }
                    ui.label(
                        RichText::new(if self.l2_mode {
                            format!("{}@{} (L2)", self.connected_user, self.connected_host)
                        } else {
                            format!("{}@{}:22", self.connected_user, self.connected_host)
                        })
                        .small()
                        .weak(),
                    );
                });
                ui.separator();

                let output_height = (ui.available_height() - 34.0).max(80.0);
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height(output_height)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&self.terminal.output).monospace())
                                .wrap(),
                        );
                    });

                let response = ui.add(
                    TextEdit::singleline(&mut self.terminal.input)
                        .id(egui::Id::unique("rustbox-terminal-input"))
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .hint_text("command, Enter to send, Ctrl+C to interrupt"),
                );

                if response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                    let mut line = std::mem::take(&mut self.terminal.input);
                    line.push('\n');
                    send = Some(line.into_bytes());
                    response.request_focus();
                } else if response.has_focus()
                    && ui.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::C))
                {
                    send = Some(vec![0x03]);
                }
            });

        if let Some(inner) = &window_response {
            self.track_geometry("New Terminal", inner.response.rect, *open);
            if self.terminal.connected {
                let rect = inner.response.rect;
                let columns = ((rect.width() / 7.5).max(20.0)) as u32;
                let rows = ((rect.height() / 16.0).max(5.0)) as u32;
                if self.terminal.last_size != (columns, rows) {
                    self.terminal.last_size = (columns, rows);
                    if let Some(transport) = self.terminal.transport.as_mut() {
                        let _ = self.runtime.block_on(transport.resize(columns, rows));
                    }
                }
            }
        }

        if connect {
            self.start_terminal();
        }
        if close {
            if let Some(mut transport) = self.terminal.transport.take() {
                self.runtime.block_on(transport.close());
            }
            self.terminal.connected = false;
        }
        if let Some(bytes) = send {
            if let Some(transport) = self.terminal.transport.as_mut() {
                let _ = self.runtime.block_on(transport.send_bytes(bytes));
            }
        }
    }
}

impl eframe::App for RustBoxApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_inactive_tabs();
        self.poll_events();
        self.pump_terminal();
        self.telemetry = self.telemetry_rx.borrow().clone();
        ui.ctx().set_theme(if self.dark_theme {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        });
        ui.ctx().request_repaint_after(Duration::from_millis(250));

        egui::Panel::top("session-tabs").show(ui, |ui| {
            self.tab_strip(ui);
        });

        match self.screen {
            AppScreen::Loader => self.loader(ui),
            AppScreen::Workspace => self.workspace(ui),
        }

        self.sync_active_tab_meta();
        self.tls_prompt_dialog(ui.ctx());
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.romon_l2_stop.store(true, Ordering::Relaxed);
        self.persist_geometry();
        if let Some(cmd) = self.supervisor_cmd.take() {
            let _ = cmd.send(SupervisorCmd::Cancel);
        }
        if let Some(shutdown) = self.discovery_shutdown.take() {
            let _ = shutdown.send(true);
        }
        self.cancel.cancel();
        self.tasks.abort_all();
        if let Some(mut transport) = self.terminal.transport.take() {
            self.runtime.block_on(transport.close());
        }
        for tab in &mut self.tabs {
            if let Some(cmd) = tab.supervisor_cmd.take() {
                let _ = cmd.send(SupervisorCmd::Cancel);
            }
            tab.cancel.cancel();
            tab.tasks.abort_all();
            if let Some(mut transport) = tab.terminal.transport.take() {
                self.runtime.block_on(transport.close());
            }
        }
    }
}

fn load_config() -> anyhow::Result<AppConfig> {
    Ok(ConfigStore::default_location().load()?)
}

fn parse_mac(input: &str) -> Option<MacAddr> {
    let trimmed = input.trim();
    if trimmed.contains(':') {
        trimmed.parse::<MacAddr>().ok()
    } else {
        None
    }
}

fn parse_target(input: &str) -> Result<(String, Option<u16>), String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(String::from("Connect To is empty"));
    }

    if let Some((host, port)) = input.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("invalid port {port:?}"))?;
            return Ok((host.to_string(), Some(port)));
        }
    }

    Ok((input.to_string(), None))
}

fn join_display<T: std::fmt::Display>(values: &[T]) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn empty_dash(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

fn format_uptime(uptime: Option<u32>) -> String {
    let Some(seconds) = uptime else {
        return String::new();
    };
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {minutes}m")
    } else {
        format!("{hours}h {minutes}m")
    }
}

fn format_size(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw.trim().parse::<u64>() {
        Ok(bytes) => model::format_bytes(bytes),
        Err(_) => raw.to_string(),
    }
}

/// Split newline-joined command text into RouterOS words.
fn words_from_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes.split(|byte| *byte == b'\n').map(Vec::from).collect()
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_text(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = headers
        .iter()
        .map(|header| csv_escape(header))
        .collect::<Vec<_>>()
        .join(",");
    out.push('\n');
    for row in rows {
        out.push_str(
            &row.iter()
                .map(|cell| csv_escape(cell))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_defaults_to_no_explicit_port() {
        assert_eq!(
            parse_target("192.168.88.1").unwrap(),
            ("192.168.88.1".into(), None)
        );
    }

    #[test]
    fn target_accepts_explicit_port() {
        assert_eq!(
            parse_target("router.lan:8291").unwrap(),
            ("router.lan".into(), Some(8291))
        );
    }

    #[test]
    fn target_rejects_bad_port() {
        assert!(parse_target("router.lan:not-a-port").is_err());
    }

    #[test]
    fn mac_detection() {
        assert_eq!(
            parse_mac("AA:BB:CC:DD:EE:FF"),
            Some(MacAddr::new(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF))
        );
        assert_eq!(parse_mac("192.168.88.1"), None);
        assert_eq!(parse_mac("not:a:mac"), None);
    }

    #[test]
    fn csv_escapes_quotes_commas_and_newlines() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn csv_text_writes_header_and_rows() {
        let text = csv_text(
            &["name", "comment"],
            &[
                vec!["ether1".into(), "uplink".into()],
                vec!["ether2".into(), "a,b".into()],
            ],
        );
        assert_eq!(text, "name,comment\nether1,uplink\nether2,\"a,b\"\n");
    }

    #[test]
    fn uptime_formatting() {
        assert_eq!(format_uptime(Some(90)), "0h 1m");
        assert_eq!(format_uptime(Some(90_061)), "1d 1h 1m");
        assert_eq!(format_uptime(None), "");
    }
}
