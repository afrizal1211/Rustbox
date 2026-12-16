//! Native RouterOS domain layer over the JG metadata engine.
//!
//! Layers (kept separate):
//! - protocol: `m2_session` (auth, framing, native getall/singleton);
//! - metadata: `JgCatalog`, field schemas, predicates, clock context;
//! - domain (this module): handler resolution through the live
//!   catalog, typed record listing, domain models, local
//!   search/sort/filter, relationship resolution;
//! - backend/UI: `rustbox-ui` converts domain records to rows.
//!
//! Every listing runs natively (`ExecutionSource::JgCatalog`); there
//! is deliberately no mepty path here. Unresolved handlers report
//! `UnsupportedCommand` to callers and `UnsupportedHandler`
//! diagnostics in inventory-style results — never fabricated records.

use std::collections::HashMap;

use crate::{
    m2::M2Value,
    m2_session::{
        decode_jg_record, full_key_id, schema_value_string, ExecutionSource, JgCatalog, JgEntry,
        JgRecord, JgRecordField, M2Multiplexer, RouterClockContext, JG_RECORD_ID_KEY,
    },
    session::RosAttributes,
    transport::BackendError,
};

/// Domain identifiers for management modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainId {
    /// `/interface` listing (all interface types).
    Interfaces,
    /// `/system/identity` singleton.
    SystemIdentity,
    /// `/system/resource` singleton.
    SystemResource,
    /// `/system/clock` singleton.
    SystemClock,
    /// `/ip/address` listing.
    IpAddresses,
    /// `/ip/arp` listing.
    Arp,
    /// `/ip/dhcp-server` listing.
    DhcpServers,
    /// `/ip/dhcp-client` listing.
    DhcpClients,
    /// `/ip/dhcp-server/lease` listing.
    DhcpLeases,
    /// Wireless interfaces (interface records of wireless type).
    Wireless,
    /// PPP interfaces/profiles.
    Ppp,
    /// WireGuard peers (`/interface/wireguard/peers`, handler
    /// `[20,110]` under the `WireGuard` hierarchy).
    WireguardPeers,
    /// Simple queues (`/queue/simple`, verified alias to the
    /// `/simple/queue` catalog node `[20,9]`).
    QueueSimple,
    /// Installed packages (`/system/package`, handler `[24,23]`).
    SystemPackages,
    /// Routing tables (`/ip/route` and friends).
    Routing,
    /// Firewall rule tables.
    Firewall,
}

impl DomainId {
    /// Every domain module (menu inventory contract: each entry
    /// maps to exactly one canonical catalog path; the three
    /// interface-family modules intentionally share `/interface`
    /// and filter by subtype predicate — see `list_wireless_*` /
    /// `list_ppp_*`).
    pub const ALL: &[DomainId] = &[
        DomainId::Interfaces,
        DomainId::SystemIdentity,
        DomainId::SystemResource,
        DomainId::SystemClock,
        DomainId::IpAddresses,
        DomainId::Arp,
        DomainId::DhcpServers,
        DomainId::DhcpClients,
        DomainId::DhcpLeases,
        DomainId::Wireless,
        DomainId::Ppp,
        DomainId::WireguardPeers,
        DomainId::QueueSimple,
        DomainId::SystemPackages,
        DomainId::Routing,
        DomainId::Firewall,
    ];

    /// Catalog API path this domain reads (resolved live, not baked
    /// as a handler address).
    pub fn path(&self) -> &'static str {
        match self {
            DomainId::Interfaces | DomainId::Wireless | DomainId::Ppp => "/interface",
            DomainId::WireguardPeers => "/interface/wireguard/peers",
            DomainId::QueueSimple => "/queue/simple",
            DomainId::SystemPackages => "/system/package",
            DomainId::SystemIdentity => "/system/identity",
            DomainId::SystemResource => "/system/resource",
            DomainId::SystemClock => "/system/clock",
            DomainId::IpAddresses => "/ip/address",
            DomainId::Arp => "/ip/arp",
            DomainId::DhcpServers => "/ip/dhcp-server",
            DomainId::DhcpClients => "/ip/dhcp-client",
            DomainId::DhcpLeases => "/ip/dhcp-server/lease",
            DomainId::Routing => "/ip/route",
            DomainId::Firewall => "/ip/firewall/filter",
        }
    }
}

/// One read-only listing request against the JG catalog.
/// Filtering/sorting/selection beyond the native getall are local
/// operations on returned records (see the `filter_*` helpers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadQuery {
    /// Catalog API path (`/interface`, `/ip/address`, …).
    pub path: String,
    /// Hard cap on collected records (clamped to 4096 by the engine).
    pub max_records: usize,
}

impl ReadQuery {
    /// Query with the default record cap.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            max_records: 1024,
        }
    }

    /// Query with an explicit record cap.
    pub fn with_limit(path: impl Into<String>, max_records: usize) -> Self {
        Self {
            path: path.into(),
            max_records,
        }
    }
}

/// Diagnostic categories for domain results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    /// No handler in the live catalog resolves this path.
    UnsupportedHandler,
    /// Collection stopped early (bound/timeout); result is partial.
    PartialResults,
    /// Collection budget expired before completion was confirmed.
    TimedOut,
    /// Collection ended without a positively confirmed terminator.
    CompletionUnknown,
    /// A referenced object could not be resolved.
    UnresolvedReference,
    /// Informational collection detail (for example pagination).
    Info,
    /// Transport/protocol failure while reading.
    ReadFailed,
}

/// One structured diagnostic attached to a domain result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainDiagnostic {
    /// Category.
    pub kind: DiagnosticKind,
    /// Human-readable detail (path/handler preserved verbatim).
    pub message: String,
}

impl DomainDiagnostic {
    fn new(kind: DiagnosticKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Lifecycle outcome of one native collection. `Complete` is only
/// assigned on positively established completion evidence (terminal
/// reply, last-page signal, or the established idle-after-records
/// behaviour); every other end keeps its records and its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionStatus {
    /// Collection positively ran to completion within bounds.
    Complete,
    /// Records were collected but a bound stopped the read early.
    Partial,
    /// The collection budget expired before completion.
    TimedOut,
    /// No handler resolves the path in the live catalog.
    Unsupported,
    /// A protocol/transport failure stopped the read.
    Failed,
    /// The read ended without a confirmed terminator (for example
    /// the reply channel closed); zero records here is **not** a
    /// verified empty result.
    CompletionUnknown,
}

impl CollectionStatus {
    /// Map a raw multiplexer collection end to a domain status.
    /// `record_count` distinguishes unknown completion (zero
    /// records) from partial data (records preserved).
    pub(crate) fn from_raw_end(end: &crate::m2_session::RawGetallEnd, record_count: usize) -> Self {
        use crate::m2_session::RawGetallEnd;
        if end.is_confirmed() {
            return CollectionStatus::Complete;
        }
        match end {
            RawGetallEnd::Done | RawGetallEnd::LastPage | RawGetallEnd::IdleAfterRecords => {
                CollectionStatus::Complete
            }
            RawGetallEnd::TimedOut => CollectionStatus::TimedOut,
            RawGetallEnd::RecordLimit | RawGetallEnd::PageLimit | RawGetallEnd::FormattedRow => {
                CollectionStatus::Partial
            }
            RawGetallEnd::ChannelClosed => {
                if record_count == 0 {
                    CollectionStatus::CompletionUnknown
                } else {
                    CollectionStatus::Partial
                }
            }
            RawGetallEnd::Trap(_) | RawGetallEnd::Failed(_) => CollectionStatus::Failed,
        }
    }

    /// Short machine-stable reason text for diagnostics.
    pub(crate) fn reason(&self, end: &crate::m2_session::RawGetallEnd) -> String {
        use crate::m2_session::RawGetallEnd;
        match end {
            RawGetallEnd::Done => String::from("terminal reply"),
            RawGetallEnd::LastPage => String::from("last page (no continuation)"),
            RawGetallEnd::IdleAfterRecords => String::from("idle after records"),
            RawGetallEnd::TimedOut => String::from("budget expired"),
            RawGetallEnd::ChannelClosed => String::from("reply channel closed"),
            RawGetallEnd::FormattedRow => String::from("formatted row on raw stream"),
            RawGetallEnd::RecordLimit => String::from("record limit reached"),
            RawGetallEnd::PageLimit => String::from("page limit reached"),
            RawGetallEnd::Trap(message) => format!("trap: {message}"),
            RawGetallEnd::Failed(message) => message.clone(),
        }
    }
}

/// Structured result of one domain listing. `complete` is only true
/// when the native collection ran to its terminator within bounds;
/// a partial result is never presented as complete.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainResult<T> {
    /// Decoded records (possibly partial when `complete` is false).
    pub records: Vec<T>,
    /// Collection ran to completion within bounds.
    pub complete: bool,
    /// Lifecycle outcome; `complete` mirrors `status == Complete`.
    pub status: CollectionStatus,
    /// Execution provenance of the underlying read.
    pub source: ExecutionSource,
    /// Resolved handler address, when one was found.
    pub handler: Option<Vec<u32>>,
    /// Non-fatal problems encountered (partial, unsupported, …).
    pub diagnostics: Vec<DomainDiagnostic>,
}

impl<T> DomainResult<T> {
    fn unsupported(path: &str) -> Self {
        Self {
            records: Vec::new(),
            complete: false,
            status: CollectionStatus::Unsupported,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::UnsupportedHandler,
                format!("no JG handler resolves {path} in the live catalog"),
            )],
        }
    }
}

/// One typed domain record: canonical fields from the JG schema plus
/// the formatted attribute row used for search/display. Unknown keys
/// are preserved with `name: None` on their `JgRecordField`.
#[derive(Debug, Clone, PartialEq)]
pub struct DomainRecord {
    /// Handler the record was read from.
    pub handler: Vec<u32>,
    /// Canonically decoded record fields.
    pub record: JgRecord,
    /// Formatted display/search row (schema names → text).
    pub attributes: RosAttributes,
    /// Clock context captured at read time (relative-date rendering).
    pub clock: Option<RouterClockContext>,
}

impl DomainRecord {
    /// First field with this API name.
    pub fn field(&self, name: &str) -> Option<&JgRecordField> {
        self.record.get(name)
    }

    /// Formatted value for an API name (schema-formatted attribute
    /// row first — MAC/interval/enum display rules apply there — then
    /// clock-aware canonical rendering).
    pub fn value(&self, name: &str) -> Option<String> {
        if let Some(text) = self.attributes.get(name) {
            return Some(text.clone());
        }
        let field = self.field(name)?;
        field
            .formatted(self.clock.as_ref())
            .or_else(|| field.value.as_string())
    }

    /// Record `.id` as decimal text, when present.
    pub fn id(&self) -> Option<String> {
        match &self.record.get_key(JG_RECORD_ID_KEY)?.value {
            crate::m2_session::JgValue::U32(v) => Some(v.to_string()),
            crate::m2_session::JgValue::U64(v) => Some(v.to_string()),
            crate::m2_session::JgValue::Str(text) => Some(text.clone()),
            _ => None,
        }
    }

    /// Numeric value for an API name (exact u64 when representable).
    pub fn u64_value(&self, name: &str) -> Option<u64> {
        match &self.field(name)?.value {
            crate::m2_session::JgValue::U32(v) => Some(u64::from(*v)),
            crate::m2_session::JgValue::U64(v) => Some(*v),
            crate::m2_session::JgValue::BigNumber(text) => text.parse::<u64>().ok(),
            crate::m2_session::JgValue::Str(text) => text.parse::<u64>().ok(),
            _ => None,
        }
    }

    /// Boolean value for an API name.
    pub fn bool_value(&self, name: &str) -> Option<bool> {
        match &self.field(name)?.value {
            crate::m2_session::JgValue::Bool(b) => Some(*b),
            crate::m2_session::JgValue::U32(v) => Some(*v != 0),
            crate::m2_session::JgValue::Str(s) => match s.as_str() {
                "true" | "yes" => Some(true),
                "false" | "no" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Build formatted attributes for one raw record message through its
/// handler schema (sibling-aware, clock-aware display layer).
fn attributes_for(
    message: &crate::m2::M2Message,
    defs: &HashMap<u32, crate::m2_session::JgFieldDef>,
    clock: Option<&RouterClockContext>,
) -> RosAttributes {
    let siblings: HashMap<u32, M2Value> = message
        .entries()
        .iter()
        .map(|item| (full_key_id(item.key), item.value.clone()))
        .collect();
    let mut row = RosAttributes::new();
    for item in message.entries() {
        if item.key.namespace == crate::m2::NS_SYSTEM {
            continue;
        }
        let name = match defs.get(&full_key_id(item.key)) {
            Some(def) => def.name.clone(),
            None => match full_key_id(item.key) {
                x if x == JG_RECORD_ID_KEY => String::from(".id"),
                0x00FE_0009 => String::from("comment"),
                full => format!("key_{full}"),
            },
        };
        row.insert(
            name,
            schema_value_string(defs, item.key, &item.value, &siblings, clock),
        );
    }
    row
}

/// WiFi registration-table alias from actual JG metadata.
///
/// The wave2 bundle declares `{name:'Registration', type:'map',
/// path:[138,4], nameval:'MAC Address', autorefresh:1000}` under the
/// `WiFi` root. The catalog label is therefore the truncated
/// `/registration`, while the API path is
/// `/interface/wifi/registration-table`. Resolve only when the
/// entry's hierarchy and nameval match that observed node; otherwise
/// the path stays unsupported.
fn wifi_registration_entry(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    if path.trim_end_matches('/') != "/interface/wifi/registration-table" {
        return None;
    }
    let entry = catalog.get_exact("/registration")?;
    // Observed handler is part of the evidence: a `/registration`
    // label with any other handler is a decoy, never this alias.
    if entry.sys_to != [138, 4] {
        return None;
    }
    let nameval_is_mac = entry
        .nameval
        .as_deref()
        .map(|value| value.to_ascii_lowercase().replace(' ', "-") == "mac-address")
        .unwrap_or(false);
    if entry
        .hierarchy
        .iter()
        .any(|ancestor| ancestor.eq_ignore_ascii_case("wifi"))
        && nameval_is_mac
    {
        Some(entry.clone())
    } else {
        None
    }
}

/// IP firewall alias from actual JG metadata.
///
/// The roteros bundle declares distinct map nodes under the
/// `Firewall` root: `Firewall Rule` `[20,3]`, `NAT Rule` `[20,5]`,
/// `Mangle Rule` `[20,7]`, and `Firewall Address List` `[20,35]`
/// (no `typeon` discriminator on these nodes; `[44,149]` is the
/// separate MPLS LDP Accept Filter). Catalog labels are truncated
/// to the node name, so resolve these API paths only when the
/// entry label, observed handler, and exact `Firewall` hierarchy
/// all match. This must run before flexible segment resolution,
/// which otherwise misassigns filter/mangle to LDP/MPLS entries.
fn firewall_entry(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    let (label, handler): (&str, &[u32]) = match path.trim_end_matches('/') {
        "/ip/firewall/filter" => ("/firewall/rule", &[20, 3]),
        "/ip/firewall/nat" => ("/nat/rule", &[20, 5]),
        "/ip/firewall/mangle" => ("/mangle/rule", &[20, 7]),
        "/ip/firewall/address-list" => ("/firewall/address/list", &[20, 35]),
        _ => return None,
    };
    // The truncated label may be won by the IPv6 bundle (`[20,42]`
    // etc.); the IP schema is then preserved by the catalog merge
    // under the hierarchy-qualified label `/firewall<label>`.
    let qualified = format!("/firewall{label}");
    for candidate in [label, qualified.as_str()] {
        if let Some(entry) = catalog.get_exact(candidate) {
            if entry.sys_to == handler
                && entry
                    .hierarchy
                    .iter()
                    .any(|ancestor| ancestor.eq_ignore_ascii_case("firewall"))
            {
                return Some(entry.clone());
            }
        }
    }
    None
}

/// Routing/log aliases from actual JG metadata.
///
/// Bundle nodes: `BGP Session` `[44,33]` and `BGP Connection`
/// `[44,34]` under the `BGP` hierarchy, `OSPF Instance` `[44,109]`
/// under `OSPF`, and `Log Entry` `[3,4]` under `Log`. Flexible
/// segment resolution misassigns these paths (BTest Sessions
/// `[29,1]` for BGP sessions, Web Proxy Connections `[96,1]` for
/// BGP connections, BGP Instances `[44,48]` for OSPF instances,
/// Logging Actions `[3,1]` for `/log`), so resolve only on the
/// truncated label + observed handler + exact hierarchy.
fn routing_entry(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    let (label, handler, ancestor): (&str, &[u32], &str) = match path.trim_end_matches('/') {
        "/routing/bgp/session" => ("/bgp/session", &[44, 33], "BGP"),
        "/routing/bgp/connection" => ("/bgp/connection", &[44, 34], "BGP"),
        "/routing/ospf/instance" => ("/ospf/instance", &[44, 109], "OSPF"),
        "/log" => ("/log/entry", &[3, 4], "Log"),
        _ => return None,
    };
    let entry = catalog.get_exact(label)?;
    if entry.sys_to == handler
        && entry
            .hierarchy
            .iter()
            .any(|item| item.eq_ignore_ascii_case(ancestor))
    {
        Some(entry.clone())
    } else {
        None
    }
}

/// Simple-queue alias from actual JG metadata.
///
/// The bundle declares the Simple Queue window as the
/// `/simple/queue` node `[20,9]` under `Queue List` (target +
/// upload/download split fields), while flexible suffix/prefix
/// resolution for `/queue/simple` picks the generic queue node
/// `[20,12]` (parent/queue-type tree fields). Resolve only on
/// label + observed handler + exact `Queue List` hierarchy.
/// Live CHR: `[20,9]` completes (0 records); no queue was
/// created to prove record contents.
fn queue_entry(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    if path.trim_end_matches('/') != "/queue/simple" {
        return None;
    }
    // v7 label wins when present; v6 catalogs carry the same
    // [20,9] simple-queue window under the hierarchy-qualified
    // label (the plain /simple/queue label there is the
    // RouterOS-Info-wrapped [103,79,20,9] entry). Both forms
    // require the plain handler + Queue List hierarchy.
    for label in ["/simple/queue", "/queue-list/simple/queue"] {
        if let Some(entry) = catalog.get_exact(label) {
            if entry.sys_to == [20, 9]
                && entry
                    .hierarchy
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case("queue list"))
            {
                return Some(entry.clone());
            }
        }
    }
    None
}

/// DHCP lease alias from catalog metadata (both generations).
///
/// Label `/dhcp/lease` handler `[23,1]` under `DHCP Server` is
/// identical on RouterOS 6.49 and 7.20 catalogs (live-verified);
/// strict resolution of `/ip/dhcp-server/lease` ties on v6, so
/// resolve only on label + observed handler + exact hierarchy.
fn dhcp_lease_entry(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    if path.trim_end_matches('/') != "/ip/dhcp-server/lease" {
        return None;
    }
    let entry = catalog.get_exact("/dhcp/lease")?;
    if entry.sys_to == [23, 1]
        && entry
            .hierarchy
            .iter()
            .any(|item| item.eq_ignore_ascii_case("dhcp server"))
    {
        Some(entry.clone())
    } else {
        None
    }
}

/// Verified catalog aliases that must win over flexible segment
/// resolution (WiFi registration and IP firewall label truncation).
///
/// Explicit alias inventory (domain path → catalog label → handler →
/// required hierarchy; all require label + observed handler + exact
/// hierarchy, decoy-tested in this module):
///
/// | Domain path | Label | Handler | Hierarchy | Live |
/// |---|---|---|---|---|
/// | /interface/wifi/registration-table | /registration | [138,4] | WiFi (+ nameval MAC Address) | CHR TimedOut/0 |
/// | /ip/firewall/filter | /firewall/rule (+qualified) | [20,3] | Firewall | CHR Complete |
/// | /ip/firewall/nat | /nat/rule (+qualified) | [20,5] | Firewall | CHR Complete |
/// | /ip/firewall/mangle | /mangle/rule (+qualified) | [20,7] | Firewall | CHR Complete |
/// | /ip/firewall/address-list | /firewall/address/list | [20,35] | Firewall | CHR Complete |
/// | /routing/bgp/session | /bgp/session | [44,33] | BGP | CHR 1 Complete |
/// | /routing/bgp/connection | /bgp/connection | [44,34] | BGP | CHR 1 Complete |
/// | /routing/ospf/instance | /ospf/instance | [44,109] | OSPF | CHR 1 Complete |
/// | /log | /log/entry | [3,4] | Log | CHR 4-page Complete |
/// | /queue/simple | /simple/queue (v7) or /queue-list/simple/queue (v6) | [20,9] | Queue List | CHR 0 Complete both |
/// | /ip/dhcp-server/lease | /dhcp/lease | [23,1] | DHCP Server | CHR6+7 same label/handler |
///
/// Decoys: BTest Sessions [29,1], Web Proxy Connections [96,1],
/// BGP Instances [44,48], Logging Actions [3,1], LDP Accept Filter
/// [44,149], IPv6 Firewall family [20,42]/[20,111]/[20,44].
fn verified_catalog_alias(catalog: &JgCatalog, path: &str) -> Option<JgEntry> {
    wifi_registration_entry(catalog, path)
        .or_else(|| firewall_entry(catalog, path))
        .or_else(|| routing_entry(catalog, path))
        .or_else(|| queue_entry(catalog, path))
        .or_else(|| dhcp_lease_entry(catalog, path))
}

/// List typed records for one catalog path via native read-only JG
/// execution. Map handlers use getall; QuickSet items use
/// get-singleton. Returns `UnsupportedCommand` when no handler
/// resolves — callers surface that as an unsupported diagnostic,
/// never as an empty-but-complete result.
pub async fn list_domain_records(
    mux: &M2Multiplexer,
    query: &ReadQuery,
) -> Result<DomainResult<DomainRecord>, BackendError> {
    let catalog = mux.jg_catalog();

    // Resolution order: exact catalog entry, then QuickSet item
    // (singletons like /system/identity that flexible stem matching
    // could otherwise mis-assign), then flexible resolve.
    let alias_entry = verified_catalog_alias(&catalog, &query.path);
    let alias_used = catalog.get_exact(&query.path).is_none() && alias_entry.is_some();
    let entry = catalog
        .get_exact(&query.path)
        .cloned()
        .or_else(|| alias_entry.clone())
        .or_else(|| {
            if catalog.item_for_path(&query.path).is_none() {
                catalog.resolve_strict(&query.path).cloned()
            } else {
                None
            }
        });
    if let Some(entry) = entry.as_ref() {
        let clock = mux.clock_context().await;
        let sys_to = entry.sys_to.clone();
        let defs = entry.fields.clone();
        let outcome = mux
            .collect_raw_getall(&sys_to, defs.clone(), query.max_records)
            .await?;
        let messages = &outcome.messages;
        let status = CollectionStatus::from_raw_end(&outcome.end, messages.len());
        let complete = status == CollectionStatus::Complete;
        let mut decoded: Vec<(JgRecord, RosAttributes)> = messages
            .iter()
            .map(|message| {
                (
                    decode_jg_record(message, sys_to.clone(), &defs),
                    attributes_for(message, &defs, clock.as_ref()),
                )
            })
            .collect();
        let mut attrs: Vec<RosAttributes> = decoded.iter().map(|(_, row)| row.clone()).collect();
        mux.resolve_dynamic_row_values(&defs, &mut attrs).await;
        let mut records = Vec::with_capacity(decoded.len());
        for ((record, _), attributes) in decoded.drain(..).zip(attrs) {
            records.push(DomainRecord {
                handler: sys_to.clone(),
                record,
                attributes,
                clock: clock.clone(),
            });
        }
        let mut diagnostics = Vec::new();
        if alias_used {
            diagnostics.push(DomainDiagnostic::new(
                DiagnosticKind::Info,
                format!(
                    "resolved {} via verified catalog alias to handler {:?}",
                    query.path, sys_to
                ),
            ));
        }
        if outcome.pages > 1 || outcome.continuation_observed {
            diagnostics.push(DomainDiagnostic::new(
                DiagnosticKind::Info,
                format!(
                    "collection for {}: {} page(s), {} record(s), continuation observed: {}",
                    query.path,
                    outcome.pages.max(1),
                    records.len(),
                    outcome.continuation_observed
                ),
            ));
        }
        if !complete {
            let reason = status.reason(&outcome.end);
            let (kind, detail) = match status {
                CollectionStatus::TimedOut => (
                    DiagnosticKind::TimedOut,
                    format!(
                        "collection for {} timed out at {} record(s); completion not confirmed ({reason})",
                        query.path,
                        records.len()
                    ),
                ),
                CollectionStatus::CompletionUnknown => (
                    DiagnosticKind::CompletionUnknown,
                    format!(
                        "collection for {} ended without a confirmed terminator at {} record(s) ({reason}); not a verified empty result",
                        query.path,
                        records.len()
                    ),
                ),
                CollectionStatus::Failed => (
                    DiagnosticKind::ReadFailed,
                    format!(
                        "collection for {} failed at {} record(s) ({reason}); collected records preserved",
                        query.path,
                        records.len()
                    ),
                ),
                _ => (
                    DiagnosticKind::PartialResults,
                    format!(
                        "collection for {} stopped at {} record(s) before completion ({reason})",
                        query.path,
                        records.len()
                    ),
                ),
            };
            diagnostics.push(DomainDiagnostic::new(kind, detail));
        }
        return Ok(DomainResult {
            records,
            complete,
            status,
            source: ExecutionSource::JgCatalog,
            handler: Some(sys_to),
            diagnostics,
        });
    }

    if let Some(item) = catalog.item_for_path(&query.path) {
        let clock = mux.clock_context().await;
        let sys_to = item.sys_to.clone();
        let defs: HashMap<u32, crate::m2_session::JgFieldDef> =
            item.fields.iter().map(|d| (d.key, d.clone())).collect();
        let (message, complete) = mux.collect_raw_singleton(&sys_to, defs.clone()).await?;
        let records = match &message {
            Some(message) => {
                let record = decode_jg_record(message, sys_to.clone(), &defs);
                let mut attrs = vec![attributes_for(message, &defs, clock.as_ref())];
                mux.resolve_dynamic_row_values(&defs, &mut attrs).await;
                vec![DomainRecord {
                    handler: sys_to.clone(),
                    record,
                    attributes: attrs.into_iter().next().unwrap_or_default(),
                    clock: clock.clone(),
                }]
            }
            None => Vec::new(),
        };
        let mut diagnostics = Vec::new();
        if !complete {
            diagnostics.push(DomainDiagnostic::new(
                DiagnosticKind::PartialResults,
                format!("singleton read for {} did not complete", query.path),
            ));
        }
        return Ok(DomainResult {
            records,
            complete,
            status: if complete {
                CollectionStatus::Complete
            } else {
                CollectionStatus::Partial
            },
            source: ExecutionSource::JgCatalog,
            handler: Some(sys_to),
            diagnostics,
        });
    }

    Err(BackendError::UnsupportedCommand)
}

/// Typed interface record over the generic interface handler.
/// Fields are read from the live schema; absent fields stay `None`
/// (never zero-filled), unknown keys remain on `record`.
#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceRecord {
    /// Record `.id` (decimal), when carried.
    pub id: Option<String>,
    /// Interface name (`name`), empty when undeclared.
    pub name: String,
    /// Interface type label (`type`).
    pub interface_type: String,
    /// MAC address (`mac-address`), formatted.
    pub mac_address: Option<String>,
    /// Configured MTU (`mtu`), formatted.
    pub mtu: Option<String>,
    /// Actual MTU (`actual-mtu`), formatted.
    pub actual_mtu: Option<String>,
    /// L2 MTU (`l2-mtu`), formatted.
    pub l2_mtu: Option<String>,
    /// Running state, when declared.
    pub running: Option<bool>,
    /// Disabled state, when declared.
    pub disabled: Option<bool>,
    /// Link-down counter text (`link-downs`), when declared.
    pub link_downs: Option<String>,
    /// RX byte counter, when declared under a byte-counter field.
    pub rx_bytes: Option<u64>,
    /// TX byte counter, when declared.
    pub tx_bytes: Option<u64>,
    /// Full typed record (unknown fields preserved).
    pub record: DomainRecord,
}

impl InterfaceRecord {
    /// Convert one generic domain record into the interface model.
    pub fn from_record(record: DomainRecord) -> Self {
        let rx = record
            .u64_value("rx-byte")
            .or_else(|| record.u64_value("rx-bytes"));
        let tx = record
            .u64_value("tx-byte")
            .or_else(|| record.u64_value("tx-bytes"));
        Self {
            id: record.id(),
            name: record.value("name").unwrap_or_default(),
            interface_type: record.value("type").unwrap_or_default(),
            mac_address: record.value("mac-address"),
            mtu: record.value("mtu"),
            actual_mtu: record.value("actual-mtu"),
            l2_mtu: record.value("l2-mtu"),
            running: record.bool_value("running"),
            disabled: record.bool_value("disabled"),
            link_downs: record.value("link-downs"),
            rx_bytes: rx,
            tx_bytes: tx,
            record,
        }
    }
}

/// List all interfaces through the catalog-resolved generic handler
/// (`/interfaces` → handler from live JG metadata, `[20,0]` on
/// RouterOS 7.20.8).
pub async fn list_interfaces(mux: &M2Multiplexer) -> DomainResult<InterfaceRecord> {
    let path = DomainId::Interfaces.path();
    match list_domain_records(mux, &ReadQuery::new(path)).await {
        Ok(domain) => {
            let catalog = mux.jg_catalog();
            let records = domain
                .records
                .into_iter()
                .map(|record| {
                    let mut iface = InterfaceRecord::from_record(record);
                    // Numeric `type` codes resolve to subtype labels
                    // declared in the catalog (Ethernet typevalue:1 …).
                    if let Ok(code) = iface.interface_type.parse::<i64>() {
                        if let Some(label) = catalog.subtype_label(code) {
                            iface.interface_type = label;
                        }
                    }
                    iface
                })
                .collect();
            DomainResult {
                records,
                complete: domain.complete,
                status: domain.status,
                source: domain.source,
                handler: domain.handler,
                diagnostics: domain.diagnostics,
            }
        }
        Err(BackendError::UnsupportedCommand) => DomainResult::unsupported(path),
        Err(err) => DomainResult {
            records: Vec::new(),
            complete: false,
            status: CollectionStatus::Failed,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::ReadFailed,
                format!("interface listing failed: {err}"),
            )],
        },
    }
}

/// Local text search over interface name/type/MAC/id (canonical
/// values only; display formatting never feeds search).
pub fn filter_interfaces<'a>(
    records: &'a [InterfaceRecord],
    text: &str,
) -> Vec<&'a InterfaceRecord> {
    let needle = text.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return records.iter().collect();
    }
    records
        .iter()
        .filter(|record| {
            record.name.to_ascii_lowercase().contains(&needle)
                || record.interface_type.to_ascii_lowercase().contains(&needle)
                || record
                    .mac_address
                    .as_deref()
                    .is_some_and(|mac| mac.to_ascii_lowercase().contains(&needle))
                || record.id.as_deref().is_some_and(|id| id.contains(&needle))
        })
        .collect()
}

/// Sort keys for local interface ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceSort {
    /// By name.
    Name,
    /// By interface type, then name.
    Type,
    /// By formatted MAC address (missing last), then name.
    Mac,
}

/// Sort interfaces locally by the chosen key (stable, missing last).
pub fn sort_interfaces(records: &mut [InterfaceRecord], key: InterfaceSort) {
    match key {
        InterfaceSort::Name => records.sort_by(|a, b| a.name.cmp(&b.name)),
        InterfaceSort::Type => records.sort_by(|a, b| {
            a.interface_type
                .cmp(&b.interface_type)
                .then_with(|| a.name.cmp(&b.name))
        }),
        InterfaceSort::Mac => records.sort_by(|a, b| match (&a.mac_address, &b.mac_address) {
            (Some(x), Some(y)) => x.cmp(y).then_with(|| a.name.cmp(&b.name)),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.name.cmp(&b.name),
        }),
    }
}

/// Bytes-per-second between two counter samples. `None` on reset or
/// wraparound (counter decreased), zero elapsed, or missing samples —
/// rates are never fabricated from a single reading.
pub fn counter_rate(previous: u64, current: u64, elapsed_secs: f64) -> Option<f64> {
    if elapsed_secs <= 0.0 || current < previous {
        return None;
    }
    Some((current - previous) as f64 / elapsed_secs)
}

/// System identity singleton (`/system/identity` item window).
#[derive(Debug, Clone, PartialEq)]
pub struct SystemIdentity {
    /// Router identity name, when read.
    pub name: Option<String>,
    /// Full typed record, when read.
    pub record: Option<DomainRecord>,
}

/// System resource singleton (`/system/resource` item `[24,2]` on
/// 7.20.8, resolved through the catalog at runtime).
#[derive(Debug, Clone, PartialEq)]
pub struct SystemResource {
    /// Formatted uptime text.
    pub uptime: Option<String>,
    /// Jiffies counter (hundredths), when carried.
    pub jiffies: Option<i64>,
    /// CPU model string.
    pub cpu: Option<String>,
    /// CPU count.
    pub cpu_count: Option<String>,
    /// CPU load percent text.
    pub cpu_load: Option<String>,
    /// Free memory (bytes; kbytes wire already converted).
    pub free_memory: Option<String>,
    /// Total memory (bytes).
    pub total_memory: Option<String>,
    /// Free HDD space (bytes).
    pub free_hdd_space: Option<String>,
    /// Total HDD size (bytes).
    pub total_hdd_size: Option<String>,
    /// RouterOS version string.
    pub version: Option<String>,
    /// Board name.
    pub board_name: Option<String>,
    /// Architecture name.
    pub architecture_name: Option<String>,
    /// Full typed record, when read.
    pub record: Option<DomainRecord>,
}

/// System clock singleton (`/system/clock` item `[24,0]`).
#[derive(Debug, Clone, PartialEq)]
pub struct SystemClockInfo {
    /// Router time-of-day text (`HH:MM:SS`).
    pub time: Option<String>,
    /// Router date text (`yyyy-MM-dd`).
    pub date: Option<String>,
    /// GMT offset text (`±HH:MM`).
    pub gmt_offset: Option<String>,
    /// Time zone name, when resolved.
    pub time_zone_name: Option<String>,
    /// Whole-clock epoch seconds (router frame, key 7), when read.
    pub router_now_epoch: Option<i64>,
    /// Derived clock context (boot epoch etc.), when available.
    pub clock: Option<RouterClockContext>,
    /// Full typed record, when read.
    pub record: Option<DomainRecord>,
}

async fn singleton_record(
    mux: &M2Multiplexer,
    domain: DomainId,
) -> DomainResult<Option<DomainRecord>> {
    let path = domain.path();
    match list_domain_records(mux, &ReadQuery::new(path)).await {
        Ok(result) => DomainResult {
            records: vec![result.records.into_iter().next()],
            complete: result.complete,
            status: result.status,
            source: result.source,
            handler: result.handler,
            diagnostics: result.diagnostics,
        },
        Err(BackendError::UnsupportedCommand) => DomainResult::unsupported(path),
        Err(err) => DomainResult {
            records: vec![None],
            complete: false,
            status: CollectionStatus::Failed,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::ReadFailed,
                format!("{path} read failed: {err}"),
            )],
        },
    }
}

/// Read the system identity singleton.
pub async fn system_identity(mux: &M2Multiplexer) -> DomainResult<SystemIdentity> {
    let result = singleton_record(mux, DomainId::SystemIdentity).await;
    let record = result.records.into_iter().next().flatten();
    DomainResult {
        records: vec![SystemIdentity {
            // The identity item declares its value field as
            // `{name:'Identity',type:'string',id:'sc'}`.
            name: record
                .as_ref()
                .and_then(|r| r.value("identity").or_else(|| r.value("name"))),
            record,
        }],
        complete: result.complete,
        status: result.status,
        source: result.source,
        handler: result.handler,
        diagnostics: result.diagnostics,
    }
}

/// Read the system resource singleton.
pub async fn system_resource(mux: &M2Multiplexer) -> DomainResult<SystemResource> {
    let result = singleton_record(mux, DomainId::SystemResource).await;
    let record = result.records.into_iter().next().flatten();
    let get = |name: &str| record.as_ref().and_then(|r| r.value(name));
    DomainResult {
        records: vec![SystemResource {
            uptime: get("uptime"),
            jiffies: record
                .as_ref()
                .and_then(|r| r.u64_value("jiffies"))
                .and_then(|v| i64::try_from(v).ok()),
            cpu: get("cpu"),
            cpu_count: get("cpu-count"),
            cpu_load: get("cpu-load"),
            free_memory: get("free-memory"),
            total_memory: get("total-memory"),
            free_hdd_space: get("free-hdd-space"),
            total_hdd_size: get("total-hdd-size"),
            version: get("version"),
            board_name: get("board-name"),
            architecture_name: get("architecture-name"),
            record,
        }],
        complete: result.complete,
        status: result.status,
        source: result.source,
        handler: result.handler,
        diagnostics: result.diagnostics,
    }
}

/// Read the system clock singleton plus derived clock context.
pub async fn system_clock(mux: &M2Multiplexer) -> DomainResult<SystemClockInfo> {
    let result = singleton_record(mux, DomainId::SystemClock).await;
    let record = result.records.into_iter().next().flatten();
    let clock = mux.cached_clock_context();
    DomainResult {
        records: vec![SystemClockInfo {
            time: record.as_ref().and_then(|r| r.value("time")),
            date: record.as_ref().and_then(|r| r.value("date")),
            gmt_offset: record.as_ref().and_then(|r| r.value("gmt-offset")),
            time_zone_name: record.as_ref().and_then(|r| r.value("time-zone-name")),
            router_now_epoch: clock.as_ref().and_then(|c| c.router_now_epoch),
            clock,
            record,
        }],
        complete: result.complete,
        status: result.status,
        source: result.source,
        handler: result.handler,
        diagnostics: result.diagnostics,
    }
}

/// Generic typed listing for IP/DHCP/routing/firewall paths with
/// honest unsupported reporting.
pub async fn list_path_records(
    mux: &M2Multiplexer,
    domain: DomainId,
) -> DomainResult<DomainRecord> {
    let path = domain.path();
    match list_domain_records(mux, &ReadQuery::new(path)).await {
        Ok(result) => result,
        Err(BackendError::UnsupportedCommand) => DomainResult::unsupported(path),
        Err(err) => DomainResult {
            records: Vec::new(),
            complete: false,
            status: CollectionStatus::Failed,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::ReadFailed,
                format!("{path} read failed: {err}"),
            )],
        },
    }
}

/// IP addresses (`/ip/address`).
pub async fn list_ip_addresses(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::IpAddresses).await
}

/// ARP table (`/ip/arp`).
pub async fn list_arp(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::Arp).await
}

/// DHCP servers (`/ip/dhcp-server`).
pub async fn list_dhcp_servers(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::DhcpServers).await
}

/// DHCP clients (`/ip/dhcp-client`).
pub async fn list_dhcp_clients(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::DhcpClients).await
}

/// DHCP leases (`/ip/dhcp-server/lease`).
pub async fn list_dhcp_leases(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::DhcpLeases).await
}

/// Wireless subtype predicate over the live `type` label (catalog
/// subtype labels such as `wifi` from wave2 typevalue 68, or
/// `wireless` from older RouterOS generations).
pub fn is_wireless_interface_type(interface_type: &str) -> bool {
    let kind = interface_type.to_ascii_lowercase();
    kind.contains("wireless") || kind.contains("wifi")
}

/// PPP-family subtype predicate over the live `type` label.
pub fn is_ppp_interface_type(interface_type: &str) -> bool {
    let kind = interface_type.to_ascii_lowercase();
    ["ppp", "pppoe", "l2tp", "pptp", "sstp", "ovpn"]
        .iter()
        .any(|prefix| kind.contains(prefix))
}

/// WireGuard subtype predicate over the live `type` label
/// (catalog `/interface` typevalue 70 → `wireguard`).
pub fn is_wireguard_interface_type(interface_type: &str) -> bool {
    interface_type.eq_ignore_ascii_case("wireguard")
}

/// Wireless interfaces: interface records whose live `type` value
/// denotes wireless (no invented types).
pub async fn list_wireless_interfaces(mux: &M2Multiplexer) -> DomainResult<InterfaceRecord> {
    let mut result = list_interfaces(mux).await;
    result
        .records
        .retain(|record| is_wireless_interface_type(&record.interface_type));
    result
}

/// PPP interfaces: interface records whose live `type` denotes a
/// PPP-family tunnel.
pub async fn list_ppp_interfaces(mux: &M2Multiplexer) -> DomainResult<InterfaceRecord> {
    let mut result = list_interfaces(mux).await;
    result
        .records
        .retain(|record| is_ppp_interface_type(&record.interface_type));
    result
}

/// PPP profiles (`/ppp/profile`).
pub async fn list_ppp_profiles(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    match list_domain_records(mux, &ReadQuery::new("/ppp/profile")).await {
        Ok(result) => result,
        Err(BackendError::UnsupportedCommand) => DomainResult::unsupported("/ppp/profile"),
        Err(err) => DomainResult {
            records: Vec::new(),
            complete: false,
            status: CollectionStatus::Failed,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::ReadFailed,
                format!("/ppp/profile read failed: {err}"),
            )],
        },
    }
}

/// Catalog inventory probe for a path: resolved handler when the
/// live catalog supports the path, honestly unsupported otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainInventoryItem {
    /// Probed API path.
    pub path: String,
    /// Resolved handler address, when supported.
    pub handler: Option<Vec<u32>>,
    /// Whether a handler resolves in the live catalog.
    pub supported: bool,
}

/// Inventory the given paths against the live catalog (no network).
pub fn inventory(mux: &M2Multiplexer, paths: &[&str]) -> Vec<DomainInventoryItem> {
    let catalog = mux.jg_catalog();
    paths
        .iter()
        .map(|path| {
            let handler = catalog
                .get_exact(path)
                .map(|entry| entry.sys_to.clone())
                .or_else(|| verified_catalog_alias(&catalog, path).map(|entry| entry.sys_to))
                .or_else(|| catalog.item_for_path(path).map(|item| item.sys_to.clone()))
                .or_else(|| {
                    catalog
                        .resolve_strict(path)
                        .map(|entry| entry.sys_to.clone())
                });
            DomainInventoryItem {
                path: (*path).to_string(),
                supported: handler.is_some(),
                handler,
            }
        })
        .collect()
}

/// Routing paths inventoried by default.
pub const ROUTING_PATHS: &[&str] = &[
    "/ip/route",
    "/ip/rule",
    "/routing/table",
    "/routing/ospf/instance",
    "/routing/bgp/instance",
];

/// Firewall paths inventoried by default.
pub const FIREWALL_PATHS: &[&str] = &[
    "/ip/firewall/filter",
    "/ip/firewall/nat",
    "/ip/firewall/mangle",
    "/ip/firewall/address-list",
    "/ipv6/firewall/filter",
];

/// Routes (`/ip/route`).
pub async fn list_routes(mux: &M2Multiplexer) -> DomainResult<DomainRecord> {
    list_path_records(mux, DomainId::Routing).await
}

/// Route-anchor subtype discriminator values from JG metadata: the
/// generic `route` anchor (`[44,21]`, `typeon:'rtype'`) is inherited
/// by the IPv4 `Routes` window with `typevalue:2` and the IPv6
/// `Routes6` window with `typevalue:3`.
pub const ROUTE_RTYPE_IPV4: u64 = 2;
/// IPv6 route subtype discriminator (`Routes6` typevalue).
pub const ROUTE_RTYPE_IPV6: u64 = 3;

/// Raw `rtype` discriminator of a route-anchor record, when present.
pub fn route_rtype(record: &DomainRecord) -> Option<u64> {
    record.u64_value("rtype")
}

/// True only for positively identified IPv6 routes (`rtype == 3`).
/// Unknown or missing subtypes are never classified as IPv6.
pub fn is_ipv6_route_record(record: &DomainRecord) -> bool {
    route_rtype(record) == Some(ROUTE_RTYPE_IPV6)
}

/// True only for positively identified IPv4 routes (`rtype == 2`).
pub fn is_ipv4_route_record(record: &DomainRecord) -> bool {
    route_rtype(record) == Some(ROUTE_RTYPE_IPV4)
}

/// Filter a route-anchor listing down to IPv6 routes. Collection
/// status and diagnostics are preserved: filtering never upgrades
/// an incomplete collection into a complete one.
pub fn filter_ipv6_routes(mut result: DomainResult<DomainRecord>) -> DomainResult<DomainRecord> {
    result.records.retain(is_ipv6_route_record);
    result
}

/// Firewall rules for one chain path (`/ip/firewall/filter` etc.).
pub async fn list_firewall(mux: &M2Multiplexer, chain_path: &str) -> DomainResult<DomainRecord> {
    match list_domain_records(mux, &ReadQuery::new(chain_path)).await {
        Ok(result) => result,
        Err(BackendError::UnsupportedCommand) => DomainResult::unsupported(chain_path),
        Err(err) => DomainResult {
            records: Vec::new(),
            complete: false,
            status: CollectionStatus::Failed,
            source: ExecutionSource::JgCatalog,
            handler: None,
            diagnostics: vec![DomainDiagnostic::new(
                DiagnosticKind::ReadFailed,
                format!("{chain_path} read failed: {err}"),
            )],
        },
    }
}

/// Find a record by its `.id` decimal text (exact match; display
/// names are never assumed unique).
pub fn find_by_id<'a>(records: &'a [DomainRecord], id: &str) -> Option<&'a DomainRecord> {
    records
        .iter()
        .find(|record| record.id().as_deref() == Some(id))
}

/// Resolve an interface reference (stored `.id` number or exact
/// interface name) against loaded interfaces. Unresolved stays
/// unresolved — no arbitrary nearest match.
pub fn resolve_interface_ref<'a>(
    interfaces: &'a [InterfaceRecord],
    value: &str,
) -> Option<&'a InterfaceRecord> {
    interfaces
        .iter()
        .find(|record| record.id.as_deref() == Some(value))
        .or_else(|| interfaces.iter().find(|record| record.name == value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m2::M2Key;
    use crate::m2_session::{JgCatalog, JgFieldDef};
    use std::sync::{Arc, Mutex};

    fn sample_record() -> DomainRecord {
        let mut defs: HashMap<u32, JgFieldDef> = HashMap::new();
        for (key, name, ui) in [
            (0x0001_0006, "name", "string"),
            (0x0001_0001, "type", "number"),
            (0x0000_03E9, "mac-address", "macaddr"),
            (0x0001_000E, "running", "flag"),
            (0x0001_0064, "mtu", "number"),
        ] {
            let mut def = JgFieldDef::named(key, name);
            def.ui_type = String::from(ui);
            defs.insert(key, def);
        }
        let mut internal = JgFieldDef::named(0x0000_03EA, "arp");
        internal.ui_type = String::from("enm");
        internal.options =
            crate::m2_session::JgOptionSource::Static(crate::m2_session::JgEnumDefinition {
                variants: vec![crate::m2_session::JgEnumVariant {
                    value: crate::m2_session::JgEnumValue::Number(0),
                    label: String::from("enabled"),
                }],
                filters: Vec::new(),
            });
        defs.insert(0x0000_03EA, internal);
        let mut message = crate::m2::M2Message::new();
        message
            .push(M2Key::new(0xFE, 1), M2Value::U32(7))
            .push(M2Key::new(1, 6), M2Value::Str(String::from("ether1")))
            .push(M2Key::new(1, 1), M2Value::U32(6))
            .push(
                M2Key::new(0, 0x03E9),
                M2Value::Raw(vec![0x52, 0x54, 0x00, 0xBB, 0x00, 0x01]),
            )
            .push(M2Key::new(1, 0x0E), M2Value::U32(1))
            .push(M2Key::new(1, 0x64), M2Value::U32(1500))
            .push(M2Key::new(0, 0x7777), M2Value::Str(String::from("keepme")));
        let record = decode_jg_record(&message, vec![20, 0], &defs);
        let attributes = attributes_for(&message, &defs, None);
        DomainRecord {
            handler: vec![20, 0],
            record,
            attributes,
            clock: None,
        }
    }

    #[test]
    fn interface_model_from_typed_record() {
        let record = sample_record();
        let iface = InterfaceRecord::from_record(record.clone());
        assert_eq!(iface.id.as_deref(), Some("7"));
        assert_eq!(iface.name, "ether1");
        assert_eq!(iface.mac_address.as_deref(), Some("52:54:00:BB:00:01"));
        assert_eq!(iface.mtu.as_deref(), Some("1500"));
        assert_eq!(iface.running, Some(true));
        assert_eq!(iface.disabled, None, "absent fields stay absent");
        // Unknown wire field preserved with numeric identity.
        let unknown = record
            .record
            .get_key(0x7777)
            .expect("unknown key preserved");
        assert_eq!(unknown.name, None);
        assert_eq!(unknown.value.as_string().as_deref(), Some("keepme"));
        assert_eq!(
            record.attributes.get("key_30583").map(String::as_str),
            Some("keepme")
        );
    }

    #[test]
    fn interface_filter_sort_and_rates() {
        let mut a = InterfaceRecord::from_record(sample_record());
        let mut b = a.clone();
        b.name = String::from("bridge1");
        b.interface_type = String::from("bridge");
        b.mac_address = None;
        a.interface_type = String::from("ether");
        let records = vec![b.clone(), a.clone()];
        let hits = filter_interfaces(&records, "ETHER");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "ether1");
        assert_eq!(filter_interfaces(&records, "52:54").len(), 1);
        assert_eq!(filter_interfaces(&records, "").len(), 2);
        let mut sorted = records.clone();
        sort_interfaces(&mut sorted, InterfaceSort::Name);
        assert_eq!(sorted[0].name, "bridge1");
        sort_interfaces(&mut sorted, InterfaceSort::Mac);
        assert_eq!(sorted[0].name, "ether1", "missing MAC sorts last");
        assert_eq!(counter_rate(1000, 3000, 2.0), Some(1000.0));
        assert_eq!(counter_rate(3000, 1000, 2.0), None, "reset stays unrated");
        assert_eq!(counter_rate(0, 100, 0.0), None);
    }

    #[tokio::test]
    async fn inventory_reports_supported_and_missing() {
        let (client, _server) = tokio::io::duplex(4096);
        let jg = Arc::new(Mutex::new(JgCatalog::new()));
        {
            let mut catalog = jg.lock().unwrap();
            catalog.insert("/interface", vec![20, 0], HashMap::new());
        }
        let mux = M2Multiplexer::start(
            client,
            Vec::new(),
            None,
            Arc::new(Mutex::new(crate::m2::M2Catalog::new())),
            jg,
        );
        let items = inventory(&mux, &["/interface/print", "/ip/address", "/no/such/path"]);
        assert_eq!(items[0].handler.as_deref(), Some([20, 0].as_slice()));
        assert!(items[0].supported);
        assert!(!items[1].supported && items[1].handler.is_none());
        assert!(!items[2].supported);
        // Unsupported listing is an error, never a complete empty result.
        let err = list_domain_records(&mux, &ReadQuery::new("/no/such/path"))
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::UnsupportedCommand));
    }

    #[test]
    fn domain_id_all_paths_documented_sharing() {
        // Menu inventory contract: every DomainId maps to one
        // canonical path; only the interface family shares, by
        // documented subtype filtering (never by handler guessing).
        assert_eq!(DomainId::ALL.len(), 16);
        let mut paths: Vec<&str> = Vec::new();
        for id in DomainId::ALL {
            let path = id.path();
            assert!(path.starts_with('/'), "{id:?} path must be absolute");
            match id {
                DomainId::Interfaces | DomainId::Wireless | DomainId::Ppp => {
                    assert_eq!(path, "/interface", "{id:?} shares /interface by design")
                }
                _ => {
                    assert!(!paths.contains(&path), "{path} claimed by two modules");
                    paths.push(path);
                }
            }
        }
    }

    #[tokio::test]
    async fn inventory_ambiguous_tie_is_unsupported_not_wrong_handler() {
        let (client, _server) = tokio::io::duplex(4096);
        let jg = Arc::new(Mutex::new(JgCatalog::new()));
        {
            let mut catalog = jg.lock().unwrap();
            catalog.insert("/ip/address", vec![20, 1], HashMap::new());
            catalog.insert("/ipv6/address", vec![20, 37], HashMap::new());
        }
        let mux = M2Multiplexer::start(
            client,
            Vec::new(),
            None,
            Arc::new(Mutex::new(crate::m2::M2Catalog::new())),
            jg,
        );
        // Bare `/address` ties both address handlers: inventory must
        // report unsupported, never silently pick one family's data.
        let items = inventory(&mux, &["/address"]);
        assert!(!items[0].supported && items[0].handler.is_none());
        let err = list_domain_records(&mux, &ReadQuery::new("/address"))
            .await
            .unwrap_err();
        assert!(matches!(err, BackendError::UnsupportedCommand));
        // Qualified paths still resolve to their own family.
        let items = inventory(&mux, &["/ip/address", "/ipv6/address"]);
        assert_eq!(items[0].handler.as_deref(), Some([20, 1].as_slice()));
        assert_eq!(items[1].handler.as_deref(), Some([20, 37].as_slice()));
    }

    #[test]
    fn wifi_registration_alias_requires_wave2_evidence() {
        fn entry(hierarchy: &[&str], nameval: Option<&str>) -> JgEntry {
            JgEntry {
                sys_to: vec![138, 4],
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: nameval.map(str::to_string),
                autorefresh: Some(1000),
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        catalog.insert_entry(
            "/registration",
            entry(&["WiFi", "Registration"], Some("MAC Address")),
        );
        let resolved =
            wifi_registration_entry(&catalog, "/interface/wifi/registration-table").unwrap();
        assert_eq!(resolved.sys_to, vec![138, 4]);
        assert!(
            wifi_registration_entry(&catalog, "/interface/wireless/registration-table").is_none()
        );

        let mut unproven = JgCatalog::new();
        unproven.insert_entry("/registration", entry(&["Other"], Some("MAC Address")));
        assert!(wifi_registration_entry(&unproven, "/interface/wifi/registration-table").is_none());
        let mut unnamed = JgCatalog::new();
        unnamed.insert_entry("/registration", entry(&["WiFi"], Some("Name")));
        assert!(wifi_registration_entry(&unnamed, "/interface/wifi/registration-table").is_none());
    }

    #[test]
    fn firewall_alias_uses_verified_hierarchy_not_flexible_segments() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: Some(2000),
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        catalog.insert_entry("/firewall/rule", entry(&[20, 3], &["Firewall"]));
        catalog.insert_entry("/nat/rule", entry(&[20, 5], &["Firewall"]));
        catalog.insert_entry("/mangle/rule", entry(&[20, 7], &["Firewall"]));
        catalog.insert_entry("/firewall/address/list", entry(&[20, 35], &["Firewall"]));
        catalog.insert_entry("/ldp/accept/filter", entry(&[44, 149], &["MPLS"]));
        catalog.insert_entry("/mpls/mangle", entry(&[20, 127], &["MPLS"]));

        let cases = [
            ("/ip/firewall/filter", vec![20, 3]),
            ("/ip/firewall/nat", vec![20, 5]),
            ("/ip/firewall/mangle", vec![20, 7]),
            ("/ip/firewall/address-list", vec![20, 35]),
        ];
        for (path, handler) in cases {
            let resolved = verified_catalog_alias(&catalog, path)
                .unwrap_or_else(|| panic!("{path} must resolve by verified alias"));
            assert_eq!(resolved.sys_to, handler, "{path}");
        }

        // Same truncated label from the IPv6 bundle must not satisfy
        // the IP firewall alias (no cross-family contamination).
        let mut ipv6 = JgCatalog::new();
        ipv6.insert_entry("/firewall/rule", entry(&[20, 42], &["IPv6 Firewall"]));
        assert!(verified_catalog_alias(&ipv6, "/ip/firewall/filter").is_none());
        // The catalog merge preserves the IP loser schema under the
        // hierarchy-qualified label; that entry must resolve.
        ipv6.insert_entry("/firewall/firewall/rule", entry(&[20, 3], &["Firewall"]));
        let resolved = verified_catalog_alias(&ipv6, "/ip/firewall/filter").unwrap();
        assert_eq!(resolved.sys_to, vec![20, 3]);
    }

    #[test]
    fn collection_status_mapping_preserves_empty_vs_unknown() {
        use crate::m2_session::RawGetallEnd;
        let cases = [
            (RawGetallEnd::Done, 0, CollectionStatus::Complete),
            (RawGetallEnd::LastPage, 0, CollectionStatus::Complete),
            (
                RawGetallEnd::IdleAfterRecords,
                3,
                CollectionStatus::Complete,
            ),
            (RawGetallEnd::TimedOut, 0, CollectionStatus::TimedOut),
            (RawGetallEnd::TimedOut, 2, CollectionStatus::TimedOut),
            (RawGetallEnd::RecordLimit, 2, CollectionStatus::Partial),
            (RawGetallEnd::PageLimit, 2, CollectionStatus::Partial),
            (RawGetallEnd::FormattedRow, 1, CollectionStatus::Partial),
            (
                RawGetallEnd::ChannelClosed,
                0,
                CollectionStatus::CompletionUnknown,
            ),
            (RawGetallEnd::ChannelClosed, 2, CollectionStatus::Partial),
            (
                RawGetallEnd::Trap(String::from("boom")),
                1,
                CollectionStatus::Failed,
            ),
            (
                RawGetallEnd::Failed(String::from("closed")),
                0,
                CollectionStatus::Failed,
            ),
        ];
        for (end, count, expected) in cases {
            assert_eq!(
                CollectionStatus::from_raw_end(&end, count),
                expected,
                "{end:?} with {count} record(s)"
            );
        }
    }

    #[test]
    fn ipv6_route_filter_uses_rtype_subtype_strictly() {
        fn route_record(rtype: Option<u32>) -> DomainRecord {
            let defs: HashMap<u32, JgFieldDef> =
                HashMap::from([(0x0001_0081, JgFieldDef::named(0x0001_0081, "rtype"))]);
            let mut message = crate::m2::M2Message::new();
            message.push(M2Key::new(0xFE, 1), M2Value::U32(7));
            if let Some(value) = rtype {
                message.push(M2Key::new(1, 0x81), M2Value::U32(value));
            }
            let record = decode_jg_record(&message, vec![44, 21], &defs);
            DomainRecord {
                handler: vec![44, 21],
                record,
                attributes: attributes_for(&message, &defs, None),
                clock: None,
            }
        }
        let v4 = route_record(Some(2));
        let v6 = route_record(Some(3));
        let unknown = route_record(Some(999));
        let missing = route_record(None);
        assert!(is_ipv4_route_record(&v4) && !is_ipv6_route_record(&v4));
        assert!(is_ipv6_route_record(&v6) && !is_ipv4_route_record(&v6));
        assert!(
            !is_ipv6_route_record(&unknown),
            "unknown subtype is not IPv6"
        );
        assert!(
            !is_ipv6_route_record(&missing),
            "missing subtype is not IPv6"
        );

        let mixed = DomainResult {
            records: vec![v4, v6, unknown, missing],
            complete: true,
            status: CollectionStatus::Complete,
            source: ExecutionSource::JgCatalog,
            handler: Some(vec![44, 21]),
            diagnostics: Vec::new(),
        };
        let filtered = filter_ipv6_routes(mixed);
        assert_eq!(filtered.records.len(), 1);
        assert!(is_ipv6_route_record(&filtered.records[0]));
        assert_eq!(filtered.status, CollectionStatus::Complete);
        assert!(filtered.complete);
    }

    #[test]
    fn routing_alias_uses_verified_hierarchy_not_flexible_segments() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        catalog.insert_entry("/bgp/session", entry(&[44, 33], &["BGP"]));
        catalog.insert_entry("/bgp/connection", entry(&[44, 34], &["BGP"]));
        catalog.insert_entry("/ospf/instance", entry(&[44, 109], &["OSPF"]));
        catalog.insert_entry("/log/entry", entry(&[3, 4], &["Log"]));
        // Decoys that flexible segment resolution prefers today.
        catalog.insert_entry("/sessions", entry(&[29, 1], &["BTest Server"]));
        catalog.insert_entry("/connections", entry(&[96, 1], &["Web Proxy"]));
        catalog.insert_entry("/instance", entry(&[44, 48], &["BGP"]));

        let cases = [
            ("/routing/bgp/session", vec![44, 33]),
            ("/routing/bgp/connection", vec![44, 34]),
            ("/routing/ospf/instance", vec![44, 109]),
            ("/log", vec![3, 4]),
        ];
        for (path, handler) in cases {
            let resolved = verified_catalog_alias(&catalog, path)
                .unwrap_or_else(|| panic!("{path} must resolve by verified alias"));
            assert_eq!(resolved.sys_to, handler, "{path}");
        }

        // Wrong hierarchy at the same label must not satisfy the alias.
        let mut wrong = JgCatalog::new();
        wrong.insert_entry("/bgp/session", entry(&[29, 1], &["BTest Server"]));
        assert!(verified_catalog_alias(&wrong, "/routing/bgp/session").is_none());
    }

    #[test]
    fn alias_decoys_wrong_handler_or_wrong_hierarchy_never_resolve() {
        fn entry(sys_to: &[u32], hierarchy: &[&str], nameval: Option<&str>) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: nameval.map(str::to_string),
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        // (path, label, correct handler, correct hierarchy)
        let cases: &[(&str, &str, &[u32], &[&str])] = &[
            ("/routing/bgp/session", "/bgp/session", &[44, 33], &["BGP"]),
            (
                "/routing/bgp/connection",
                "/bgp/connection",
                &[44, 34],
                &["BGP"],
            ),
            (
                "/routing/ospf/instance",
                "/ospf/instance",
                &[44, 109],
                &["OSPF"],
            ),
            ("/log", "/log/entry", &[3, 4], &["Log"]),
            (
                "/ip/firewall/filter",
                "/firewall/rule",
                &[20, 3],
                &["Firewall"],
            ),
            ("/ip/firewall/nat", "/nat/rule", &[20, 5], &["Firewall"]),
            (
                "/ip/firewall/mangle",
                "/mangle/rule",
                &[20, 7],
                &["Firewall"],
            ),
            (
                "/ip/firewall/address-list",
                "/firewall/address/list",
                &[20, 35],
                &["Firewall"],
            ),
        ];
        for (path, label, handler, hierarchy) in cases {
            // Correct label + correct handler + wrong hierarchy.
            let mut wrong_hierarchy = JgCatalog::new();
            wrong_hierarchy.insert_entry(*label, entry(handler, &["Decoy"], None));
            assert!(
                verified_catalog_alias(&wrong_hierarchy, path).is_none(),
                "{path}: correct handler with wrong hierarchy must not resolve"
            );
            // Correct label + correct hierarchy + wrong handler.
            let mut wrong_handler = JgCatalog::new();
            wrong_handler.insert_entry(*label, entry(&[999, 999], hierarchy, None));
            assert!(
                verified_catalog_alias(&wrong_handler, path).is_none(),
                "{path}: correct hierarchy with wrong handler must not resolve"
            );
            // Correct triple resolves, also as hierarchy-qualified
            // firewall alternate (`/firewall<label>`).
            let mut correct = JgCatalog::new();
            correct.insert_entry(*label, entry(handler, hierarchy, None));
            let resolved = verified_catalog_alias(&correct, path)
                .unwrap_or_else(|| panic!("{path} must resolve by verified alias"));
            assert_eq!(resolved.sys_to.as_slice(), *handler, "{path}");
        }
        // WiFi registration: handler is part of the evidence too.
        let mut decoy = JgCatalog::new();
        decoy.insert_entry(
            "/registration",
            entry(&[138, 99], &["WiFi"], Some("MAC Address")),
        );
        assert!(
            verified_catalog_alias(&decoy, "/interface/wifi/registration-table").is_none(),
            "wrong handler at /registration must not resolve"
        );
    }

    #[test]
    fn alias_resolution_independent_of_insertion_order() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let entries: Vec<(&str, &[u32], &[&str])> = vec![
            ("/bgp/session", &[44, 33], &["BGP"]),
            ("/bgp/connection", &[44, 34], &["BGP"]),
            ("/ospf/instance", &[44, 109], &["OSPF"]),
            ("/log/entry", &[3, 4], &["Log"]),
            ("/firewall/rule", &[20, 3], &["Firewall"]),
            ("/nat/rule", &[20, 5], &["Firewall"]),
            ("/mangle/rule", &[20, 7], &["Firewall"]),
            ("/firewall/address/list", &[20, 35], &["Firewall"]),
            // Decoys inserted alongside the real entries.
            ("/sessions", &[29, 1], &["BTest Server"]),
            ("/connections", &[96, 1], &["Web Proxy"]),
            ("/instance", &[44, 48], &["BGP"]),
        ];
        let expectations: &[(&str, &[u32])] = &[
            ("/routing/bgp/session", &[44, 33]),
            ("/routing/bgp/connection", &[44, 34]),
            ("/routing/ospf/instance", &[44, 109]),
            ("/log", &[3, 4]),
            ("/ip/firewall/filter", &[20, 3]),
            ("/ip/firewall/nat", &[20, 5]),
            ("/ip/firewall/mangle", &[20, 7]),
            ("/ip/firewall/address-list", &[20, 35]),
        ];
        for reverse in [false, true] {
            let mut catalog = JgCatalog::new();
            let ordered: Vec<_> = if reverse {
                entries.iter().rev().collect()
            } else {
                entries.iter().collect()
            };
            for (label, handler, hierarchy) in ordered {
                catalog.insert_entry(*label, entry(handler, hierarchy));
            }
            for (path, handler) in expectations {
                let resolved = verified_catalog_alias(&catalog, path)
                    .unwrap_or_else(|| panic!("{path} must resolve (reverse={reverse})"));
                assert_eq!(
                    resolved.sys_to.as_slice(),
                    *handler,
                    "{path} reverse={reverse}"
                );
            }
        }
    }

    #[test]
    fn verified_alias_takes_precedence_over_flexible_decoy() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        catalog.insert_entry("/sessions", entry(&[29, 1], &["BTest Server"]));
        catalog.insert_entry("/bgp/session", entry(&[44, 33], &["BGP"]));
        // Flexible segment matching prefers the plural decoy...
        let flexible = catalog.resolve("/routing/bgp/session").unwrap();
        assert_eq!(flexible.sys_to, vec![29, 1], "flexible picks the decoy");
        // ...so the verified alias MUST run first (as
        // list_domain_records does) and win with [44,33].
        let alias = verified_catalog_alias(&catalog, "/routing/bgp/session").unwrap();
        assert_eq!(alias.sys_to, vec![44, 33]);
    }

    #[test]
    fn queue_alias_requires_simple_queue_evidence() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        // Generic queue node strict resolution would pick.
        catalog.insert_entry("/queue", entry(&[20, 12], &["Queue List"]));
        catalog.insert_entry("/simple/queue", entry(&[20, 9], &["Queue List"]));
        assert_eq!(
            catalog
                .resolve_strict("/queue/simple")
                .map(|e| e.sys_to.clone()),
            Some(vec![20, 12]),
            "flexible/strict alone picks the generic queue handler"
        );
        let alias = verified_catalog_alias(&catalog, "/queue/simple").unwrap();
        assert_eq!(alias.sys_to, vec![20, 9], "verified alias must win");
        // Decoys: wrong handler or wrong hierarchy at the label.
        let mut wrong_handler = JgCatalog::new();
        wrong_handler.insert_entry("/simple/queue", entry(&[20, 12], &["Queue List"]));
        assert!(verified_catalog_alias(&wrong_handler, "/queue/simple").is_none());
        let mut wrong_hierarchy = JgCatalog::new();
        wrong_hierarchy.insert_entry("/simple/queue", entry(&[20, 9], &["QoS"]));
        assert!(verified_catalog_alias(&wrong_hierarchy, "/queue/simple").is_none());
        // v6 form: plain label is RouterOS-Info-wrapped [103,79,20,9]
        // (rejected above by handler), qualified label carries [20,9].
        let mut v6 = JgCatalog::new();
        v6.insert_entry(
            "/simple/queue",
            entry(&[103, 79, 20, 9], &["RouterOS Info"]),
        );
        v6.insert_entry("/queue-list/simple/queue", entry(&[20, 9], &["Queue List"]));
        let resolved = verified_catalog_alias(&v6, "/queue/simple").unwrap();
        assert_eq!(
            resolved.sys_to,
            vec![20, 9],
            "v6 qualified label must resolve"
        );
    }

    #[test]
    fn dhcp_lease_alias_requires_lease_evidence() {
        fn entry(sys_to: &[u32], hierarchy: &[&str]) -> JgEntry {
            JgEntry {
                sys_to: sys_to.to_vec(),
                fields: HashMap::new(),
                reverse_fields: HashMap::new(),
                nameval: None,
                autorefresh: None,
                alternates: Vec::new(),
                conditions: HashMap::new(),
                hierarchy: hierarchy.iter().map(|s| (*s).to_string()).collect(),
                source: String::new(),
                nameval_expr: None,
                type_value: None,
                type_labels: Vec::new(),
            }
        }
        let mut catalog = JgCatalog::new();
        catalog.insert_entry("/dhcp/lease", entry(&[23, 1], &["DHCP Server"]));
        let resolved = verified_catalog_alias(&catalog, "/ip/dhcp-server/lease").unwrap();
        assert_eq!(resolved.sys_to, vec![23, 1]);
        let mut wrong_handler = JgCatalog::new();
        wrong_handler.insert_entry("/dhcp/lease", entry(&[23, 2], &["DHCP Server"]));
        assert!(verified_catalog_alias(&wrong_handler, "/ip/dhcp-server/lease").is_none());
        let mut wrong_hierarchy = JgCatalog::new();
        wrong_hierarchy.insert_entry("/dhcp/lease", entry(&[23, 1], &["DHCPv6 Server"]));
        assert!(verified_catalog_alias(&wrong_hierarchy, "/ip/dhcp-server/lease").is_none());
    }

    #[test]
    fn wireless_and_ppp_subtype_predicates_match_live_labels() {
        // Labels are catalog subtype labels (wave2 WiFi typevalue 68
        // -> "wifi"; older wireless -> "wireless") and PPP-family
        // tunnel labels used by the live `type` field.
        for label in ["wifi", "WiFi", "wireless", "wireless-802.11"] {
            assert!(is_wireless_interface_type(label), "{label}");
        }
        for label in ["ethernet", "bridge", "vlan", "loopback", "wg"] {
            assert!(!is_wireless_interface_type(label), "{label}");
        }
        for label in [
            "ppp-client",
            "pppoe-client",
            "l2tp-client",
            "pptp-client",
            "sstp-client",
            "ovpn-client",
        ] {
            assert!(is_ppp_interface_type(label), "{label}");
        }
        for label in ["ethernet", "bridge", "wifi", "wireless"] {
            assert!(!is_ppp_interface_type(label), "{label}");
        }
        // WireGuard subtype is exactly typevalue 70's label.
        assert!(is_wireguard_interface_type("wireguard"));
        assert!(is_wireguard_interface_type("WireGuard"));
        for label in ["wifi", "wireless", "ethernet", "bridge", "wg"] {
            assert!(!is_wireguard_interface_type(label), "{label}");
        }
    }

    #[test]
    fn resolve_refs_by_id_and_name_only() {
        let record = sample_record();
        let iface = InterfaceRecord::from_record(record.clone());
        let records = vec![iface.clone()];
        assert!(resolve_interface_ref(&records, "7").is_some());
        assert!(resolve_interface_ref(&records, "ether1").is_some());
        assert!(resolve_interface_ref(&records, "ether2").is_none());
        let domain_records = vec![record];
        assert!(find_by_id(&domain_records, "7").is_some());
        assert!(find_by_id(&domain_records, "8").is_none());
    }
}
