//! Parsed RouterOS records used by the MDI windows.

use std::collections::HashMap;

use rustbox_protocol::session::RosAttributes;

/// Router-wide telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Telemetry {
    /// Router identity.
    pub identity: String,
    /// RouterOS version.
    pub version: String,
    /// CPU load percentage as reported (`cpu-load`).
    pub cpu_load: String,
    /// Free memory in bytes.
    pub free_memory: u64,
    /// Total memory in bytes.
    pub total_memory: u64,
    /// Uptime string as reported.
    pub uptime: String,
    /// Board name.
    pub board: String,
}

impl Telemetry {
    /// Build telemetry from `/system/identity/print` and `/system/resource/print`.
    pub fn from_records(identity: &str, attributes: &RosAttributes) -> Self {
        Self {
            identity: identity.to_string(),
            version: attributes.get("version").cloned().unwrap_or_default(),
            cpu_load: attributes.get("cpu-load").cloned().unwrap_or_default(),
            free_memory: parse_u64(attributes.get("free-memory")),
            total_memory: parse_u64(attributes.get("total-memory")),
            uptime: attributes.get("uptime").cloned().unwrap_or_default(),
            board: attributes.get("board-name").cloned().unwrap_or_default(),
        }
    }

    /// `used / total` memory label.
    pub fn memory_label(&self) -> String {
        if self.total_memory == 0 {
            return String::from("-");
        }
        let used = self.total_memory.saturating_sub(self.free_memory);
        format!(
            "{} / {}",
            format_bytes(used),
            format_bytes(self.total_memory)
        )
    }
}

/// One row of `/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub name: String,
    /// Interface type.
    pub kind: String,
    /// MTU.
    pub mtu: String,
    /// L2 MTU.
    pub l2mtu: String,
    /// MAC address.
    pub mac: String,
    /// Running flag.
    pub running: bool,
    /// Disabled flag.
    pub disabled: bool,
}

impl InterfaceRow {
    /// Parse an interface record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            name: get(attributes, "name"),
            kind: get(attributes, "type"),
            mtu: get(attributes, "mtu"),
            l2mtu: get(attributes, "l2mtu"),
            mac: get(attributes, "mac-address"),
            running: parse_bool(attributes.get("running")),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }

    /// Winbox-style `R` / `X` flags.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.running {
            flags.push('R');
        }
        if self.disabled {
            flags.push('X');
        }
        flags
    }
}

/// One row of `/ip/address/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Address with prefix.
    pub address: String,
    /// Network.
    pub network: String,
    /// Interface name.
    pub interface: String,
    /// Disabled flag.
    pub disabled: bool,
    /// Comment.
    pub comment: String,
}

impl AddressRow {
    /// Parse an address record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            address: get(attributes, "address"),
            network: get(attributes, "network"),
            interface: get(attributes, "interface"),
            disabled: parse_bool(attributes.get("disabled")),
            comment: get(attributes, "comment"),
        }
    }
}

/// One row of `/ip/route/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Destination prefix.
    pub dst_address: String,
    /// Gateway.
    pub gateway: String,
    /// Distance.
    pub distance: String,
    /// Routing table.
    pub routing_table: String,
    /// Active flag.
    pub active: bool,
    /// Static flag.
    pub is_static: bool,
    /// Dynamic flag.
    pub dynamic: bool,
    /// Disabled flag.
    pub disabled: bool,
}

impl RouteRow {
    /// Parse a route record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            dst_address: get(attributes, "dst-address"),
            gateway: get(attributes, "gateway"),
            distance: get(attributes, "distance"),
            routing_table: get(attributes, "routing-table"),
            active: parse_bool(attributes.get("active")),
            is_static: parse_bool(attributes.get("static")),
            dynamic: parse_bool(attributes.get("dynamic")),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }

    /// Compact flag column: `A` active, `S` static, `D` dynamic, `X` disabled.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.active {
            flags.push('A');
        }
        if self.is_static {
            flags.push('S');
        }
        if self.dynamic {
            flags.push('D');
        }
        if self.disabled {
            flags.push('X');
        }
        flags
    }
}

/// One row of `/log/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogRow {
    /// Timestamp.
    pub time: String,
    /// Comma-separated topics.
    pub topics: String,
    /// Log message.
    pub message: String,
}

impl LogRow {
    /// Parse a log record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            time: get(attributes, "time"),
            topics: get(attributes, "topics"),
            message: get(attributes, "message"),
        }
    }

    /// Case-insensitive topic/message match used by the filter box.
    pub fn matches(&self, filter: &str) -> bool {
        if filter.is_empty() {
            return true;
        }
        let needle = filter.to_ascii_lowercase();
        self.topics.to_ascii_lowercase().contains(&needle)
            || self.message.to_ascii_lowercase().contains(&needle)
    }
}

/// Extract `(name, rx-bps, tx-bps)` from a monitor-traffic record.
pub fn traffic_from_record(attributes: &RosAttributes) -> Option<(String, u64, u64)> {
    let name = attributes.get("name")?.clone();
    let rx = parse_rate(
        attributes
            .get("rx-bits-per-second")
            .map(String::as_str)
            .unwrap_or("0"),
    );
    let tx = parse_rate(
        attributes
            .get("tx-bits-per-second")
            .map(String::as_str)
            .unwrap_or("0"),
    );
    Some((name, rx, tx))
}

/// Parse a RouterOS rate, accepting raw bps or `kbps`/`Mbps`/`Gbps` suffixes.
pub fn parse_rate(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let lower = trimmed.to_ascii_lowercase();
    for (suffix, multiplier) in [
        ("gbps", 1_000_000_000.0),
        ("mbps", 1_000_000.0),
        ("kbps", 1_000.0),
        ("bps", 1.0),
    ] {
        if let Some(number) = lower.strip_suffix(suffix) {
            return number
                .trim()
                .parse::<f64>()
                .map(|value| (value * multiplier).max(0.0) as u64)
                .unwrap_or(0);
        }
    }

    lower.parse::<u64>().unwrap_or(0)
}

/// Format a bit rate for the UI.
pub fn format_rate(bits_per_second: u64) -> String {
    if bits_per_second >= 1_000_000_000 {
        format!("{:.1} Gbps", bits_per_second as f64 / 1_000_000_000.0)
    } else if bits_per_second >= 1_000_000 {
        format!("{:.1} Mbps", bits_per_second as f64 / 1_000_000.0)
    } else if bits_per_second >= 1_000 {
        format!("{:.1} kbps", bits_per_second as f64 / 1_000.0)
    } else {
        format!("{bits_per_second} bps")
    }
}

/// Format bytes with binary units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;

    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn get(attributes: &RosAttributes, key: &str) -> String {
    attributes.get(key).cloned().unwrap_or_default()
}

fn parse_bool(value: Option<&String>) -> bool {
    matches!(
        value.map(String::as_str),
        Some("") | Some("true") | Some("yes")
    )
}

fn parse_u64(value: Option<&String>) -> u64 {
    value
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Convenience alias for a name-to-rate map.
pub type TrafficMap = HashMap<String, (u64, u64)>;

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> RosAttributes {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn telemetry_parses_resource_record() {
        let record = attrs(&[
            ("version", "7.20.8 (stable)"),
            ("cpu-load", "17"),
            ("free-memory", "104857600"),
            ("total-memory", "268435456"),
            ("uptime", "3d4h"),
            ("board-name", "RB4011"),
        ]);
        let telemetry = Telemetry::from_records("core-router", &record);
        assert_eq!(telemetry.identity, "core-router");
        assert_eq!(telemetry.cpu_load, "17");
        assert_eq!(telemetry.memory_label(), "156.0 MiB / 256.0 MiB");
        assert_eq!(telemetry.board, "RB4011");
    }

    #[test]
    fn interface_flags() {
        let row = InterfaceRow::from_attributes(&attrs(&[
            (".id", "*1"),
            ("name", "ether1"),
            ("running", "true"),
            ("disabled", "true"),
        ]));
        assert_eq!(row.flags(), "RX");
    }

    #[test]
    fn route_flags() {
        let row = RouteRow::from_attributes(&attrs(&[
            ("active", "true"),
            ("static", "true"),
            ("dynamic", "false"),
            ("disabled", "false"),
        ]));
        assert_eq!(row.flags(), "AS");
    }

    #[test]
    fn rate_parsing() {
        assert_eq!(parse_rate("1500"), 1500);
        assert_eq!(parse_rate("1.5Mbps"), 1_500_000);
        assert_eq!(parse_rate("2kbps"), 2_000);
        assert_eq!(parse_rate("1Gbps"), 1_000_000_000);
        assert_eq!(parse_rate(""), 0);
        assert_eq!(format_rate(1_500_000), "1.5 Mbps");
    }

    #[test]
    fn traffic_record() {
        let record = attrs(&[
            ("name", "ether1"),
            ("rx-bits-per-second", "1000"),
            ("tx-bits-per-second", "2kbps"),
        ]);
        assert_eq!(
            traffic_from_record(&record),
            Some(("ether1".into(), 1000, 2000))
        );
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
    }
}
