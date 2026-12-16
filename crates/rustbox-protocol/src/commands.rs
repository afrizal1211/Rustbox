//! RouterOS API sentence builders for Slice 4 commands.

use crate::session::RosAttributes;

/// One firewall rule row, shared by filter/NAT/mangle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallRule {
    /// RouterOS `.id`.
    pub id: String,
    /// Row order index.
    pub index: usize,
    /// Disabled flag.
    pub disabled: bool,
    /// Invalid flag.
    pub invalid: bool,
    /// Dynamic flag.
    pub dynamic: bool,
    /// Chain.
    pub chain: String,
    /// Action.
    pub action: String,
    /// Protocol.
    pub protocol: String,
    /// Source address.
    pub src_address: String,
    /// Destination address.
    pub dst_address: String,
    /// Destination port.
    pub dst_port: String,
    /// Byte counter.
    pub bytes: String,
    /// Packet counter.
    pub packets: String,
    /// Comment.
    pub comment: String,
}

impl FirewallRule {
    /// Parse a firewall rule record.
    pub fn from_attributes(index: usize, attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            index,
            disabled: parse_bool(attributes.get("disabled")),
            invalid: parse_bool(attributes.get("invalid")),
            dynamic: parse_bool(attributes.get("dynamic")),
            chain: get_str(attributes, "chain"),
            action: get_str(attributes, "action"),
            protocol: get_str(attributes, "protocol"),
            src_address: get_str(attributes, "src-address"),
            dst_address: get_str(attributes, "dst-address"),
            dst_port: get_str(attributes, "dst-port"),
            bytes: get_str(attributes, "bytes"),
            packets: get_str(attributes, "packets"),
            comment: get_str(attributes, "comment"),
        }
    }

    /// Winbox-style flags: `X` disabled, `I` invalid, `D` dynamic.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.disabled {
            flags.push('X');
        }
        if self.invalid {
            flags.push('I');
        }
        if self.dynamic {
            flags.push('D');
        }
        flags
    }
}

/// One DHCP lease row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhcpLease {
    /// RouterOS `.id`.
    pub id: String,
    /// Lease address.
    pub address: String,
    /// Client MAC.
    pub mac_address: String,
    /// Host name.
    pub host_name: String,
    /// DHCP server name.
    pub server: String,
    /// Lease status.
    pub status: String,
    /// Time until expiry.
    pub expires_after: String,
    /// Dynamic flag.
    pub dynamic: bool,
    /// Blocked flag.
    pub blocked: bool,
}

impl DhcpLease {
    /// Parse a lease record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            address: get_str(attributes, "address"),
            mac_address: get_str(attributes, "mac-address"),
            host_name: get_str(attributes, "host-name"),
            server: get_str(attributes, "server"),
            status: get_str(attributes, "status"),
            expires_after: get_str(attributes, "expires-after"),
            dynamic: parse_bool(attributes.get("dynamic")),
            blocked: parse_bool(attributes.get("blocked")),
        }
    }

    /// `D` for dynamic leases, `S` otherwise.
    pub fn flag(&self) -> &'static str {
        if self.dynamic {
            "D"
        } else {
            "S"
        }
    }
}

/// One bridge row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Bridge name.
    pub name: String,
    /// Bridge MAC.
    pub mac: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl BridgeRow {
    /// Parse a bridge record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            mac: get_str(attributes, "mac-address"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One bridge port row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgePortRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub interface: String,
    /// Bridge name.
    pub bridge: String,
    /// PVID.
    pub pvid: String,
    /// Hardware offload.
    pub hw: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl BridgePortRow {
    /// Parse a bridge port record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            interface: get_str(attributes, "interface"),
            bridge: get_str(attributes, "bridge"),
            pvid: get_str(attributes, "pvid"),
            hw: get_str(attributes, "hw"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One WireGuard interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireGuardInterface {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub name: String,
    /// Public key.
    pub public_key: String,
    /// Listen port.
    pub listen_port: String,
    /// MTU.
    pub mtu: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl WireGuardInterface {
    /// Parse an interface record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            public_key: get_str(attributes, "public-key"),
            listen_port: get_str(attributes, "listen-port"),
            mtu: get_str(attributes, "mtu"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One WireGuard peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireGuardPeer {
    /// RouterOS `.id`.
    pub id: String,
    /// Parent interface.
    pub interface: String,
    /// Peer public key.
    pub public_key: String,
    /// Endpoint address.
    pub endpoint_address: String,
    /// Allowed addresses.
    pub allowed_address: String,
    /// Last handshake text.
    pub last_handshake: String,
    /// Received bytes.
    pub rx: String,
    /// Transmitted bytes.
    pub tx: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl WireGuardPeer {
    /// Parse a peer record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            interface: get_str(attributes, "interface"),
            public_key: get_str(attributes, "public-key"),
            endpoint_address: {
                let value = get_str(attributes, "endpoint-address");
                if value.is_empty() {
                    // Typed JG records name the live endpoint
                    // `current-endpoint-address`.
                    get_str(attributes, "current-endpoint-address")
                } else {
                    value
                }
            },
            allowed_address: get_str(attributes, "allowed-address"),
            last_handshake: get_str(attributes, "last-handshake"),
            rx: get_str(attributes, "rx"),
            tx: get_str(attributes, "tx"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One `/ip/arp` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArpRow {
    /// RouterOS `.id`.
    pub id: String,
    /// IP address.
    pub address: String,
    /// MAC address.
    pub mac_address: String,
    /// Interface.
    pub interface: String,
    /// Dynamic flag.
    pub dynamic: bool,
    /// Invalid flag.
    pub invalid: bool,
    /// Complete flag.
    pub complete: bool,
    /// Comment.
    pub comment: String,
}

impl ArpRow {
    /// Parse an ARP record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            address: get_str(attributes, "address"),
            mac_address: get_str(attributes, "mac-address"),
            interface: get_str(attributes, "interface"),
            dynamic: parse_bool(attributes.get("dynamic")),
            invalid: parse_bool(attributes.get("invalid")),
            complete: parse_bool(attributes.get("complete")),
            comment: get_str(attributes, "comment"),
        }
    }

    /// Flags: `D` dynamic, `I` invalid, `C` complete.
    pub fn flags(&self) -> String {
        let mut flags = String::new();
        if self.dynamic {
            flags.push('D');
        }
        if self.invalid {
            flags.push('I');
        }
        if self.complete {
            flags.push('C');
        }
        flags
    }
}

/// One `/ip/dns/static` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsStaticRow {
    /// RouterOS `.id`.
    pub id: String,
    /// DNS name.
    pub name: String,
    /// Address.
    pub address: String,
    /// TTL.
    pub ttl: String,
    /// Comment.
    pub comment: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl DnsStaticRow {
    /// Parse a static DNS record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            address: get_str(attributes, "address"),
            ttl: get_str(attributes, "ttl"),
            comment: get_str(attributes, "comment"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One installed package.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Build time.
    pub build_time: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl PackageRow {
    /// Parse a package record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            version: get_str(attributes, "version"),
            build_time: get_str(attributes, "build-time"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// One `/ipv6/address` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6AddressRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Address with prefix.
    pub address: String,
    /// Interface.
    pub interface: String,
    /// Disabled flag.
    pub disabled: bool,
    /// Comment.
    pub comment: String,
}

impl Ipv6AddressRow {
    /// Parse an IPv6 address record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            address: get_str(attributes, "address"),
            interface: get_str(attributes, "interface"),
            disabled: parse_bool(attributes.get("disabled")),
            comment: get_str(attributes, "comment"),
        }
    }
}

/// One `/ipv6/route` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6RouteRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Destination prefix.
    pub dst_address: String,
    /// Gateway.
    pub gateway: String,
    /// Distance.
    pub distance: String,
    /// Disabled flag.
    pub disabled: bool,
    /// Active flag.
    pub active: bool,
    /// Static flag.
    pub is_static: bool,
    /// Dynamic flag.
    pub dynamic: bool,
}

impl Ipv6RouteRow {
    /// Parse an IPv6 route record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            dst_address: get_str(attributes, "dst-address"),
            gateway: get_str(attributes, "gateway"),
            distance: get_str(attributes, "distance"),
            disabled: parse_bool(attributes.get("disabled")),
            active: parse_bool(attributes.get("active")),
            is_static: parse_bool(attributes.get("static")),
            dynamic: parse_bool(attributes.get("dynamic")),
        }
    }

    /// Flags: `A` active, `S` static, `D` dynamic, `X` disabled.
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

/// One `/ipv6/neighbor` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6NeighborRow {
    /// RouterOS `.id`.
    pub id: String,
    /// IPv6 address.
    pub address: String,
    /// MAC address.
    pub mac_address: String,
    /// Interface.
    pub interface: String,
    /// Status text.
    pub status: String,
    /// Dynamic flag.
    pub dynamic: bool,
}

impl Ipv6NeighborRow {
    /// Parse an IPv6 neighbor record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            address: get_str(attributes, "address"),
            mac_address: get_str(attributes, "mac-address"),
            interface: get_str(attributes, "interface"),
            status: get_str(attributes, "status"),
            dynamic: parse_bool(attributes.get("dynamic")),
        }
    }
}

/// One wireless/wifi interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiInterfaceRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub name: String,
    /// SSID.
    pub ssid: String,
    /// Band or frequency.
    pub band: String,
    /// Channel.
    pub channel: String,
    /// Disabled flag.
    pub disabled: bool,
    /// Running flag.
    pub running: bool,
}

impl WifiInterfaceRow {
    /// Parse a wifi/wireless interface record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        let ssid = {
            let value = get_str(attributes, "ssid");
            if value.is_empty() {
                get_str(attributes, "configuration.ssid")
            } else {
                value
            }
        };
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            ssid,
            band: {
                let value = get_str(attributes, "band");
                if value.is_empty() {
                    get_str(attributes, "channel.frequency")
                } else {
                    value
                }
            },
            channel: get_str(attributes, "channel"),
            disabled: parse_bool(attributes.get("disabled")),
            running: parse_bool(attributes.get("running")),
        }
    }

    /// `R`/`X` flags.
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

/// One client in the registration table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiRegistrationRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub interface: String,
    /// Client MAC.
    pub mac_address: String,
    /// Signal strength in dBm (as reported).
    pub signal_strength: String,
    /// Tx rate.
    pub tx_rate: String,
    /// Rx rate.
    pub rx_rate: String,
    /// Uptime.
    pub uptime: String,
}

impl WifiRegistrationRow {
    /// Parse a registration-table record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            interface: get_str(attributes, "interface"),
            mac_address: get_str(attributes, "mac-address"),
            signal_strength: {
                let value = get_str(attributes, "signal-strength");
                if value.is_empty() {
                    get_str(attributes, "signal")
                } else {
                    value
                }
            },
            tx_rate: {
                let value = get_str(attributes, "tx-rate");
                if value.is_empty() {
                    get_str(attributes, "tx-rate-set")
                } else {
                    value
                }
            },
            rx_rate: get_str(attributes, "rx-rate"),
            uptime: get_str(attributes, "uptime"),
        }
    }
}

/// `/system/routerboard/print` firmware information.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterboardInfo {
    /// Model name.
    pub model: String,
    /// Running firmware.
    pub current_firmware: String,
    /// Firmware available after reboot.
    pub upgrade_firmware: String,
    /// Factory firmware.
    pub factory_firmware: String,
}

impl RouterboardInfo {
    /// Parse a routerboard record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            model: get_str(attributes, "model"),
            current_firmware: get_str(attributes, "current-firmware"),
            upgrade_firmware: get_str(attributes, "upgrade-firmware"),
            factory_firmware: get_str(attributes, "factory-firmware"),
        }
    }

    /// True when a reboot would apply a firmware upgrade.
    pub fn firmware_upgrade_available(&self) -> bool {
        !self.upgrade_firmware.is_empty() && self.upgrade_firmware != self.current_firmware
    }
}

/// One file row from `/file/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileRow {
    /// RouterOS `.id`.
    pub id: String,
    /// File name.
    pub name: String,
    /// File type.
    pub kind: String,
    /// Size in bytes.
    pub size: String,
    /// Creation time.
    pub creation_time: String,
}

impl FileRow {
    /// Parse a file record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get_str(attributes, ".id"),
            name: get_str(attributes, "name"),
            kind: get_str(attributes, "type"),
            size: get_str(attributes, "size"),
            creation_time: get_str(attributes, "creation-time"),
        }
    }
}

/// Move a firewall rule up one position.
///
/// RouterOS `move` uses object ids: `=numbers=<id>` and
/// `=destination=<target_id>` (place-after), or `=destination=before:<id>`
/// to insert before the target.
pub fn firewall_move_up(rules: &[FirewallRule], selected_index: usize) -> Option<Vec<Vec<u8>>> {
    let rule = rules.get(selected_index)?;
    let target = rules.get(selected_index.checked_sub(1)?)?;

    let mut words = vec![
        b"/ip/firewall/filter/move".to_vec(),
        format!("=numbers={}", rule.id).into_bytes(),
    ];
    if rule.id.is_empty() || rule.id == "*" {
        words.push(format!("=destination={}", target.id).into_bytes());
    } else {
        words.push(format!("=destination=before:{}", target.id).into_bytes());
    }
    Some(words)
}

/// Move a firewall rule down one position, placing it after the next rule.
pub fn firewall_move_down(rules: &[FirewallRule], selected_index: usize) -> Option<Vec<Vec<u8>>> {
    let rule = rules.get(selected_index)?;
    let target = rules.get(selected_index + 1)?;

    Some(vec![
        b"/ip/firewall/filter/move".to_vec(),
        format!("=numbers={}", rule.id).into_bytes(),
        format!("=destination={}", target.id).into_bytes(),
    ])
}

/// Firewall path for a chain tab.
pub fn firewall_path(chain: FirewallChain) -> &'static str {
    match chain {
        FirewallChain::Filter => "/ip/firewall/filter",
        FirewallChain::Nat => "/ip/firewall/nat",
        FirewallChain::Mangle => "/ip/firewall/mangle",
    }
}

/// Selected firewall tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallChain {
    /// Filter rules.
    Filter,
    /// NAT rules.
    Nat,
    /// Mangle rules.
    Mangle,
}

/// `/export` command words.
pub fn export_words() -> Vec<Vec<u8>> {
    vec![b"/export".to_vec()]
}

/// Join `/export` output records into a `.rsc` document.
///
/// RouterOS returns the document in `!re` sentences.
pub fn export_text(records: &[RosAttributes]) -> String {
    let mut out = String::new();
    for record in records {
        if let Some(line) = record.get(".output") {
            out.push_str(line.trim_end_matches(['\r', '\n']));
            out.push('\n');
        }
    }
    out
}

fn get_str(attributes: &RosAttributes, key: &str) -> String {
    attributes.get(key).cloned().unwrap_or_default()
}

fn parse_bool(value: Option<&String>) -> bool {
    matches!(
        value.map(String::as_str),
        Some("") | Some("true") | Some("yes")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> RosAttributes {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn rule(id: &str) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            ..FirewallRule::default()
        }
    }

    #[test]
    fn firewall_rule_parses_flags_and_fields() {
        let row = FirewallRule::from_attributes(
            2,
            &attrs(&[
                (".id", "*1"),
                ("disabled", "true"),
                ("invalid", "false"),
                ("dynamic", "true"),
                ("chain", "forward"),
                ("action", "accept"),
                ("protocol", "tcp"),
                ("src-address", "10.0.0.0/24"),
                ("dst-address", "198.51.100.0/24"),
                ("dst-port", "443"),
                ("bytes", "1200"),
                ("packets", "3"),
                ("comment", "web"),
            ]),
        );
        assert_eq!(row.index, 2);
        assert_eq!(row.flags(), "XD");
        assert_eq!(row.chain, "forward");
        assert_eq!(row.dst_port, "443");
    }

    #[test]
    fn move_up_targets_previous_rule() {
        let rules = vec![rule("*1"), rule("*2"), rule("*3")];
        let words = firewall_move_up(&rules, 1).unwrap();
        let text: Vec<String> = words
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect();
        assert_eq!(
            text,
            vec![
                "/ip/firewall/filter/move",
                "=numbers=*2",
                "=destination=before:*1"
            ]
        );
        assert!(firewall_move_up(&rules, 0).is_none());
    }

    #[test]
    fn move_down_targets_next_rule() {
        let rules = vec![rule("*1"), rule("*2"), rule("*3")];
        let words = firewall_move_down(&rules, 1).unwrap();
        let text: Vec<String> = words
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect();
        assert_eq!(
            text,
            vec!["/ip/firewall/filter/move", "=numbers=*2", "=destination=*3"]
        );
        assert!(firewall_move_down(&rules, 2).is_none());
    }

    #[test]
    fn export_text_joins_output_records() {
        let text = export_text(&[
            attrs(&[(".output", "# software id = TEST-1")]),
            attrs(&[(".output", "/interface bridge add name=bridge1")]),
        ]);
        assert_eq!(
            text,
            "# software id = TEST-1\n/interface bridge add name=bridge1\n"
        );
    }

    #[test]
    fn lease_flag_and_fields() {
        let lease = DhcpLease::from_attributes(&attrs(&[
            ("address", "192.168.88.10"),
            ("mac-address", "AA:BB:CC:DD:EE:FF"),
            ("host-name", "laptop"),
            ("server", "dhcp1"),
            ("status", "bound"),
            ("expires-after", "9m58s"),
            ("dynamic", "true"),
        ]));
        assert_eq!(lease.flag(), "D");
        assert_eq!(lease.status, "bound");
        assert_eq!(lease.address, "192.168.88.10");
    }

    #[test]
    fn wireguard_rows_parse() {
        let iface = WireGuardInterface::from_attributes(&attrs(&[
            (".id", "*1"),
            ("name", "wg0"),
            ("public-key", "abc="),
            ("listen-port", "51820"),
            ("mtu", "1420"),
        ]));
        assert_eq!(iface.name, "wg0");
        assert_eq!(iface.listen_port, "51820");

        let peer = WireGuardPeer::from_attributes(&attrs(&[
            ("interface", "wg0"),
            ("public-key", "peer="),
            ("endpoint-address", "203.0.113.5"),
            ("allowed-address", "10.10.0.2/32"),
            ("last-handshake", "1m20s ago"),
            ("rx", "1024"),
            ("tx", "2048"),
        ]));
        assert_eq!(peer.interface, "wg0");
        assert_eq!(peer.allowed_address, "10.10.0.2/32");
    }

    #[test]
    fn empty_boolean_attribute_means_true() {
        let row = ArpRow::from_attributes(&attrs(&[("dynamic", ""), ("complete", "yes")]));
        assert_eq!(row.flags(), "DC");
        let lease = DhcpLease::from_attributes(&attrs(&[("dynamic", "")]));
        assert_eq!(lease.flag(), "D");
    }

    #[test]
    fn arp_flags() {
        let row = ArpRow::from_attributes(&attrs(&[
            ("dynamic", "true"),
            ("invalid", "false"),
            ("complete", "true"),
        ]));
        assert_eq!(row.flags(), "DC");
    }

    #[test]
    fn routerboard_upgrade_detection() {
        let board = RouterboardInfo::from_attributes(&attrs(&[
            ("model", "RB4011"),
            ("current-firmware", "7.20.8"),
            ("upgrade-firmware", "7.21.1"),
        ]));
        assert!(board.firmware_upgrade_available());

        let same = RouterboardInfo {
            current_firmware: "7.21.1".into(),
            upgrade_firmware: "7.21.1".into(),
            ..RouterboardInfo::default()
        };
        assert!(!same.firmware_upgrade_available());
    }
}
