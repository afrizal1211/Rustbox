//! Version-aware routing models: unified RIB, BGP sessions and OSPF.

use crate::{session::RosAttributes, version::RouterVersion};

fn get(attributes: &RosAttributes, key: &str) -> String {
    attributes.get(key).cloned().unwrap_or_default()
}

fn boolean(attributes: &RosAttributes, key: &str) -> bool {
    matches!(
        attributes.get(key).map(String::as_str),
        Some("") | Some("true") | Some("yes")
    )
}

/// Flags shared by unified route rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteFlags {
    /// Route is active.
    pub active: bool,
    /// Learned from BGP.
    pub bgp: bool,
    /// Learned from OSPF.
    pub ospf: bool,
    /// Static route.
    pub is_static: bool,
    /// Connected route.
    pub connected: bool,
    /// ECMP member.
    pub ecmp: bool,
}

impl RouteFlags {
    /// Parse flags from a route record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            active: boolean(attributes, "active"),
            bgp: boolean(attributes, "bgp"),
            ospf: boolean(attributes, "ospf"),
            is_static: boolean(attributes, "static"),
            connected: boolean(attributes, "connected"),
            ecmp: boolean(attributes, "ecmp"),
        }
    }

    /// Compact flag string: `A` active, `B` BGP, `O` OSPF, `S` static,
    /// `C` connected, `E` ECMP.
    pub fn label(self) -> String {
        let mut label = String::new();
        if self.active {
            label.push('A');
        }
        if self.bgp {
            label.push('B');
        }
        if self.ospf {
            label.push('O');
        }
        if self.is_static {
            label.push('S');
        }
        if self.connected {
            label.push('C');
        }
        if self.ecmp {
            label.push('E');
        }
        label
    }
}

/// One route in the unified RIB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnifiedRoute {
    /// RouterOS `.id`.
    pub id: String,
    /// Destination prefix.
    pub dst_address: String,
    /// Gateway.
    pub gateway: String,
    /// Administrative distance.
    pub distance: String,
    /// Routing table name.
    pub routing_table: String,
    /// BGP AS path.
    pub bgp_as_path: String,
    /// Flags.
    pub flags: RouteFlags,
}

impl UnifiedRoute {
    /// Parse a v6 or v7 route record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            dst_address: get(attributes, "dst-address"),
            gateway: get(attributes, "gateway"),
            distance: get(attributes, "distance"),
            routing_table: {
                let value = get(attributes, "routing-table");
                if value.is_empty() {
                    get(attributes, "table")
                } else {
                    value
                }
            },
            bgp_as_path: {
                let value = get(attributes, "bgp-as-path");
                if value.is_empty() {
                    get(attributes, "bgp-as-path-prepend")
                } else {
                    value
                }
            },
            flags: RouteFlags::from_attributes(attributes),
        }
    }

    /// True when the destination prefix contains `needle` (CIDR search).
    pub fn matches_prefix(&self, needle: &str) -> bool {
        needle.is_empty() || self.dst_address.contains(needle)
    }
}

/// Route print path for the router generation.
pub fn routes_path(version: RouterVersion) -> &'static str {
    if version.is_v6() {
        "/ip/route"
    } else {
        "/routing/route"
    }
}

/// One BGP session/peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpSession {
    /// RouterOS `.id`.
    pub id: String,
    /// Session/connection name.
    pub name: String,
    /// Remote address.
    pub remote_address: String,
    /// Remote AS.
    pub remote_as: String,
    /// Session state text.
    pub state: String,
    /// Uptime.
    pub uptime: String,
    /// Prefix count.
    pub prefix_count: String,
}

impl BgpSession {
    /// Parse a v6 peer or v7 session record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        let remote_address = {
            let value = get(attributes, "remote-address");
            if value.is_empty() {
                get(attributes, "address")
            } else {
                value
            }
        };
        Self {
            id: get(attributes, ".id"),
            name: {
                let value = get(attributes, "name");
                if value.is_empty() {
                    remote_address.clone()
                } else {
                    value
                }
            },
            remote_address,
            remote_as: {
                let value = get(attributes, "remote-as");
                if value.is_empty() {
                    get(attributes, "as")
                } else {
                    value
                }
            },
            state: get(attributes, "state"),
            uptime: get(attributes, "uptime"),
            prefix_count: {
                let value = get(attributes, "prefix-count");
                if value.is_empty() {
                    get(attributes, "received-prefix-count")
                } else {
                    value
                }
            },
        }
    }

    /// Badge severity: green established, amber idle/open, red down.
    pub fn severity(&self) -> &'static str {
        let state = self.state.to_ascii_lowercase();
        if state.contains("established") {
            "green"
        } else if state.contains("idle")
            || state.contains("open")
            || state.contains("connect")
            || state.contains("active")
        {
            "amber"
        } else {
            "red"
        }
    }
}

/// BGP session print path.
pub fn bgp_session_path(version: RouterVersion) -> &'static str {
    if version.is_v6() {
        "/routing/bgp/peer"
    } else {
        "/routing/bgp/session"
    }
}

/// BGP connection print path (v7 only; v6 peers carry everything).
pub fn bgp_connection_path(version: RouterVersion) -> &'static str {
    if version.is_v6() {
        "/routing/bgp/peer"
    } else {
        "/routing/bgp/connection"
    }
}

/// Reset a BGP session.
pub fn bgp_reset_words(version: RouterVersion, id: &str) -> Vec<Vec<u8>> {
    vec![
        format!("{}/reset", bgp_session_path(version)).into_bytes(),
        format!("=.id={id}").into_bytes(),
    ]
}

/// Ask a BGP session to resend its routes.
pub fn bgp_resend_words(version: RouterVersion, id: &str) -> Vec<Vec<u8>> {
    vec![
        format!("{}/resend", bgp_session_path(version)).into_bytes(),
        format!("=.id={id}").into_bytes(),
    ]
}

/// One OSPF instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfInstance {
    /// RouterOS `.id`.
    pub id: String,
    /// Instance name.
    pub name: String,
    /// Router id.
    pub router_id: String,
    /// Version (`2` or `3`).
    pub version: String,
    /// Area count.
    pub areas: String,
}

impl OspfInstance {
    /// Parse an instance record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            name: get(attributes, "name"),
            router_id: get(attributes, "router-id"),
            version: get(attributes, "version"),
            areas: get(attributes, "areas"),
        }
    }
}

/// One OSPF area.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfArea {
    /// RouterOS `.id`.
    pub id: String,
    /// Area name.
    pub name: String,
    /// Area id.
    pub area_id: String,
    /// Parent instance.
    pub instance: String,
}

impl OspfArea {
    /// Parse an area record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            name: get(attributes, "name"),
            area_id: get(attributes, "area-id"),
            instance: get(attributes, "instance"),
        }
    }
}

/// One OSPF neighbor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfNeighbor {
    /// RouterOS `.id`.
    pub id: String,
    /// Neighbor address.
    pub address: String,
    /// Neighbor router id.
    pub router_id: String,
    /// Adjacency state (`Full`, `2-Way`, ...).
    pub state: String,
    /// Priority.
    pub priority: String,
    /// Dead time.
    pub dead_time: String,
    /// Interface.
    pub interface: String,
}

impl OspfNeighbor {
    /// Parse a neighbor record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            address: get(attributes, "address"),
            router_id: get(attributes, "router-id"),
            state: get(attributes, "state"),
            priority: get(attributes, "priority"),
            dead_time: get(attributes, "dead-time"),
            interface: get(attributes, "interface"),
        }
    }

    /// True when the adjacency is fully formed.
    pub fn is_full(&self) -> bool {
        self.state.eq_ignore_ascii_case("full")
    }
}

/// OSPF API paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OspfPaths {
    /// Instance table.
    pub instance: &'static str,
    /// Area table.
    pub area: &'static str,
    /// Neighbor table.
    pub neighbor: &'static str,
}

/// OSPF paths for a RouterOS generation.
pub fn ospf_paths(_version: RouterVersion) -> OspfPaths {
    OspfPaths {
        instance: "/routing/ospf/instance",
        area: "/routing/ospf/area",
        neighbor: "/routing/ospf/neighbor",
    }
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

    #[test]
    fn version_paths_differ() {
        assert_eq!(routes_path(RouterVersion::V6), "/ip/route");
        assert_eq!(routes_path(RouterVersion::V7), "/routing/route");
        assert_eq!(bgp_session_path(RouterVersion::V6), "/routing/bgp/peer");
        assert_eq!(bgp_session_path(RouterVersion::V7), "/routing/bgp/session");
        assert_eq!(
            bgp_connection_path(RouterVersion::V7),
            "/routing/bgp/connection"
        );
    }

    #[test]
    fn empty_boolean_route_flags_are_true() {
        let flags = RouteFlags::from_attributes(&attrs(&[
            ("active", ""),
            ("bgp", "yes"),
            ("static", "false"),
        ]));
        assert!(flags.active);
        assert!(flags.bgp);
        assert!(!flags.is_static);
    }

    #[test]
    fn route_flags_and_fields_parse() {
        let row = UnifiedRoute::from_attributes(&attrs(&[
            (".id", "*1"),
            ("dst-address", "203.0.113.0/24"),
            ("gateway", "10.0.0.1"),
            ("distance", "20"),
            ("routing-table", "main"),
            ("bgp-as-path", "64512 64513"),
            ("active", "true"),
            ("bgp", "true"),
            ("static", "false"),
        ]));
        assert_eq!(row.dst_address, "203.0.113.0/24");
        assert_eq!(row.bgp_as_path, "64512 64513");
        assert_eq!(row.flags.label(), "AB");
        assert!(row.matches_prefix("203.0"));
        assert!(!row.matches_prefix("198.51"));
    }

    #[test]
    fn v6_and_v7_bgp_rows_parse() {
        let v7 = BgpSession::from_attributes(&attrs(&[
            ("name", "peer1"),
            ("remote-address", "192.0.2.1"),
            ("remote-as", "64512"),
            ("state", "established"),
            ("prefix-count", "42"),
        ]));
        assert_eq!(v7.severity(), "green");
        assert_eq!(v7.prefix_count, "42");

        let v6 = BgpSession::from_attributes(&attrs(&[
            ("address", "192.0.2.2"),
            ("as", "64513"),
            ("state", "idle"),
        ]));
        assert_eq!(v6.remote_address, "192.0.2.2");
        assert_eq!(v6.name, "192.0.2.2");
        assert_eq!(v6.remote_as, "64513");
        assert_eq!(v6.severity(), "amber");

        let down = BgpSession {
            state: String::from("Closed"),
            ..BgpSession::default()
        };
        assert_eq!(down.severity(), "red");
    }

    #[test]
    fn bgp_actions_target_session_path() {
        let words = bgp_reset_words(RouterVersion::V7, "*3");
        assert_eq!(words[0], b"/routing/bgp/session/reset");
        assert_eq!(words[1], b"=.id=*3");
        let words = bgp_resend_words(RouterVersion::V6, "*4");
        assert_eq!(words[0], b"/routing/bgp/peer/resend");
    }

    #[test]
    fn ospf_neighbor_parses() {
        let neighbor = OspfNeighbor::from_attributes(&attrs(&[
            ("address", "10.0.0.2"),
            ("router-id", "10.0.0.2"),
            ("state", "Full"),
            ("priority", "1"),
            ("dead-time", "38s"),
            ("interface", "ether1"),
        ]));
        assert!(neighbor.is_full());
        assert_eq!(neighbor.dead_time, "38s");

        let two_way = OspfNeighbor {
            state: String::from("2-Way"),
            ..OspfNeighbor::default()
        };
        assert!(!two_way.is_full());
    }

    #[test]
    fn ospf_paths_are_exposed() {
        let paths = ospf_paths(RouterVersion::V7);
        assert_eq!(paths.instance, "/routing/ospf/instance");
        assert_eq!(paths.area, "/routing/ospf/area");
        assert_eq!(paths.neighbor, "/routing/ospf/neighbor");
    }
}
