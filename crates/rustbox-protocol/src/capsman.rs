//! CapsMAN models for WiFi (v7) and legacy wireless (v6).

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

/// CapsMAN API paths for one RouterOS flavour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsmanPaths {
    /// Controller/manager table.
    pub manager: &'static str,
    /// Managed radios.
    pub radios: &'static str,
    /// Provisioning rules.
    pub provisioning: &'static str,
    /// Live client registrations.
    pub registrations: &'static str,
}

/// Choose WiFi CAPsMAN paths when the v7 wifi package answered,
/// otherwise legacy wireless CAPsMAN.
pub fn capsman_paths(version: RouterVersion, wifi_available: bool) -> CapsmanPaths {
    if version.is_v7() && wifi_available {
        CapsmanPaths {
            manager: "/interface/wifi/capsman",
            radios: "/interface/wifi/radio",
            provisioning: "/interface/wifi/provisioning",
            registrations: "/interface/wifi/registration-table",
        }
    } else {
        CapsmanPaths {
            manager: "/caps-man/manager",
            radios: "/caps-man/radio",
            provisioning: "/caps-man/provisioning",
            registrations: "/caps-man/registration-table",
        }
    }
}

/// Controller status bar values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsmanStatus {
    /// Controller enabled.
    pub enabled: bool,
    /// CAP count.
    pub caps: usize,
    /// Radio count.
    pub radios: usize,
    /// Client count.
    pub clients: usize,
}

impl CapsmanStatus {
    /// Build from the manager record plus table sizes.
    pub fn from_manager(attributes: &RosAttributes, radios: usize, clients: usize) -> Self {
        Self {
            enabled: boolean(attributes, "enabled"),
            caps: attributes
                .get("caps")
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0),
            radios,
            clients,
        }
    }
}

/// One managed radio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsmanRadio {
    /// RouterOS `.id`.
    pub id: String,
    /// Radio interface name.
    pub name: String,
    /// Radio MAC/address.
    pub address: String,
    /// Band or frequency.
    pub band: String,
    /// Channel.
    pub channel: String,
    /// Identity/comment.
    pub identity: String,
}

impl CapsmanRadio {
    /// Parse a wifi radio or caps-man radio record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        let name = {
            let value = get(attributes, "name");
            if value.is_empty() {
                get(attributes, "interface")
            } else {
                value
            }
        };
        Self {
            id: get(attributes, ".id"),
            name,
            address: {
                let value = get(attributes, "address");
                if value.is_empty() {
                    get(attributes, "mac-address")
                } else {
                    value
                }
            },
            band: {
                let value = get(attributes, "band");
                if value.is_empty() {
                    get(attributes, "channel.frequency")
                } else {
                    value
                }
            },
            channel: get(attributes, "channel"),
            identity: get(attributes, "identity"),
        }
    }
}

/// One connected wireless client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsmanRegistration {
    /// RouterOS `.id`.
    pub id: String,
    /// Interface name.
    pub interface: String,
    /// SSID.
    pub ssid: String,
    /// Client MAC.
    pub mac_address: String,
    /// Signal strength in dBm, when numeric.
    pub signal_dbm: Option<i32>,
    /// Raw signal text.
    pub signal: String,
    /// Tx rate.
    pub tx_rate: String,
    /// Rx rate.
    pub rx_rate: String,
    /// Uptime.
    pub uptime: String,
}

impl CapsmanRegistration {
    /// Parse a registration-table record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        let signal = {
            let value = get(attributes, "signal-strength");
            if value.is_empty() {
                get(attributes, "signal")
            } else {
                value
            }
        };
        let signal_dbm = parse_signal_dbm(&signal);
        Self {
            id: get(attributes, ".id"),
            interface: get(attributes, "interface"),
            ssid: get(attributes, "ssid"),
            mac_address: get(attributes, "mac-address"),
            signal_dbm,
            signal,
            tx_rate: {
                let value = get(attributes, "tx-rate");
                if value.is_empty() {
                    get(attributes, "tx-rate-set")
                } else {
                    value
                }
            },
            rx_rate: get(attributes, "rx-rate"),
            uptime: get(attributes, "uptime"),
        }
    }

    /// Traffic-light colour: green >= -60, amber >= -75, red below.
    pub fn quality(&self) -> &'static str {
        match self.signal_dbm {
            Some(dbm) if dbm >= -60 => "green",
            Some(dbm) if dbm >= -75 => "amber",
            Some(_) => "red",
            None => "gray",
        }
    }
}

/// One provisioning rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsmanProvisioning {
    /// RouterOS `.id`.
    pub id: String,
    /// Action (`create-enabled`, `create-dynamic-enabled`, ...).
    pub action: String,
    /// Comment.
    pub comment: String,
    /// Hardware support text.
    pub hw_supported: String,
}

impl CapsmanProvisioning {
    /// Parse a provisioning record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            id: get(attributes, ".id"),
            action: get(attributes, "action"),
            comment: get(attributes, "comment"),
            hw_supported: get(attributes, "hw-supported"),
        }
    }
}

fn parse_signal_dbm(text: &str) -> Option<i32> {
    let trimmed = text.trim();
    let end = trimmed
        .char_indices()
        .find(|(index, ch)| !(ch.is_ascii_digit() || (*ch == '-' && *index == 0)))
        .map(|(index, _)| index)
        .unwrap_or(trimmed.len());
    trimmed[..end].parse::<i32>().ok()
}

/// Disconnect a client.
pub fn kick_client_words(paths: CapsmanPaths, id: &str) -> Vec<Vec<u8>> {
    vec![
        format!("{}/remove", paths.registrations).into_bytes(),
        format!("=.id={id}").into_bytes(),
    ]
}

/// Provision a radio.
pub fn provision_radio_words(paths: CapsmanPaths, radio_id: &str) -> Vec<Vec<u8>> {
    vec![
        format!("{}/provision", paths.radios).into_bytes(),
        format!("=.id={radio_id}").into_bytes(),
    ]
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
    fn path_selection_depends_on_generation_and_wifi_package() {
        let v7 = capsman_paths(RouterVersion::V7, true);
        assert_eq!(v7.manager, "/interface/wifi/capsman");
        assert_eq!(v7.registrations, "/interface/wifi/registration-table");

        let legacy = capsman_paths(RouterVersion::V7, false);
        assert_eq!(legacy.manager, "/caps-man/manager");
        assert_eq!(legacy.registrations, "/caps-man/registration-table");

        let v6 = capsman_paths(RouterVersion::V6, true);
        assert_eq!(v6.manager, "/caps-man/manager");
    }

    #[test]
    fn empty_enabled_attribute_is_true() {
        let status = CapsmanStatus::from_manager(&attrs(&[("enabled", "")]), 1, 2);
        assert!(status.enabled);
        assert_eq!(status.radios, 1);
        assert_eq!(status.clients, 2);
    }

    #[test]
    fn registration_parses_signal_and_quality() {
        let row = CapsmanRegistration::from_attributes(&attrs(&[
            ("interface", "wlan1"),
            ("ssid", "office"),
            ("mac-address", "AA:BB:CC:DD:EE:FF"),
            ("signal-strength", "-67dBm@6Mbps"),
            ("tx-rate", "300Mbps"),
            ("rx-rate", "240Mbps"),
            ("uptime", "1h2m"),
        ]));
        assert_eq!(row.signal_dbm, Some(-67));
        assert_eq!(row.quality(), "amber");
        assert_eq!(row.ssid, "office");

        let strong = CapsmanRegistration {
            signal_dbm: Some(-50),
            ..CapsmanRegistration::default()
        };
        assert_eq!(strong.quality(), "green");
        let weak = CapsmanRegistration {
            signal_dbm: Some(-80),
            ..CapsmanRegistration::default()
        };
        assert_eq!(weak.quality(), "red");
    }

    #[test]
    fn radio_and_provisioning_parse() {
        let radio = CapsmanRadio::from_attributes(&attrs(&[
            ("name", "wlan1"),
            ("mac-address", "AA:BB:CC:DD:EE:01"),
            ("band", "5ghz"),
            ("channel", "36"),
        ]));
        assert_eq!(radio.name, "wlan1");
        assert_eq!(radio.address, "AA:BB:CC:DD:EE:01");

        let provisioning = CapsmanProvisioning::from_attributes(&attrs(&[
            ("action", "create-enabled"),
            ("comment", "default"),
        ]));
        assert_eq!(provisioning.action, "create-enabled");
    }

    #[test]
    fn actions_use_selected_paths() {
        let paths = capsman_paths(RouterVersion::V7, true);
        assert_eq!(
            kick_client_words(paths, "*2")[0],
            b"/interface/wifi/registration-table/remove"
        );
        assert_eq!(
            provision_radio_words(paths, "*3")[0],
            b"/interface/wifi/radio/provision"
        );
    }
}
