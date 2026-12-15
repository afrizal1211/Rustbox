//! Sentence builders and row parsers for streaming diagnostics and queues.

use crate::session::RosAttributes;

/// One `/tool/torch` flow row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TorchRow {
    /// Source address.
    pub src_address: String,
    /// Destination address.
    pub dst_address: String,
    /// Protocol name.
    pub protocol: String,
    /// Source port.
    pub src_port: String,
    /// Destination port.
    pub dst_port: String,
    /// Transmit bit rate.
    pub tx_bps: u64,
    /// Receive bit rate.
    pub rx_bps: u64,
    /// Packet rate.
    pub packets_per_sec: String,
}

impl TorchRow {
    /// Parse a torch record. Bit-rate attribute names vary by version,
    /// so several spellings are accepted.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            src_address: get(attributes, "src-address"),
            dst_address: get(attributes, "dst-address"),
            protocol: get(attributes, "protocol"),
            src_port: get(attributes, "src-port"),
            dst_port: get(attributes, "dst-port"),
            tx_bps: rate_of(attributes, &["tx-bits-per-second", "tx-bps", "tx"]),
            rx_bps: rate_of(attributes, &["rx-bits-per-second", "rx-bps", "rx"]),
            packets_per_sec: get(attributes, "packets-per-second"),
        }
    }
}

/// One streaming ping reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PingRow {
    /// Sequence number.
    pub seq: String,
    /// Responding host.
    pub host: String,
    /// Reply size.
    pub size: String,
    /// TTL.
    pub ttl: String,
    /// Round-trip time text (e.g. `1ms`).
    pub time: String,
    /// True for timeouts, false for replies.
    pub timeout: bool,
}

impl PingRow {
    /// Parse a ping record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            seq: get(attributes, "seq"),
            host: {
                let value = get(attributes, "host");
                if value.is_empty() {
                    get(attributes, "address")
                } else {
                    value
                }
            },
            size: get(attributes, "size"),
            ttl: get(attributes, "ttl"),
            time: get(attributes, "time"),
            timeout: attributes.contains_key("timeout"),
        }
    }

    /// Short status label.
    pub fn status(&self) -> &'static str {
        if self.timeout {
            "timeout"
        } else {
            "reply"
        }
    }
}

/// One traceroute hop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TracerouteRow {
    /// Hop number.
    pub hop: String,
    /// Hop address.
    pub address: String,
    /// Hop host name.
    pub host: String,
    /// Round-trip time text.
    pub time: String,
    /// TTL.
    pub ttl: String,
    /// Loss percentage text.
    pub loss: String,
}

impl TracerouteRow {
    /// Parse a traceroute record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        Self {
            hop: get(attributes, "hop"),
            address: get(attributes, "address"),
            host: get(attributes, "host"),
            time: get(attributes, "time"),
            ttl: get(attributes, "ttl"),
            loss: get(attributes, "loss"),
        }
    }
}

/// One `/queue/simple` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueRow {
    /// RouterOS `.id`.
    pub id: String,
    /// Queue name.
    pub name: String,
    /// Target addresses.
    pub target: String,
    /// Upload/download limit text.
    pub max_limit: String,
    /// Current upload rate.
    pub rate_up: String,
    /// Current download rate.
    pub rate_down: String,
    /// Total bytes.
    pub bytes: String,
    /// Disabled flag.
    pub disabled: bool,
}

impl QueueRow {
    /// Parse a simple-queue record.
    pub fn from_attributes(attributes: &RosAttributes) -> Self {
        let rate = get(attributes, "rate");
        let (rate_up, rate_down) = match rate.split_once('/') {
            Some((up, down)) => (up.to_string(), down.to_string()),
            None => (rate, get(attributes, "download-rate")),
        };
        Self {
            id: get(attributes, ".id"),
            name: get(attributes, "name"),
            target: get(attributes, "target"),
            max_limit: get(attributes, "max-limit"),
            rate_up,
            rate_down,
            bytes: get(attributes, "bytes"),
            disabled: parse_bool(attributes.get("disabled")),
        }
    }
}

/// `/tool/torch` streaming command for one interface.
pub fn torch_words(interface: &str) -> Vec<Vec<u8>> {
    vec![
        b"/tool/torch".to_vec(),
        format!("=interface={interface}").into_bytes(),
    ]
}

/// `/ping` streaming command.
pub fn ping_words(address: &str, count: u32, size: u32) -> Vec<Vec<u8>> {
    vec![
        b"/ping".to_vec(),
        format!("=address={address}").into_bytes(),
        format!("=count={count}").into_bytes(),
        format!("=size={size}").into_bytes(),
    ]
}

/// `/tool/traceroute` streaming command.
pub fn traceroute_words(address: &str) -> Vec<Vec<u8>> {
    vec![
        b"/tool/traceroute".to_vec(),
        format!("=host={address}").into_bytes(),
    ]
}

/// Safe-mode take words (RouterOS 7.18+ scriptable menu).
pub fn safe_mode_take_words() -> Vec<Vec<u8>> {
    vec![b"/safe-mode/take".to_vec()]
}

/// Safe-mode release (commit) words.
pub fn safe_mode_release_words() -> Vec<Vec<u8>> {
    vec![b"/safe-mode/release".to_vec()]
}

/// Safe-mode unroll (rollback, keep the session) words.
pub fn safe_mode_unroll_words() -> Vec<Vec<u8>> {
    vec![b"/safe-mode/unroll".to_vec()]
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

fn rate_of(attributes: &RosAttributes, keys: &[&str]) -> u64 {
    for key in keys {
        if let Some(raw) = attributes.get(*key) {
            return parse_rate(raw);
        }
    }
    0
}

/// Parse a RouterOS rate (`1500`, `2kbps`, `1.5Mbps`, ...).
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

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> RosAttributes {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn words_text(words: &[Vec<u8>]) -> Vec<String> {
        words
            .iter()
            .map(|word| String::from_utf8_lossy(word).into_owned())
            .collect()
    }

    #[test]
    fn torch_row_parses_rates() {
        let row = TorchRow::from_attributes(&attrs(&[
            ("src-address", "192.168.88.2"),
            ("dst-address", "198.51.100.3"),
            ("protocol", "tcp"),
            ("src-port", "51344"),
            ("dst-port", "443"),
            ("tx-bits-per-second", "12kbps"),
            ("rx-bits-per-second", "48000"),
        ]));
        assert_eq!(row.src_address, "192.168.88.2");
        assert_eq!(row.protocol, "tcp");
        assert_eq!(row.tx_bps, 12_000);
        assert_eq!(row.rx_bps, 48_000);
    }

    #[test]
    fn ping_row_reply_and_timeout() {
        let reply = PingRow::from_attributes(&attrs(&[
            ("seq", "3"),
            ("host", "8.8.8.8"),
            ("size", "56"),
            ("ttl", "118"),
            ("time", "9ms"),
        ]));
        assert_eq!(reply.status(), "reply");
        assert_eq!(reply.host, "8.8.8.8");

        let timeout = PingRow::from_attributes(&attrs(&[("seq", "4"), ("timeout", "")]));
        assert_eq!(timeout.status(), "timeout");
    }

    #[test]
    fn traceroute_row_parses() {
        let row = TracerouteRow::from_attributes(&attrs(&[
            ("hop", "2"),
            ("address", "10.0.0.1"),
            ("host", "gw.example"),
            ("time", "1ms"),
            ("ttl", "64"),
            ("loss", "0%"),
        ]));
        assert_eq!(row.hop, "2");
        assert_eq!(row.host, "gw.example");
    }

    #[test]
    fn queue_row_parses() {
        let row = QueueRow::from_attributes(&attrs(&[
            (".id", "*1"),
            ("name", "users"),
            ("target", "192.168.88.0/24"),
            ("max-limit", "10M/20M"),
            ("rate", "1M"),
            ("disabled", "true"),
        ]));
        assert_eq!(row.name, "users");
        assert_eq!(row.max_limit, "10M/20M");
        assert!(row.disabled);
    }

    #[test]
    fn command_words_are_shaped() {
        assert_eq!(
            words_text(&torch_words("ether1")),
            vec!["/tool/torch", "=interface=ether1"]
        );
        assert_eq!(
            words_text(&ping_words("8.8.8.8", 4, 56)),
            vec!["/ping", "=address=8.8.8.8", "=count=4", "=size=56"]
        );
        assert_eq!(
            words_text(&traceroute_words("1.1.1.1")),
            vec!["/tool/traceroute", "=host=1.1.1.1"]
        );
        assert_eq!(words_text(&safe_mode_take_words()), vec!["/safe-mode/take"]);
        assert_eq!(
            words_text(&safe_mode_release_words()),
            vec!["/safe-mode/release"]
        );
        assert_eq!(
            words_text(&safe_mode_unroll_words()),
            vec!["/safe-mode/unroll"]
        );
    }

    #[test]
    fn rate_parsing_matches_model() {
        assert_eq!(parse_rate("1500"), 1500);
        assert_eq!(parse_rate("1.5Mbps"), 1_500_000);
        assert_eq!(parse_rate(""), 0);
    }
}
