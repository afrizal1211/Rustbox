//! Discovery for RustBox.
//!
//! - [`mndp_listener`]: UDP MNDP listener with a live neighbor table.
//! - [`l2`]: raw Ethernet access for MAC-Telnet/MAC-Winbox, with graceful
//!   degradation when the process lacks raw-socket privileges.

pub mod l2;
pub mod mac_telnet;
pub mod mndp_listener;
pub mod raw_l2;
pub mod romon;
pub mod romon_listener;
pub mod romon_mesh;

pub use l2::{L2Access, L2Error, L2Frame, MacTelnetFrame, MtControl, MtDirection};
#[cfg(not(feature = "packet"))]
pub use mac_addr_stub::MacAddr;
pub use mac_telnet::{MacTelnetError, MacTelnetSession};
pub use mndp_listener::{
    bind_mndp_socket, DiscoveryError, DiscoveryEvent, MndpDiscovery, NeighborKey, NeighborRecord,
    NeighborTable,
};
#[cfg(feature = "packet")]
pub use pnet_datalink::MacAddr;
pub use romon_mesh::{parse_gateway_romon_rows, RomonAgent, RomonMeshTable};

/// MAC address type used when the `packet` feature is off (the
/// Windows standalone build): API-compatible subset of
/// `pnet_datalink::MacAddr` with no native dependencies, so the
/// executable does not import `Packet.dll`/`wpcap.dll` (Npcap).
/// Packet-capture entry points return unavailable errors; IP-based
/// discovery and all typed management functions are unaffected.
#[cfg(not(feature = "packet"))]
mod mac_addr_stub {
    use std::{fmt, str::FromStr};

    /// Mac address (API-compatible subset of pnet's type).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
    pub struct MacAddr(pub [u8; 6]);

    impl MacAddr {
        /// Build from six octets.
        pub fn new(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> Self {
            Self([a, b, c, d, e, f])
        }
        /// Octet view.
        pub fn octets(&self) -> [u8; 6] {
            self.0
        }
        /// True for the broadcast address.
        pub fn is_broadcast(&self) -> bool {
            self.0 == [0xFF; 6]
        }
        /// True when the multicast bit is set.
        pub fn is_multicast(&self) -> bool {
            self.0[0] & 1 == 1
        }
    }

    impl fmt::Display for MacAddr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let o = self.0;
            write!(
                f,
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                o[0], o[1], o[2], o[3], o[4], o[5]
            )
        }
    }

    impl FromStr for MacAddr {
        type Err = String;
        fn from_str(text: &str) -> Result<Self, Self::Err> {
            let parts: Vec<&str> = text.trim().split(':').collect();
            if parts.len() != 6 {
                return Err(String::from("expected six colon-separated octets"));
            }
            let mut octets = [0u8; 6];
            for (slot, part) in octets.iter_mut().zip(parts) {
                *slot =
                    u8::from_str_radix(part, 16).map_err(|_| String::from("invalid hex octet"))?;
            }
            Ok(Self(octets))
        }
    }

    impl From<[u8; 6]> for MacAddr {
        fn from(octets: [u8; 6]) -> Self {
            Self(octets)
        }
    }
}
