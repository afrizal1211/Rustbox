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
pub use mac_telnet::{MacTelnetError, MacTelnetSession};
pub use mndp_listener::{
    bind_mndp_socket, DiscoveryError, DiscoveryEvent, MndpDiscovery, NeighborKey, NeighborRecord,
    NeighborTable,
};
pub use pnet_datalink::MacAddr;
pub use romon_mesh::{parse_gateway_romon_rows, RomonAgent, RomonMeshTable};
