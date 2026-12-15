#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbox_protocol::mndp::parse_mndp_packet;

fuzz_target!(|data: &[u8]| {
    // Truncated 4-byte header, oversized TLV lengths, malformed UTF-8.
    let _ = parse_mndp_packet(data);
});
