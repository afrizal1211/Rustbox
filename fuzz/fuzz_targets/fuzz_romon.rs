#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbox_discovery::romon::parse_romon_frame;

fuzz_target!(|data: &[u8]| {
    // Ethernet header, EtherType, RoMON header, optional multi-hop route.
    let _ = parse_romon_frame(data);
});
