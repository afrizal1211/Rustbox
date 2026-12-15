#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbox_protocol::m2_session::{as_value_command, parse_routeros_as_value};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    // Concatenated `.id=` objects, escapes, malformed key/value pairs.
    let _ = parse_routeros_as_value(text);

    // Path/key/value validation and quoting.
    let words = vec![b"/fuzz/print".to_vec(), format!("=key={text}").into_bytes()];
    let _ = as_value_command(&words);

    // Also treat the input as the command path itself.
    let _ = as_value_command(&[data.to_vec()]);
});
