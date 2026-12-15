#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbox_protocol::{
    m2::M2Message,
    winbox::{EncryptedStream, StreamKeys},
};

fuzz_target!(|data: &[u8]| {
    // Raw M2 TLV decoding: hostile lengths, array counts and truncation.
    let _ = M2Message::decode(data);

    // Encrypted envelope: [enc_len u16][IV 16][ciphertext].
    if data.len() >= 16 {
        let keys = StreamKeys {
            send_aes: [0x11; 16],
            receive_aes: [0x22; 16],
            send_hmac: [0x33; 20],
            receive_hmac: [0x44; 20],
        };
        let mut stream = EncryptedStream::new(keys);
        let _ = stream.decrypt(data);
    }
});
