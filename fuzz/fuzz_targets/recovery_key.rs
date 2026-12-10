//! Recovery keys as typed by a person (any text).
#![no_main]
use folderbunker_core::vault::{decode_recovery_key, encode_recovery_key};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(seed) = decode_recovery_key(s) {
            assert_eq!(decode_recovery_key(&encode_recovery_key(&seed)).unwrap(), seed);
        }
    }
    if data.len() == 32 {
        let seed: [u8; 32] = data.try_into().unwrap();
        assert_eq!(decode_recovery_key(&encode_recovery_key(&seed)).unwrap(), seed);
    }
});
