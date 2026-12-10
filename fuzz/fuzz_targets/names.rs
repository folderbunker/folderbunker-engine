//! Encrypted names as found on disk (any string), and name encryption of any input.
#![no_main]
use folderbunker_core::names::NameCipher;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let c = NameCipher::new([9u8; 64]);
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = c.decrypt(&[0u8; 16], s);
    if let Ok(enc) = c.encrypt(&[1u8; 16], s) {
        let back = c.decrypt(&[1u8; 16], &enc).unwrap();
        assert!(c.decrypt(&[2u8; 16], &enc).is_err());
        let _ = back;
    }
});
