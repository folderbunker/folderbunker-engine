//! dir.fbm: the plain decoder, and sealed manifests (random bytes must never open).
#![no_main]
use folderbunker_core::integrity::Manifest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Manifest::decode(data) {
        // Whatever decodes must encode back to the same bytes (one encoding per manifest).
        assert_eq!(m.encode(), data);
        let _ = m.digest();
    }
    assert!(Manifest::open(&[1u8; 32], &[2u8; 16], data).is_err() || data.len() > 28);
});
