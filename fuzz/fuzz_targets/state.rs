//! vault.fbs: the plain decoder and the sealed form.
#![no_main]
use folderbunker_core::integrity::{Integrity, State};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = State::decode(data) {
        assert_eq!(s.encode(), data);
    }
    let i = Integrity { key: [3u8; 32], vault_id: "fuzz".into(), epoch: 1 };
    let _ = State::open(&i, data);
});
