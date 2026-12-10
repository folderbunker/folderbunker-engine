//! vault.fbk.json: parsing, the canonical form the config MAC covers, and unlocking a
//! tampered config with a fixed master key (which must fail cleanly, never panic).
#![no_main]
use folderbunker_core::vault::{parse_config, Vault};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(cfg) = parse_config(text) else { return };
    let _ = cfg.mac_input();
    // A config of any shape, opened with some key: only Ok or Err, never a panic.
    let _ = Vault::from_master_key(cfg.clone(), &[7u8; 32]).map(|v| (v.to_json(), v.tree().storage_path(&[0u8; 16])));
    let _ = Vault::unlock_with_recovery_key(cfg, "FB-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA");
});
