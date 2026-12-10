//! Encrypted file contents: any bytes, decrypted with a fixed content key, must give an error
//! (or, for a genuine file, the original), never a panic or unbounded memory use. Half the runs
//! start from a valid file with fuzzed bytes flipped in, so the chunk logic is reached.
#![no_main]
use folderbunker_core::file::{decrypt_stream, encrypt_stream, plain_len};
use libfuzzer_sys::fuzz_target;

const KEY: [u8; 32] = [5u8; 32];

fuzz_target!(|data: &[u8]| {
    let _ = plain_len(data.len() as u64);
    let _ = decrypt_stream(&KEY, data, std::io::sink());
    if data.len() > 2 {
        // Encrypt the input, then flip the bytes the fuzzer chose: must fail, never panic.
        let mut enc = Vec::new();
        encrypt_stream(&KEY, &data[2..], &mut enc).unwrap();
        let pos = (u16::from_le_bytes([data[0], data[1]]) as usize) % enc.len();
        enc[pos] ^= 0x01;
        assert!(decrypt_stream(&KEY, &enc[..], std::io::sink()).is_err());
    }
});
