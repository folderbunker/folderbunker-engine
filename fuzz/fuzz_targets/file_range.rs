//! Partial reads (video playback): any bytes and any offset and length must give an error or the
//! matching slice of the original, never a panic, a wrong slice or unbounded memory use.
#![no_main]
use folderbunker_core::file::{decrypt_range, encrypt_stream};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;

const KEY: [u8; 32] = [5u8; 32];

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let offset = u32::from_le_bytes([data[0], data[1], data[2], 0]) as u64;
    let len = u16::from_le_bytes([data[3], data[4]]) as usize * 4;
    let flip = data[5];
    let body = &data[6..];
    // Raw bytes as an encrypted file: an error is fine, a panic is not.
    let _ = decrypt_range(&KEY, Cursor::new(body), offset, len);
    // A genuine file: the slice must match the original.
    let mut enc = Vec::new();
    encrypt_stream(&KEY, body, &mut enc).unwrap();
    let got = decrypt_range(&KEY, Cursor::new(&enc), offset, len).unwrap();
    let start = (offset as usize).min(body.len());
    let end = (offset as usize).saturating_add(len).min(body.len());
    assert_eq!(got, &body[start..end]);
    // One flipped byte in a chunk that is read must fail.
    if flip & 1 == 1 && end > start {
        let pos = 76 + (start / 65536) * 65552 + (flip as usize % 16);
        if pos < enc.len() {
            enc[pos] ^= 0x01;
            assert!(decrypt_range(&KEY, Cursor::new(&enc), offset, len).is_err());
        }
    }
});
