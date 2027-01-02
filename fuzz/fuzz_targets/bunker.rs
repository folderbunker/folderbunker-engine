//! .bunker files (docs/BUNKER_FORMAT.md): any bytes, and a genuine file with one byte changed, must give an
//! error, never a panic, unbounded memory use or different contents.
#![no_main]
use std::io::Cursor;
use std::sync::OnceLock;

use folderbunker_core::bunker::{BunkerWriter, LockedBunker, PackOptions, PasswordKey, MAGIC, MAGIC_V2, PREFIX, PREFIX_V2};
use folderbunker_core::vault::KdfCost;
use folderbunker_core::Result;
use libfuzzer_sys::fuzz_target;

/// Instead of an Argon2id result, so every run is fast.
const KEK: [u8; 32] = [5u8; 32];

/// Opens the file and extracts everything in it: the paths and their bytes (folders have none).
fn read_all(bytes: Vec<u8>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut b = LockedBunker::open(Cursor::new(bytes))?.unlock_password_key(&KEK)?;
    let mut all = vec![];
    for i in 0..b.entries().len() {
        let mut out = vec![];
        if !b.entries()[i].dir {
            b.extract(i, &mut out)?;
        }
        all.push((b.entries()[i].path.clone(), out));
    }
    Ok(all)
}

/// The same contents in version 1 and version 2.
fn genuine(version: u32) -> &'static [u8] {
    static FILES: OnceLock<[Vec<u8>; 2]> = OnceLock::new();
    let make = |version| {
        let opts = PackOptions {
            password: None,
            cost: KdfCost { m_kib: 1024, t: 1, p: 1 },
            recipients: vec![],
            compress: true,
            password_key: Some(PasswordKey { salt: [0u8; 16], kek: KEK.into() }),
        };
        let mut w = BunkerWriter::with_version(vec![], &opts, version).unwrap();
        w.add_dir("Empty folder", None).unwrap();
        w.add_file("Notes/a.txt", None, &b"text that compresses ".repeat(100)[..]).unwrap();
        w.add_file("b.bin", None, &[7u8; 300][..]).unwrap();
        w.finish().unwrap()
    };
    &FILES.get_or_init(|| [make(1), make(2)])[version as usize - 1]
}

fuzz_target!(|data: &[u8]| {
    // As it is, and as the header of a file that starts the right way.
    let _ = read_all(data.to_vec());
    for (prefix, magic) in [(PREFIX, MAGIC), (PREFIX_V2, MAGIC_V2)] {
        let _ = read_all([prefix, magic, &(data.len() as u32).to_be_bytes(), data, &[0u8; 64]].concat());
    }
    if let [a, b, c, d, ..] = *data {
        if d == 0 {
            return;
        }
        for version in [1, 2] {
            let mut bytes = genuine(version).to_vec();
            let at = u32::from_le_bytes([a, b, c, 0]) as usize % bytes.len();
            bytes[at] ^= d;
            // Version 2's padding is not checked, so a change there may pass, but it must change nothing.
            match read_all(bytes) {
                Err(_) => {}
                Ok(got) => assert!(version == 2 && got == read_all(genuine(2).to_vec()).unwrap()),
            }
        }
    }
});
