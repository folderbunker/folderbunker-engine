//! Version 2 .bunker files made by someone who knows the password, with made-up contents: every key and checksum
//! is right, and the list of contents, its place and the files are any bytes. Opening one must never panic, use
//! unbounded memory, give a file another size than its listed one, or return an unsafe path.
//!
//! The file is put together here from docs/BUNKER_FORMAT.md alone, not by the code under test.
#![no_main]
use std::io::{self, Cursor, Write};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use folderbunker_core::bunker::{padded_stream_len, LockedBunker};
use folderbunker_core::file::encrypt_stream;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

/// Instead of an Argon2id result, so every run is fast.
const KEK: [u8; 32] = [5; 32];
const FILE_KEY: [u8; 32] = [6; 32];

fn derive(info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    Hkdf::<Sha256>::new(None, &FILE_KEY).expand(info, &mut out).unwrap();
    out
}

/// A .bunker file with `inside` as the plain content of its stream.
fn bunker(inside: &[u8]) -> Vec<u8> {
    let id = "AAAAAAAAAAAAAAAAAAAAAA";
    let aad = format!("FolderBunker bunker v2 {id} slot password");
    let sealed = Aes256Gcm::new(&KEK.into())
        .encrypt(Nonce::from_slice(&[0; 12]), Payload { msg: &FILE_KEY, aad: aad.as_bytes() })
        .unwrap();
    let sealed = STANDARD.encode([&[0; 12][..], &sealed].concat());
    let salt = STANDARD.encode([0; 16]);
    let header = format!(
        r#"{{"v":2,"id":"{id}","slots":[{{"type":"password","kdf":"argon2id","m_kib":1024,"t":1,"p":1,"salt":"{salt}","sealed":"{sealed}"}}]}}"#
    );
    let mut file = b"FolderBunker encrypted file v2. Open it free with FolderBunker: https://folderbunker.com/open\nFBX2".to_vec();
    file.extend_from_slice(&(header.len() as u32).to_be_bytes());
    file.extend_from_slice(header.as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&derive(b"FolderBunker bunker v2 header key")).unwrap();
    mac.update(&file);
    file.extend_from_slice(&mac.finalize().into_bytes());
    let info = [&b"FolderBunker bunker v2 stream key\0"[..], &Sha256::digest(&file)].concat();
    encrypt_stream(&derive(&info), inside, &mut file).unwrap();
    file
}

/// Counts bytes, and stops far above anything these small files may say they hold.
struct Count(u64);

impl Write for Count {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len() as u64;
        if self.0 > 1 << 26 { Err(io::ErrorKind::StorageFull.into()) } else { Ok(buf.len()) }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let [how, split, ref rest @ ..] = *data else { return };
    // Files first, then the list. The last bit decides whether its place is told truthfully.
    let files = (split as usize).min(rest.len());
    let mut inside = rest.to_vec();
    let mut place = [(files as u64).to_be_bytes(), ((rest.len() - files) as u64).to_be_bytes()].concat();
    if how & 1 == 1 && rest.len() >= 16 {
        place = inside.split_off(rest.len() - 16);
    }
    inside.resize(padded_stream_len(inside.len() as u64 + 16) as usize - 16, 0);
    inside.extend_from_slice(&place);

    let Ok(mut b) = LockedBunker::open(Cursor::new(bunker(&inside))).unwrap().unlock_password_key(&KEK) else { return };
    for i in 0..b.entries().len() {
        let e = b.entries()[i].clone();
        assert!(!e.path.is_empty() && !e.path.starts_with('/') && !e.path.contains(['\\', ':', '\0']));
        assert!(e.path.split('/').all(|p| !p.is_empty() && p != "." && p != ".."));
        let mut out = Count(0);
        if !e.dir && b.extract(i, &mut out).is_ok() {
            assert_eq!(out.0, e.size);
        }
    }
});
