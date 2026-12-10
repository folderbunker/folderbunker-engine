//! File content encryption.
//!
//! Every file gets its own random 256-bit key, wrapped with the vault's
//! content key. The content is split into 64 KiB chunks, each sealed with
//! AES-256-GCM, so large files can be read in the middle without decrypting
//! everything (needed for the live folder) and chunks cannot be reordered,
//! dropped or truncated without detection.
//!
//! Layout:
//!   header (76 bytes)
//!     0..4   magic "FBF1"
//!     4      format version (1)
//!     5      log2(chunk size) (16 => 65536)
//!     6..8   reserved, zero
//!     8..15  nonce prefix (7 random bytes)
//!     15     reserved, zero
//!     16..76 file key sealed with the content key: nonce(12) || ct(32) || tag(16),
//!            AAD = header[0..16]
//!   chunks: AES-256-GCM(file key, nonce = prefix(7) || index u32 BE || last(1)),
//!           AAD = header[0..76]; each chunk = ct || tag(16).
//!   The final chunk has last = 1 and may be shorter (or empty).

use std::io::{Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::util::{open, random, seal};
use crate::{Error, Result};

pub const MAGIC: &[u8; 4] = b"FBF1";
pub const HEADER_LEN: usize = 76;
pub const CHUNK_LOG2: u8 = 16;
pub const CHUNK_LEN: usize = 1 << CHUNK_LOG2;
pub const TAG_LEN: usize = 16;

/// Size of the encrypted file for a given plain size.
pub fn encrypted_len(plain_len: u64) -> u64 {
    let chunks = plain_len / CHUNK_LEN as u64 + 1;
    HEADER_LEN as u64 + plain_len + chunks * TAG_LEN as u64
}

/// Plain size for a given encrypted file size (used to show sizes in the folder).
pub fn plain_len(enc_len: u64) -> Result<u64> {
    let body = enc_len
        .checked_sub(HEADER_LEN as u64)
        .ok_or_else(|| Error::Invalid("file too short".into()))?;
    let full = (CHUNK_LEN + TAG_LEN) as u64;
    let chunks = body / full + 1;
    body.checked_sub(chunks * TAG_LEN as u64)
        .ok_or_else(|| Error::Invalid("bad file length".into()))
}

/// An opened file header: holds the per-file key.
pub struct FileCipher {
    header: [u8; HEADER_LEN],
    key: Zeroizing<[u8; 32]>,
}

impl FileCipher {
    /// Fresh header + key for a new file.
    pub fn new(content_key: &[u8; 32]) -> Self {
        let key = Zeroizing::new(random::<32>());
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = 1;
        header[5] = CHUNK_LOG2;
        header[8..15].copy_from_slice(&random::<7>());
        let sealed = seal(content_key, key.as_slice(), &header[0..16]);
        header[16..76].copy_from_slice(&sealed);
        FileCipher { header, key }
    }

    /// Read an existing header.
    pub fn open(content_key: &[u8; 32], header: &[u8]) -> Result<Self> {
        if header.len() < HEADER_LEN || &header[0..4] != MAGIC {
            return Err(Error::Invalid("not a FolderBunker file".into()));
        }
        if header[4] != 1 {
            return Err(Error::UnsupportedVersion(header[4] as u32));
        }
        if header[5] != CHUNK_LOG2 {
            return Err(Error::Invalid("unsupported chunk size".into()));
        }
        let key = open(content_key, &header[16..76], &header[0..16], Error::Tampered)?;
        let mut h = [0u8; HEADER_LEN];
        h.copy_from_slice(&header[..HEADER_LEN]);
        Ok(FileCipher { header: h, key: Zeroizing::new(crate::util::to_array(&key)?) })
    }

    pub fn header(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    fn nonce(&self, index: u32, last: bool) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..7].copy_from_slice(&self.header[8..15]);
        n[7..11].copy_from_slice(&index.to_be_bytes());
        n[11] = last as u8;
        n
    }

    pub fn encrypt_chunk(&self, index: u32, last: bool, plain: &[u8]) -> Vec<u8> {
        assert!(plain.len() <= CHUNK_LEN);
        Aes256Gcm::new(self.key.as_slice().into())
            .encrypt(
                Nonce::from_slice(&self.nonce(index, last)),
                Payload { msg: plain, aad: &self.header },
            )
            .expect("AES-GCM encryption")
    }

    pub fn decrypt_chunk(&self, index: u32, last: bool, sealed: &[u8]) -> Result<Vec<u8>> {
        Aes256Gcm::new(self.key.as_slice().into())
            .decrypt(
                Nonce::from_slice(&self.nonce(index, last)),
                Payload { msg: sealed, aad: &self.header },
            )
            .map_err(|_| Error::Tampered)
    }
}

/// Read until `buf` is full or the input ends. Returns bytes read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Encrypt a whole stream. Returns the file's 76-byte header (its fingerprint in the folder manifest).
pub fn encrypt_stream(content_key: &[u8; 32], mut input: impl Read, mut out: impl Write) -> Result<[u8; HEADER_LEN]> {
    let fc = FileCipher::new(content_key);
    out.write_all(fc.header())?;
    let mut cur = Zeroizing::new(vec![0u8; CHUNK_LEN]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK_LEN]);
    let mut cur_len = read_full(&mut input, &mut cur)?;
    let mut index: u32 = 0;
    loop {
        if cur_len < CHUNK_LEN {
            out.write_all(&fc.encrypt_chunk(index, true, &cur[..cur_len]))?;
            break;
        }
        let next_len = read_full(&mut input, &mut next)?;
        out.write_all(&fc.encrypt_chunk(index, false, &cur[..cur_len]))?;
        index = index.checked_add(1).ok_or_else(|| Error::Invalid("file too large".into()))?;
        if next_len == 0 {
            // The data ended exactly on a chunk boundary: write an empty final
            // chunk so the reader can always tell where the file ends.
            out.write_all(&fc.encrypt_chunk(index, true, &[]))?;
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
    out.flush()?;
    Ok(*fc.header())
}

/// Decrypt a whole stream. Fails if anything was changed, reordered or cut off.
pub fn decrypt_stream(content_key: &[u8; 32], mut input: impl Read, mut out: impl Write) -> Result<()> {
    let mut header = [0u8; HEADER_LEN];
    if read_full(&mut input, &mut header)? != HEADER_LEN {
        return Err(Error::Invalid("file too short".into()));
    }
    let fc = FileCipher::open(content_key, &header)?;
    let full = CHUNK_LEN + TAG_LEN;
    let mut cur = vec![0u8; full];
    let mut next = vec![0u8; full];
    let mut cur_len = read_full(&mut input, &mut cur)?;
    let mut index: u32 = 0;
    loop {
        if cur_len < TAG_LEN {
            return Err(Error::Tampered);
        }
        let next_len = if cur_len == full { read_full(&mut input, &mut next)? } else { 0 };
        let last = next_len == 0;
        let plain = Zeroizing::new(fc.decrypt_chunk(index, last, &cur[..cur_len])?);
        out.write_all(&plain)?;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        index = index.checked_add(1).ok_or(Error::Tampered)?;
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(len: usize) {
        let key = [3u8; 32];
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let mut enc = Vec::new();
        encrypt_stream(&key, &data[..], &mut enc).unwrap();
        assert_eq!(enc.len() as u64, encrypted_len(len as u64), "len {len}");
        assert_eq!(plain_len(enc.len() as u64).unwrap(), len as u64);
        let mut dec = Vec::new();
        decrypt_stream(&key, &enc[..], &mut dec).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn sizes() {
        for len in [0, 1, 100, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, 3 * CHUNK_LEN, 3 * CHUNK_LEN + 7] {
            roundtrip(len);
        }
    }

    #[test]
    fn detects_tampering_and_truncation() {
        let key = [3u8; 32];
        let data = vec![5u8; 2 * CHUNK_LEN + 10];
        let mut enc = Vec::new();
        encrypt_stream(&key, &data[..], &mut enc).unwrap();
        let mut bad = enc.clone();
        bad[HEADER_LEN + 5] ^= 1;
        assert!(decrypt_stream(&key, &bad[..], &mut Vec::new()).is_err());
        let cut = &enc[..HEADER_LEN + 2 * (CHUNK_LEN + TAG_LEN)];
        assert!(decrypt_stream(&key, cut, &mut Vec::new()).is_err());
        assert!(decrypt_stream(&[4u8; 32], &enc[..], &mut Vec::new()).is_err());
    }
}
