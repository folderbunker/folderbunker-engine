//! Nuke: delete files, folders or a whole vault so they cannot be recovered.
//! See VAULT_FORMAT.md section 7. The Mac app follows the same steps.
//!
//! Every vault file is already encrypted, so "unrecoverable" comes from
//! destroying keys (crypto-shredding), backed up by overwriting the data:
//!
//! 1. The 76-byte file header holds the file's own key. It is overwritten
//!    with random bytes first, so the file can never be decrypted again,
//!    not even with the vault password or recovery key.
//! 2. The rest of the file is encrypted once more, in place, with a key made
//!    from a throwaway random 128-character password (letters, digits and
//!    symbols) that is never stored or shown and is wiped from memory.
//! 3. The file is renamed to a random name, cut to zero length and deleted.
//!
//! For a whole vault, the config file holding every wrapped copy of the master
//! key (password, recovery key, members) is shredded first: from that moment
//! nothing in the vault can be decrypted, even if a later step fails.
//!
//! Limits (also shown in the apps): on SSDs and flash drives the drive itself
//! may keep old copies of overwritten blocks, so overwriting is a best effort;
//! key destruction is what makes recovery impossible. Copies outside this
//! computer (cloud sync version history, Time Machine, File History, backups)
//! are not reached.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::rngs::OsRng;
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::file::HEADER_LEN;
use crate::names::SUFFIX;
use crate::tree::{disk, DirId, Tree, DIR_ID_FILE};
use crate::util::{hkdf, random};
use crate::vault::CONFIG_FILE;
use crate::{Error, Result};

/// Length of the throwaway password used for the extra encryption pass.
pub const NUKE_PASSWORD_LEN: usize = 128;

const BLOCK: usize = 1 << 16;

/// The characters the throwaway password is drawn from: the 94 printable ASCII
/// characters (letters, digits and symbols). 128 of them carry about 839 bits.
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

/// A fresh random 128-character password, never stored anywhere.
pub fn throwaway_password() -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(NUKE_PASSWORD_LEN));
    for _ in 0..NUKE_PASSWORD_LEN {
        s.push(ALPHABET[OsRng.gen_range(0..ALPHABET.len())] as char);
    }
    s
}

/// Overwrite and delete one file on disk (any file, not only vault files).
/// Works in place: the file is never copied, so no unshredded copy is left behind.
pub fn shred_file(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!("not a file: {}", path.display())));
    }
    if meta.permissions().readonly() {
        let mut p = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        fs::set_permissions(path, p)?;
    }
    let f = overwrite(path, meta.len())?;
    if meta.len() > 0 {
        // Cut to zero length so the blocks are handed back to the disk.
        f.set_len(0)?;
        f.sync_all()?;
    }
    drop(f);

    // Pass 3: a random name, so the encrypted name is gone from the folder too, then delete.
    let renamed = random_sibling(path);
    let target = match fs::rename(path, &renamed) {
        Ok(()) => renamed,
        Err(_) => path.to_path_buf(),
    };
    fs::remove_file(&target)?;
    Ok(())
}

/// Passes 1 and 2 of `shred_file`, in place. Returns the open file.
fn overwrite(path: &Path, len: u64) -> Result<File> {
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;

    // Pass 1: destroy the header (the file's own key) with random bytes.
    let head = len.min(HEADER_LEN as u64) as usize;
    if head > 0 {
        let mut r = vec![0u8; head];
        OsRng.fill(&mut r[..]);
        f.write_all(&r)?;
        f.sync_all()?;
    }

    // Pass 2: encrypt everything again with a key from a throwaway 128-character password.
    if len > 0 {
        let password = throwaway_password();
        let mut key = hkdf::<32>(password.as_bytes(), b"FolderBunker nuke one-time key");
        drop(password);
        let cipher = Aes256Gcm::new((&key).into());
        key.zeroize();
        let nonce_base = random::<4>();
        f.seek(SeekFrom::Start(0))?;
        let mut buf = vec![0u8; BLOCK];
        let mut pos = 0u64;
        let mut index = 0u64;
        while pos < len {
            let n = ((len - pos) as usize).min(BLOCK);
            f.seek(SeekFrom::Start(pos))?;
            read_or_random(&mut f, &mut buf[..n])?;
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&nonce_base);
            nonce[4..].copy_from_slice(&index.to_be_bytes());
            // GCM without its tag is AES-256-CTR: a full-strength encryption of these bytes.
            cipher
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut buf[..n])
                .map_err(|_| Error::Invalid("encryption failed".into()))?;
            f.seek(SeekFrom::Start(pos))?;
            f.write_all(&buf[..n])?;
            pos += n as u64;
            index += 1;
        }
        buf.zeroize();
        f.sync_all()?;
    }
    Ok(f)
}

/// Read exactly `buf.len()` bytes; if the file is shorter than expected (changed
/// under us), fill the rest with random bytes rather than failing.
fn read_or_random(f: &mut File, buf: &mut [u8]) -> Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..])? {
            0 => {
                OsRng.fill(&mut buf[got..]);
                break;
            }
            n => got += n,
        }
    }
    Ok(())
}

fn random_sibling(path: &Path) -> PathBuf {
    let name: String = (0..24).map(|_| (b'a' + OsRng.gen_range(0..26u8)) as char).collect();
    path.with_file_name(format!("{name}.nuked"))
}

/// Shred every file under `dir` (any depth), then remove the folders.
pub fn shred_dir(dir: &Path) -> Result<()> {
    let mut first_err = None;
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        let ft = fs::symlink_metadata(&p)?.file_type();
        let r = if ft.is_dir() {
            shred_dir(&p)
        } else if ft.is_file() {
            shred_file(&p)
        } else {
            fs::remove_file(&p).map_err(Error::from)
        };
        if let Err(e) = r {
            first_err.get_or_insert(e);
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    fs::remove_dir(dir)?;
    Ok(())
}

/// Nuke one file or folder (with everything inside it) of an unlocked vault.
/// Folders are handled like `disk::remove`: the entry first, so a crash halfway
/// leaves no broken entry, then the contents through their storage directories.
pub fn nuke_entry(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<()> {
    let enc = t.names().encrypt(parent, name)?;
    let entry = disk::storage(root, t, parent).join(&enc);
    let j = crate::local::Journaled::start(t, &[*parent])?;
    if entry.is_dir() {
        let id = t.open_child_id(parent, &enc, &fs::read(entry.join(DIR_ID_FILE))?)?;
        shred_dir(&entry)?;
        nuke_folder_contents(root, t, &id)?;
    } else if entry.is_file() {
        shred_file(&entry)?;
    } else {
        return Err(Error::Invalid(format!("not found: {name}")));
    }
    // Format 2: drop it from the folder manifest, so the vault stays consistent.
    crate::integrity::update(root, t, parent, |m| {
        m.entries.remove(&enc);
    })?;
    j.done()
}

fn nuke_folder_contents(root: &Path, t: &Tree, id: &DirId) -> Result<()> {
    let storage = disk::storage(root, t, id);
    if !storage.exists() {
        return Ok(());
    }
    // Sub-folders first (their ids are needed to find their storage directories).
    for e in fs::read_dir(&storage)? {
        let e = e?;
        let enc = e.file_name().to_string_lossy().to_string();
        if enc.ends_with(SUFFIX) && e.file_type()?.is_dir() {
            if let Ok(sealed) = fs::read(e.path().join(DIR_ID_FILE)) {
                if let Ok(child) = t.open_child_id(id, &enc, &sealed) {
                    nuke_folder_contents(root, t, &child)?;
                }
            }
        }
    }
    shred_dir(&storage)?;
    // Remove the 2-character bucket folder if it is now empty.
    if let Some(bucket) = storage.parent() {
        let _ = fs::remove_dir(bucket);
    }
    Ok(())
}

/// Nuke a whole vault folder: the config (all wrapped master keys) first, then
/// the encrypted data, then the folder itself (if nothing else is in it). Needs no keys, so it
/// also destroys leftovers such as half-finished re-keys.
pub fn nuke_vault(root: &Path) -> Result<()> {
    if !root.join(CONFIG_FILE).is_file() {
        return Err(Error::Invalid("this folder is not a FolderBunker vault".into()));
    }
    // Every file that holds a copy of the master key, wrapped.
    for name in [
        CONFIG_FILE.to_string(),
        format!("{CONFIG_FILE}.next"),
        format!("{CONFIG_FILE}.tmp"),
        format!("{CONFIG_FILE}.v1"),
        format!("{CONFIG_FILE}.damaged"),
    ] {
        let p = root.join(name);
        if p.is_file() {
            shred_file(&p)?;
        }
    }
    for name in ["d", "d.next", "d.old"] {
        let p = root.join(name);
        if p.is_dir() {
            shred_dir(&p)?;
        }
    }
    // Small helper files the apps or the system may leave (never key material).
    for e in fs::read_dir(root)? {
        let p = e?.path();
        let n = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        if p.is_file()
            && (n == ".ds_store" || n == "desktop.ini" || n.starts_with("vault.fbk.json") || n.starts_with("vault.fbs") || n == crate::safety::EXTRA_FILE || n == "rekey.lock")
        {
            shred_file(&p)?;
        }
    }
    // Anything else was put there by the user, not by FolderBunker: leave it, and the folder with it.
    let _ = fs::remove_dir(root);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;
    use crate::tree::ROOT_DIR_ID;
    use crate::vault::KdfCost;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fbnuke-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn password_shape() {
        let p = throwaway_password();
        assert_eq!(p.len(), 128);
        assert!(p.bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(*p, *throwaway_password());
    }

    #[test]
    fn overwrite_destroys_key_and_data() {
        let d = tmp("over");
        fs::create_dir_all(&d).unwrap();
        let key = [9u8; 32];
        let plain = vec![0u8; 150_000];
        let mut enc = vec![];
        crate::file::encrypt_stream(&key, &plain[..], &mut enc).unwrap();
        let p = d.join("x.fbn");
        fs::write(&p, &enc).unwrap();
        drop(overwrite(&p, enc.len() as u64).unwrap());
        let after = fs::read(&p).unwrap();
        assert_eq!(after.len(), enc.len());
        // The file key is gone: the right content key no longer opens it.
        assert!(crate::file::decrypt_stream(&key, &after[..], &mut vec![]).is_err());
        // Practically every byte changed.
        let same = after.iter().zip(&enc).filter(|(a, b)| a == b).count();
        assert!(same < enc.len() / 100, "{same} bytes unchanged");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn shred_one_file() {
        let d = tmp("file");
        fs::create_dir_all(&d).unwrap();
        let p = d.join("a.fbn");
        fs::write(&p, vec![7u8; 200_000]).unwrap();
        shred_file(&p).unwrap();
        assert!(!p.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        let e = d.join("empty");
        fs::write(&e, b"").unwrap();
        shred_file(&e).unwrap();
        assert!(!e.exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nuke_entries_and_vault() {
        let d = tmp("vault");
        let c = store::create(&d, "pw-long-enough", KdfCost { m_kib: 1024, t: 1, p: 1 }).unwrap();
        let t = c.vault.tree();
        let a = disk::mkdir(&d, &t, &ROOT_DIR_ID, "Projects").unwrap();
        let b = disk::mkdir(&d, &t, &a, "2026").unwrap();
        disk::write_file(&d, &t, &b, "deep.txt", &vec![1u8; 70_000][..], false).unwrap();
        disk::write_file(&d, &t, &ROOT_DIR_ID, "keep.txt", &b"keep"[..], false).unwrap();
        disk::write_file(&d, &t, &ROOT_DIR_ID, "gone.txt", &b"secret"[..], false).unwrap();
        let storage_b = disk::storage(&d, &t, &b);

        nuke_entry(&d, &t, &ROOT_DIR_ID, "gone.txt").unwrap();
        nuke_entry(&d, &t, &ROOT_DIR_ID, "Projects").unwrap();
        let names: Vec<String> = disk::list(&d, &t, &ROOT_DIR_ID).unwrap().into_iter().map(|e| e.0).collect();
        assert_eq!(names, vec!["keep.txt".to_string()]);
        assert!(!storage_b.exists() && !disk::storage(&d, &t, &a).exists());
        let mut out = vec![];
        disk::read_file(&d, &t, &ROOT_DIR_ID, "keep.txt", &mut out).unwrap();
        assert_eq!(out, b"keep");
        // Only the top folder's storage directory is left.
        let buckets = fs::read_dir(d.join("d")).unwrap().count();
        assert_eq!(buckets, 1);

        nuke_vault(&d).unwrap();
        assert!(!d.exists());
        assert!(nuke_vault(&d).is_err());
    }
}
