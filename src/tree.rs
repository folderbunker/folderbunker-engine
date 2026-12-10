//! Sub-folders.
//!
//! Every folder in a vault has a random 16-byte folder id (the top folder's id
//! is all zeros). A folder's contents are stored in one flat storage
//! directory whose path comes from a keyed hash of its id:
//!
//!   d/<2 chars>/<30 chars>/      (base32 of HMAC-SHA256(dir path key, id), first 20 bytes)
//!
//! Inside a storage directory:
//!   <enc name>.fbn          a regular file  = an encrypted file (see file.rs)
//!   <enc name>.fbn/         a directory     = a sub-folder; it holds one file
//!       dir.fbid            the sub-folder's id, sealed with AES-256-GCM
//!   dirid.fbid              this folder's own id, sealed (lets a damaged vault be rebuilt)
//!
//! The whole vault looks like a flat list of random-named directories, so
//! the folder structure, depth and names stay hidden. Moving a sub-folder only
//! moves its small `<enc name>.fbn/` entry; its contents never move.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::names::{NameCipher, SUFFIX};
use crate::util::{base32, open, random, seal, to_array};
use crate::{Error, Result};

pub use crate::names::ROOT_DIR_ID;

pub const DATA_DIR: &str = "d";
pub const DIR_ID_FILE: &str = "dir.fbid";
pub const SELF_ID_FILE: &str = "dirid.fbid";

pub type DirId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    File,
    Folder,
}

pub struct Tree {
    path_key: [u8; 32],
    content_key: [u8; 32],
    names: NameCipher,
}

fn aad_child(parent: &DirId, enc_name: &str) -> Vec<u8> {
    let mut a = b"FolderBunker v1 dir id ".to_vec();
    a.extend_from_slice(parent);
    a.extend_from_slice(enc_name.as_bytes());
    a
}

const AAD_SELF: &[u8] = b"FolderBunker v1 own dir id";

impl Tree {
    pub fn new(path_key: [u8; 32], content_key: [u8; 32], names: NameCipher) -> Self {
        Tree { path_key, content_key, names }
    }

    pub fn names(&self) -> &NameCipher {
        &self.names
    }

    pub fn content_key(&self) -> &[u8; 32] {
        &self.content_key
    }

    /// Storage directory of a folder, relative to the vault root, with `/` separators.
    pub fn storage_path(&self, id: &DirId) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.path_key).expect("any key length");
        mac.update(id);
        let h = base32(&mac.finalize().into_bytes()[..20]);
        format!("{DATA_DIR}/{}/{}", &h[..2], &h[2..])
    }

    /// New random folder id.
    pub fn new_dir_id() -> DirId {
        let mut id = random::<16>();
        if id == ROOT_DIR_ID {
            id[0] = 1;
        }
        id
    }

    /// Contents of `<enc name>.fbn/dir.fbid` for a new sub-folder.
    pub fn seal_child_id(&self, parent: &DirId, enc_name: &str, child: &DirId) -> Vec<u8> {
        seal(&self.content_key, child, &aad_child(parent, enc_name))
    }

    /// Read a sub-folder's id from its `dir.fbid`. `enc_name` is the entry's on-disk name,
    /// so an entry copied to another folder or renamed outside the app is detected.
    pub fn open_child_id(&self, parent: &DirId, enc_name: &str, sealed: &[u8]) -> Result<DirId> {
        to_array(&open(&self.content_key, sealed, &aad_child(parent, enc_name), Error::Tampered)?)
    }

    /// Contents of a storage directory's `dirid.fbid`.
    pub fn seal_self_id(&self, id: &DirId) -> Vec<u8> {
        seal(&self.content_key, id, AAD_SELF)
    }

    pub fn open_self_id(&self, sealed: &[u8]) -> Result<DirId> {
        to_array(&open(&self.content_key, sealed, AAD_SELF, Error::Tampered)?)
    }

    /// Split a vault path like "Projects/2026/report.pdf" into its parts.
    pub fn split(path: &str) -> Vec<&str> {
        path.split(['/', '\\']).filter(|p| !p.is_empty()).collect()
    }
}

/// Helpers that work on a real folder on disk (used by the CLI and the tests;
/// the Windows live folder uses the `Tree` methods directly).
pub mod disk {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;

    pub fn init_root(root: &Path, t: &Tree) -> Result<()> {
        let p = root.join(t.storage_path(&ROOT_DIR_ID));
        fs::create_dir_all(&p)?;
        fs::write(p.join(SELF_ID_FILE), t.seal_self_id(&ROOT_DIR_ID))?;
        Ok(())
    }

    pub fn storage(root: &Path, t: &Tree, id: &DirId) -> PathBuf {
        root.join(t.storage_path(id))
    }

    /// Find the folder id for a list of folder names, starting at the top.
    pub fn resolve_dir(root: &Path, t: &Tree, parts: &[&str]) -> Result<DirId> {
        let mut id = ROOT_DIR_ID;
        for part in parts {
            id = child_dir(root, t, &id, part)?
                .ok_or_else(|| Error::Invalid(format!("no such folder: {part}")))?;
        }
        Ok(id)
    }

    /// The id of sub-folder `name` inside `parent`, if it exists.
    pub fn child_dir(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<Option<DirId>> {
        let enc = t.names().encrypt(parent, name)?;
        let entry = storage(root, t, parent).join(&enc);
        if !entry.is_dir() {
            return Ok(None);
        }
        Ok(Some(t.open_child_id(parent, &enc, &fs::read(entry.join(DIR_ID_FILE))?)?))
    }

    /// Create a sub-folder `name` inside folder `parent`. Returns its id.
    pub fn mkdir(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<DirId> {
        let enc = t.names().encrypt(parent, name)?;
        let entry = storage(root, t, parent).join(&enc);
        if entry.exists() {
            return Err(Error::Invalid(format!("already exists: {name}")));
        }
        let id = Tree::new_dir_id();
        // Storage first, then the entry: a crash leaves an unused directory, never a dangling entry.
        let s = storage(root, t, &id);
        fs::create_dir_all(&s)?;
        fs::write(s.join(SELF_ID_FILE), t.seal_self_id(&id))?;
        fs::create_dir(&entry)?;
        fs::write(entry.join(DIR_ID_FILE), t.seal_child_id(parent, &enc, &id))?;
        Ok(id)
    }

    /// List a folder: (plain name, kind, encrypted on-disk name), folders first, then by name.
    pub fn list(root: &Path, t: &Tree, id: &DirId) -> Result<Vec<(String, EntryKind, String)>> {
        let mut out = vec![];
        for e in fs::read_dir(storage(root, t, id))? {
            let e = e?;
            let enc = e.file_name().to_string_lossy().to_string();
            if !enc.ends_with(SUFFIX) {
                continue;
            }
            let name = t.names().decrypt(id, &enc)?;
            let kind = if e.file_type()?.is_dir() { EntryKind::Folder } else { EntryKind::File };
            out.push((name, kind, enc));
        }
        out.sort_by(|a, b| {
            (b.1 == EntryKind::Folder)
                .cmp(&(a.1 == EntryKind::Folder))
                .then_with(|| fold(&a.0).cmp(&fold(&b.0)))
        });
        Ok(out)
    }

    /// Case-insensitive comparison key (NFC, then lower case). See VAULT_FORMAT.md 4A.9.
    pub fn fold(name: &str) -> String {
        use unicode_normalization::UnicodeNormalization;
        name.nfc().collect::<String>().to_lowercase()
    }

    /// Existing entry whose name matches `name` ignoring case.
    pub fn find_ignore_case(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<Option<(String, EntryKind)>> {
        let key = fold(name);
        Ok(list(root, t, parent)?
            .into_iter()
            .find(|(n, _, _)| fold(n) == key)
            .map(|(n, k, _)| (n, k)))
    }

    /// Plain size of a file entry.
    pub fn file_size(root: &Path, t: &Tree, parent: &DirId, enc: &str) -> Result<u64> {
        crate::file::plain_len(fs::metadata(storage(root, t, parent).join(enc))?.len())
    }

    /// Total plain size of everything in a folder and its sub-folders.
    pub fn usage(root: &Path, t: &Tree, id: &DirId) -> Result<u64> {
        let mut total = 0;
        for (name, kind, enc) in list(root, t, id)? {
            total += match kind {
                EntryKind::File => file_size(root, t, id, &enc)?,
                EntryKind::Folder => match child_dir(root, t, id, &name)? {
                    Some(c) => usage(root, t, &c)?,
                    None => 0,
                },
            };
        }
        Ok(total)
    }

    /// Encrypt `input` into a new file `name` in `parent`. Written to a temporary
    /// name first and renamed at the end, so a crash never leaves a half file.
    pub fn write_file(root: &Path, t: &Tree, parent: &DirId, name: &str, input: impl std::io::Read, replace: bool) -> Result<()> {
        if let Some((existing, _)) = find_ignore_case(root, t, parent, name)? {
            if !replace {
                return Err(Error::Invalid(format!("already exists: {existing}")));
            }
        }
        let enc = t.names().encrypt(parent, name)?;
        let dir = storage(root, t, parent);
        let tmp = dir.join(format!("{enc}.tmp"));
        let out = std::io::BufWriter::new(fs::File::create(&tmp)?);
        if let Err(e) = crate::file::encrypt_stream(t.content_key(), std::io::BufReader::new(input), out) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if replace {
            if let Some((existing, EntryKind::File)) = find_ignore_case(root, t, parent, name)? {
                let old = t.names().encrypt(parent, &existing)?;
                if old != enc {
                    fs::remove_file(dir.join(old))?;
                }
            }
        }
        fs::rename(&tmp, dir.join(enc))?;
        Ok(())
    }

    /// Decrypt file `name` in `parent` into `out`.
    pub fn read_file(root: &Path, t: &Tree, parent: &DirId, name: &str, out: impl std::io::Write) -> Result<()> {
        let enc = t.names().encrypt(parent, name)?;
        let input = std::io::BufReader::new(fs::File::open(storage(root, t, parent).join(enc))?);
        crate::file::decrypt_stream(t.content_key(), input, out)
    }

    /// Delete a file or a whole folder (with everything inside it).
    pub fn remove(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<()> {
        let enc = t.names().encrypt(parent, name)?;
        let entry = storage(root, t, parent).join(&enc);
        if entry.is_dir() {
            let id = t.open_child_id(parent, &enc, &fs::read(entry.join(DIR_ID_FILE))?)?;
            for (child, _, _) in list(root, t, &id)? {
                remove(root, t, &id, &child)?;
            }
            // Entry first: if we crash after this, only an unreachable storage directory is left.
            fs::remove_dir_all(&entry)?;
            fs::remove_dir_all(storage(root, t, &id))?;
        } else {
            fs::remove_file(entry)?;
        }
        Ok(())
    }

    /// Rename and/or move a file or folder (VAULT_FORMAT.md 4A.7).
    pub fn rename(root: &Path, t: &Tree, from: &DirId, name: &str, to: &DirId, new_name: &str) -> Result<()> {
        let old_enc = t.names().encrypt(from, name)?;
        let new_enc = t.names().encrypt(to, new_name)?;
        if old_enc == new_enc && from == to {
            return Ok(());
        }
        let case_only = from == to && fold(name) == fold(new_name);
        if !case_only {
            if let Some((existing, _)) = find_ignore_case(root, t, to, new_name)? {
                return Err(Error::Invalid(format!("already exists: {existing}")));
            }
        }
        let old = storage(root, t, from).join(&old_enc);
        let new = storage(root, t, to).join(&new_enc);
        if old.is_dir() {
            let id = t.open_child_id(from, &old_enc, &fs::read(old.join(DIR_ID_FILE))?)?;
            if *to == id || is_inside(root, t, to, &id)? {
                return Err(Error::Invalid("cannot move a folder into itself".into()));
            }
            fs::create_dir(&new)?;
            fs::write(new.join(DIR_ID_FILE), t.seal_child_id(to, &new_enc, &id))?;
            fs::remove_dir_all(&old)?;
        } else {
            fs::rename(&old, &new)?;
        }
        Ok(())
    }

    /// Is folder `id` somewhere inside folder `ancestor`?
    fn is_inside(root: &Path, t: &Tree, id: &DirId, ancestor: &DirId) -> Result<bool> {
        for (name, kind, _) in list(root, t, ancestor)? {
            if kind == EntryKind::Folder {
                if let Some(c) = child_dir(root, t, ancestor, &name)? {
                    if c == *id || is_inside(root, t, id, &c)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> Tree {
        Tree::new([1u8; 32], [2u8; 32], NameCipher::new([3u8; 64]))
    }

    #[test]
    fn storage_paths() {
        let t = tree();
        let p = t.storage_path(&ROOT_DIR_ID);
        assert_eq!(p.len(), "d/".len() + 2 + 1 + 30);
        assert!(p.starts_with("d/"));
        assert_ne!(p, t.storage_path(&[9u8; 16]));
        assert!(p[2..].chars().all(|c| c == '/' || c.is_ascii_uppercase() || c.is_ascii_digit()));
    }

    #[test]
    fn child_id_bound_to_place() {
        let t = tree();
        let child = Tree::new_dir_id();
        let enc = t.names().encrypt(&ROOT_DIR_ID, "Projects").unwrap();
        let sealed = t.seal_child_id(&ROOT_DIR_ID, &enc, &child);
        assert_eq!(t.open_child_id(&ROOT_DIR_ID, &enc, &sealed).unwrap(), child);
        let other = t.names().encrypt(&ROOT_DIR_ID, "Other").unwrap();
        assert!(t.open_child_id(&ROOT_DIR_ID, &other, &sealed).is_err());
        assert!(t.open_child_id(&[5u8; 16], &enc, &sealed).is_err());
    }

    #[test]
    fn on_disk() {
        let root = std::env::temp_dir().join(format!("fbtree-{}", std::process::id()));
        let t = tree();
        disk::init_root(&root, &t).unwrap();
        let a = disk::mkdir(&root, &t, &ROOT_DIR_ID, "Projects").unwrap();
        let b = disk::mkdir(&root, &t, &a, "2026").unwrap();
        assert_eq!(disk::resolve_dir(&root, &t, &["Projects", "2026"]).unwrap(), b);
        let l = disk::list(&root, &t, &ROOT_DIR_ID).unwrap();
        assert_eq!(l[0].0, "Projects");
        assert_eq!(l[0].1, EntryKind::Folder);
        assert!(disk::mkdir(&root, &t, &ROOT_DIR_ID, "Projects").is_err());

        disk::write_file(&root, &t, &b, "report.txt", &b"hello"[..], false).unwrap();
        assert!(disk::write_file(&root, &t, &b, "REPORT.txt", &b"x"[..], false).is_err());
        assert_eq!(disk::usage(&root, &t, &ROOT_DIR_ID).unwrap(), 5);
        disk::rename(&root, &t, &b, "report.txt", &b, "Report.txt").unwrap();
        disk::rename(&root, &t, &b, "Report.txt", &ROOT_DIR_ID, "top.txt").unwrap();
        let mut out = Vec::new();
        disk::read_file(&root, &t, &ROOT_DIR_ID, "top.txt", &mut out).unwrap();
        assert_eq!(out, b"hello");
        assert!(disk::rename(&root, &t, &ROOT_DIR_ID, "Projects", &b, "Loop").is_err());
        disk::rename(&root, &t, &a, "2026", &ROOT_DIR_ID, "Archive").unwrap();
        assert!(disk::child_dir(&root, &t, &ROOT_DIR_ID, "Archive").unwrap().is_some());
        disk::remove(&root, &t, &ROOT_DIR_ID, "Projects").unwrap();
        let names: Vec<String> = disk::list(&root, &t, &ROOT_DIR_ID).unwrap().into_iter().map(|e| e.0).collect();
        assert_eq!(names, vec!["Archive".to_string(), "top.txt".to_string()]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
