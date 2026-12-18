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

use crate::integrity::Integrity;
use crate::names::{NameCipher, SUFFIX};
use crate::util::{base32, open, random, seal, to_array};
use crate::{Error, Result};

pub use crate::names::ROOT_DIR_ID;

pub const DATA_DIR: &str = "d";
pub const DIR_ID_FILE: &str = "dir.fbid";
/// Deepest folder nesting the engine walks. Far beyond any real vault; a crafted vault nested
/// tens of thousands of levels deep is reported instead of overflowing the stack.
pub const MAX_FOLDER_DEPTH: usize = 256;
pub const SELF_ID_FILE: &str = "dirid.fbid";

pub type DirId = [u8; 16];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    File,
    Folder,
}

pub struct Tree {
    path_key: zeroize::Zeroizing<[u8; 32]>,
    content_key: zeroize::Zeroizing<[u8; 32]>,
    names: NameCipher,
    data_dir: String,
    integrity: Option<Integrity>,
    journal: Option<std::path::PathBuf>,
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
        Tree { path_key: zeroize::Zeroizing::new(path_key), content_key: zeroize::Zeroizing::new(content_key), names, data_dir: DATA_DIR.into(), integrity: None, journal: None }
    }

    /// Keep folder manifests and the state file up to date (format 2).
    pub fn with_integrity(mut self, i: Integrity) -> Self {
        self.integrity = Some(i);
        self
    }

    /// Work on another data directory than `d` (used while re-keying: `d.next`, `d.old`).
    pub fn with_data_dir(mut self, dir: &str) -> Self {
        self.data_dir = dir.into();
        self
    }

    /// Note each change in this computer's journal first, so a crash halfway is
    /// repaired silently on the next unlock (VAULT_FORMAT.md 6.7).
    pub fn with_journal(mut self, path: std::path::PathBuf) -> Self {
        self.journal = Some(path);
        self
    }

    /// The same tree without manifests (reading old data during a re-key).
    pub fn without_integrity(mut self) -> Self {
        self.integrity = None;
        self
    }

    pub fn integrity(&self) -> Option<&Integrity> {
        self.integrity.as_ref()
    }

    pub fn journal(&self) -> Option<&std::path::Path> {
        self.journal.as_deref()
    }

    pub fn data_dir(&self) -> &str {
        &self.data_dir
    }

    /// The state file that goes with this tree's data directory: `vault.fbs` for `d`, `vault.fbs.next` for `d.next`.
    pub fn state_file(&self) -> String {
        match self.data_dir.strip_prefix(DATA_DIR) {
            Some(rest) if !rest.is_empty() => format!("{}{rest}", crate::integrity::STATE_FILE),
            _ => crate::integrity::STATE_FILE.to_string(),
        }
    }

    pub fn names(&self) -> &NameCipher {
        &self.names
    }

    pub fn content_key(&self) -> &[u8; 32] {
        &self.content_key
    }

    /// Storage directory of a folder, relative to the vault root, with `/` separators.
    pub fn storage_path(&self, id: &DirId) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.path_key.as_slice()).expect("any key length");
        mac.update(id);
        let h = base32(&mac.finalize().into_bytes()[..20]);
        format!("{}/{}/{}", self.data_dir, &h[..2], &h[2..])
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

/// Helpers that work on a real folder on disk (used by the apps, the CLI and the tests).
pub mod disk {
    use std::fs;
    use std::io::Read;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::integrity::{self, Entry};
    use crate::local::Journaled;

    pub fn init_root(root: &Path, t: &Tree) -> Result<()> {
        let p = root.join(t.storage_path(&ROOT_DIR_ID));
        fs::create_dir_all(&p)?;
        fs::write(p.join(SELF_ID_FILE), t.seal_self_id(&ROOT_DIR_ID))?;
        integrity::create_empty(root, t, &ROOT_DIR_ID, None)?;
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
        let j = Journaled::start(t, &[*parent])?;
        let id = Tree::new_dir_id();
        // Storage first, then the entry: a crash leaves an unused directory, never a dangling entry.
        let s = storage(root, t, &id);
        fs::create_dir_all(&s)?;
        fs::write(s.join(SELF_ID_FILE), t.seal_self_id(&id))?;
        let fp = integrity::create_empty(root, t, &id, Some(*parent))?;
        fs::create_dir(&entry)?;
        fs::write(entry.join(DIR_ID_FILE), t.seal_child_id(parent, &enc, &id))?;
        integrity::update(root, t, parent, |m| {
            m.entries.insert(enc.clone(), Entry { kind: EntryKind::Folder, fingerprint: fp, child: Some(id) });
        })?;
        j.done()?;
        Ok(id)
    }

    /// Every entry on disk, unfiltered: (plain name, kind, encrypted name).
    pub fn list_raw(root: &Path, t: &Tree, id: &DirId) -> Result<Vec<(String, EntryKind, String)>> {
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
        Ok(out)
    }

    /// List a folder: (plain name, kind, encrypted on-disk name), folders first, then by name.
    /// In a format 2 vault, entries its manifest does not list (added or put back outside
    /// FolderBunker and not accepted) are left out (VAULT_FORMAT.md 6.9).
    pub fn list(root: &Path, t: &Tree, id: &DirId) -> Result<Vec<(String, EntryKind, String)>> {
        let mut out = list_raw(root, t, id)?;
        if t.integrity().is_some() {
            if let Ok(m) = integrity::load_manifest(root, t, id) {
                out.retain(|(_, _, enc)| m.entries.contains_key(enc));
            }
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
        usage_at(root, t, id, 0)
    }

    fn usage_at(root: &Path, t: &Tree, id: &DirId, depth: usize) -> Result<u64> {
        if depth > super::MAX_FOLDER_DEPTH {
            return Err(Error::Invalid("folders nested too deep".into()));
        }
        let mut total = 0;
        for (name, kind, enc) in list(root, t, id)? {
            total += match kind {
                EntryKind::File => file_size(root, t, id, &enc)?,
                EntryKind::Folder => match child_dir(root, t, id, &name)? {
                    Some(c) => usage_at(root, t, &c, depth + 1)?,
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
        let staged = stage_file(root, t, parent, name, input)?;
        commit_staged(root, t, parent, name, staged, replace)
    }

    /// A file encrypted under a temporary name, not yet in its folder (see `stage_file`).
    pub struct Staged {
        tmp: std::path::PathBuf,
        enc: String,
        header: [u8; crate::file::HEADER_LEN],
    }

    impl Staged {
        /// Removes the temporary file (Cancel, or a check that failed).
        pub fn discard(self) {
            let _ = fs::remove_file(&self.tmp);
        }

        /// True if the encrypted file decrypts to exactly what `original` holds, read to its end.
        /// Reads the temporary file in 64 KiB chunks, so a big file needs no more memory than that.
        pub fn matches(&self, t: &Tree, original: impl std::io::Read) -> Result<bool> {
            let input = std::io::BufReader::new(fs::File::open(&self.tmp)?);
            let mut cmp = Compare { original, same: true };
            if let Err(e) = crate::file::decrypt_stream(t.content_key(), input, &mut cmp) {
                // Once a difference is found the original is no longer read, so an error then is
                // the encrypted copy's; before that, it may be the original's (or Cancel).
                return if cmp.same { Err(e) } else { Ok(false) };
            }
            let mut rest = [0u8; 1];
            Ok(cmp.same && read_some(&mut cmp.original, &mut rest)? == 0)
        }
    }

    fn read_some(r: &mut impl std::io::Read, buf: &mut [u8]) -> Result<usize> {
        loop {
            match r.read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => return Ok(other?),
            }
        }
    }

    /// A writer that compares what is written with `original`, byte for byte.
    struct Compare<R> {
        original: R,
        same: bool,
    }

    impl<R: std::io::Read> std::io::Write for Compare<R> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.same {
                let mut theirs = vec![0u8; buf.len()];
                if let Err(e) = self.original.read_exact(&mut theirs) {
                    if e.kind() != std::io::ErrorKind::UnexpectedEof {
                        return Err(e);
                    }
                    self.same = false;
                } else if theirs != buf {
                    self.same = false;
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Step 1 of a write: encrypt `input` to a temporary file in `parent`'s folder. Nothing in the
    /// vault changes yet, so this (the slow part for a big file) can run while the vault is in use.
    /// If `input` fails (for example because the person pressed Cancel), the temporary file is removed.
    pub fn stage_file(root: &Path, t: &Tree, parent: &DirId, name: &str, input: impl std::io::Read) -> Result<Staged> {
        let enc = t.names().encrypt(parent, name)?;
        let dir = storage(root, t, parent);
        let tmp = dir.join(format!("{enc}.tmp"));
        let out = std::io::BufWriter::new(fs::File::create(&tmp)?);
        match crate::file::encrypt_stream(t.content_key(), std::io::BufReader::new(input), out) {
            Ok(header) => Ok(Staged { tmp, enc, header }),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// Step 2 of a write: put the staged file in place as `name`, replacing a file of that name
    /// when `replace` is true, and record it in the folder's manifest. Quick.
    pub fn commit_staged(root: &Path, t: &Tree, parent: &DirId, name: &str, staged: Staged, replace: bool) -> Result<()> {
        let r = (|| {
            let existing = find_ignore_case(root, t, parent, name)?;
            if let Some((n, kind)) = &existing {
                if !replace || *kind == EntryKind::Folder {
                    return Err(Error::Invalid(format!("already exists: {n}")));
                }
            }
            let dir = storage(root, t, parent);
            let j = Journaled::start(t, &[*parent])?;
            let mut removed = None;
            if let Some((existing, EntryKind::File)) = existing {
                let old = t.names().encrypt(parent, &existing)?;
                if old != staged.enc {
                    fs::remove_file(dir.join(&old))?;
                    removed = Some(old);
                }
            }
            fs::rename(&staged.tmp, dir.join(&staged.enc))?;
            integrity::update(root, t, parent, |m| {
                if let Some(old) = &removed {
                    m.entries.remove(old);
                }
                let fp = integrity::header_fingerprint(&staged.header);
                m.entries.insert(staged.enc.clone(), Entry { kind: EntryKind::File, fingerprint: fp, child: None });
            })?;
            j.done()
        })();
        if r.is_err() && staged.tmp.exists() {
            let _ = fs::remove_file(&staged.tmp);
        }
        r
    }

    /// Decrypt file `name` in `parent` into `out`. In a format 2 vault the file must be
    /// the version its folder manifest lists; an older or swapped copy gives `Error::Changed`.
    pub fn read_file(root: &Path, t: &Tree, parent: &DirId, name: &str, out: impl std::io::Write) -> Result<()> {
        read_file_inner(root, t, parent, name, out, true)
    }

    /// Like `read_file`, without the manifest check: "Open the older version anyway".
    pub fn read_file_unchecked(root: &Path, t: &Tree, parent: &DirId, name: &str, out: impl std::io::Write) -> Result<()> {
        read_file_inner(root, t, parent, name, out, false)
    }

    /// Like `read_file`, but only `len` bytes from `offset`.
    pub fn read_file_range(root: &Path, t: &Tree, parent: &DirId, name: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let enc = t.names().encrypt(parent, name)?;
        let mut input = fs::File::open(storage(root, t, parent).join(&enc))?;
        let mut header = [0u8; crate::file::HEADER_LEN];
        input.read_exact(&mut header).map_err(|_| Error::Invalid("file too short".into()))?;
        check_version(root, t, parent, &enc, &header)?;
        crate::file::decrypt_range(t.content_key(), input, offset, len)
    }

    /// Opens file `name` in `parent` for reading any part of it, as often as needed: what the
    /// in-app video player uses. The file is checked against its folder manifest once, here, and
    /// kept open, so a copy swapped in later is not read. Only the 64 KiB chunks asked for are
    /// decrypted, in memory, each authenticated with its place in the file.
    pub fn open_reader(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<RangeReader> {
        let enc = t.names().encrypt(parent, name)?;
        let mut file = fs::File::open(storage(root, t, parent).join(&enc))?;
        let mut header = [0u8; crate::file::HEADER_LEN];
        file.read_exact(&mut header).map_err(|_| Error::Invalid("file too short".into()))?;
        check_version(root, t, parent, &enc, &header)?;
        let plain = crate::file::plain_len(file.metadata()?.len())?;
        let cipher = crate::file::FileCipher::open(t.content_key(), &header)?;
        Ok(RangeReader { file, cipher, plain, cached: None })
    }

    /// See `open_reader`.
    pub struct RangeReader {
        file: fs::File,
        cipher: crate::file::FileCipher,
        plain: u64,
        /// The last chunk decrypted (players often read a chunk in several small pieces).
        cached: Option<(u64, zeroize::Zeroizing<Vec<u8>>)>,
    }

    impl RangeReader {
        /// The decrypted size.
        pub fn size(&self) -> u64 {
            self.plain
        }

        fn chunk(&mut self, index: u64) -> Result<&[u8]> {
            use crate::file::{CHUNK_LEN, HEADER_LEN, TAG_LEN};
            use std::io::{Seek, SeekFrom};
            if self.cached.as_ref().map(|c| c.0) != Some(index) {
                let last = self.plain / CHUNK_LEN as u64;
                let start = HEADER_LEN as u64 + index * (CHUNK_LEN + TAG_LEN) as u64;
                let len = if index == last { (self.plain - index * CHUNK_LEN as u64) as usize + TAG_LEN } else { CHUNK_LEN + TAG_LEN };
                let mut sealed = vec![0u8; len];
                self.file.seek(SeekFrom::Start(start))?;
                self.file.read_exact(&mut sealed).map_err(|_| Error::Tampered)?;
                let i = u32::try_from(index).map_err(|_| Error::Tampered)?;
                let plain = zeroize::Zeroizing::new(self.cipher.decrypt_chunk(i, index == last, &sealed)?);
                self.cached = Some((index, plain));
            }
            Ok(&self.cached.as_ref().expect("just filled").1)
        }

        /// Fills `buf` from `offset`; returns how many bytes were read (0 at the end).
        pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            use crate::file::CHUNK_LEN;
            let mut done = 0;
            while done < buf.len() {
                let at = offset.saturating_add(done as u64);
                if at >= self.plain {
                    break;
                }
                let index = at / CHUNK_LEN as u64;
                let within = (at % CHUNK_LEN as u64) as usize;
                let c = self.chunk(index)?;
                if within >= c.len() {
                    break;
                }
                let n = (c.len() - within).min(buf.len() - done);
                buf[done..done + n].copy_from_slice(&c[within..within + n]);
                done += n;
            }
            Ok(done)
        }
    }

    /// In a format 2 vault, `Error::Changed` unless the file with this header is the one its folder lists.
    fn check_version(root: &Path, t: &Tree, parent: &DirId, enc: &str, header: &[u8; crate::file::HEADER_LEN]) -> Result<()> {
        if t.integrity().is_some() {
            let m = integrity::load_manifest(root, t, parent)?;
            match m.entries.get(enc) {
                Some(e) if e.kind == EntryKind::File && e.fingerprint == integrity::header_fingerprint(header) => {}
                _ => return Err(Error::Changed),
            }
        }
        Ok(())
    }

    fn read_file_inner(root: &Path, t: &Tree, parent: &DirId, name: &str, out: impl std::io::Write, checked: bool) -> Result<()> {
        let enc = t.names().encrypt(parent, name)?;
        let mut input = std::io::BufReader::new(fs::File::open(storage(root, t, parent).join(&enc))?);
        let mut header = [0u8; crate::file::HEADER_LEN];
        input.read_exact(&mut header).map_err(|_| Error::Invalid("file too short".into()))?;
        if checked {
            check_version(root, t, parent, &enc, &header)?;
        }
        crate::file::decrypt_stream(t.content_key(), (&header[..]).chain(input), out)
    }

    /// "Open the older version anyway": make the file's current version the one its folder
    /// manifest lists (VAULT_FORMAT.md 6.9). No-op in a format 1 vault.
    pub fn accept_file_version(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<()> {
        if t.integrity().is_none() {
            return Ok(());
        }
        let enc = t.names().encrypt(parent, name)?;
        let fp = integrity::file_fingerprint(&storage(root, t, parent).join(&enc))?;
        integrity::update(root, t, parent, |m| {
            m.entries.insert(enc.clone(), Entry { kind: EntryKind::File, fingerprint: fp, child: None });
        })
    }

    /// Is this file the version its folder manifest lists? Always true in a format 1 vault.
    pub fn file_matches_manifest(root: &Path, t: &Tree, parent: &DirId, enc: &str) -> Result<bool> {
        if t.integrity().is_none() {
            return Ok(true);
        }
        let m = integrity::load_manifest(root, t, parent)?;
        let fp = integrity::file_fingerprint(&storage(root, t, parent).join(enc))?;
        Ok(m.entries.get(enc).is_some_and(|e| e.fingerprint == fp))
    }

    /// Delete a file or a whole folder (with everything inside it).
    pub fn remove(root: &Path, t: &Tree, parent: &DirId, name: &str) -> Result<()> {
        let enc = t.names().encrypt(parent, name)?;
        let j = Journaled::start(t, &[*parent])?;
        remove_entry(root, t, parent, &enc)?;
        integrity::update(root, t, parent, |m| {
            m.entries.remove(&enc);
        })?;
        j.done()
    }

    fn remove_entry(root: &Path, t: &Tree, parent: &DirId, enc: &str) -> Result<()> {
        let entry = storage(root, t, parent).join(enc);
        if entry.is_dir() {
            let id = t.open_child_id(parent, enc, &fs::read(entry.join(DIR_ID_FILE))?)?;
            let s = storage(root, t, &id);
            if s.is_dir() {
                for (_, _, child) in list_raw(root, t, &id)? {
                    remove_entry(root, t, &id, &child)?;
                }
            }
            // Entry first: if we crash after this, only an unreachable storage directory is left.
            fs::remove_dir_all(&entry)?;
            if s.is_dir() {
                fs::remove_dir_all(&s)?;
            }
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
            let j = Journaled::start(t, &[*from, *to, id])?;
            fs::create_dir(&new)?;
            fs::write(new.join(DIR_ID_FILE), t.seal_child_id(to, &new_enc, &id))?;
            fs::remove_dir_all(&old)?;
            integrity::move_folder(root, t, from, &old_enc, to, &new_enc, &id)?;
            j.done()
        } else {
            let j = Journaled::start(t, &[*from, *to])?;
            fs::rename(&old, &new)?;
            if t.integrity().is_some() {
                let fp = integrity::file_fingerprint(&new)?;
                let entry = Entry { kind: EntryKind::File, fingerprint: fp, child: None };
                if from == to {
                    integrity::update(root, t, from, |m| {
                        m.entries.remove(&old_enc);
                        m.entries.insert(new_enc.clone(), entry);
                    })?;
                } else {
                    integrity::update(root, t, from, |m| {
                        m.entries.remove(&old_enc);
                    })?;
                    integrity::update(root, t, to, |m| {
                        m.entries.insert(new_enc.clone(), entry);
                    })?;
                }
            }
            j.done()
        }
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
