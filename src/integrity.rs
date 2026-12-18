//! Whole-vault integrity (format 2, VAULT_FORMAT.md section 6).
//!
//! Every storage directory holds a sealed folder manifest, `dir.fbm`: the folder's id,
//! its parent's id, and one line per entry (kind, encrypted name, fingerprint, and for
//! a sub-folder its id). A file's fingerprint is SHA-256 of its 76-byte header, which
//! is new and random on every save, so it names one exact version of the file. A
//! sub-folder's fingerprint is the digest of its own manifest, so the top folder's
//! manifest digest covers the whole tree (a Merkle tree). That digest, the key epoch
//! and a vault-wide change counter are kept in the sealed state file `vault.fbs`.
//!
//! Manifests and the state file are sealed with AES-256-GCM under the manifest key,
//! so they reveal nothing (not even which folder is inside which) and cannot be
//! changed, swapped between folders or replaced by an older copy without detection.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::names::SUFFIX;
use crate::tree::{DirId, EntryKind, Tree, DIR_ID_FILE, ROOT_DIR_ID, SELF_ID_FILE};
use crate::util::{open, seal};
use crate::{Error, Result};

pub const MANIFEST_FILE: &str = "dir.fbm";
pub const STATE_FILE: &str = "vault.fbs";
const MANIFEST_MAGIC: &[u8; 4] = b"FBM2";
const STATE_MAGIC: &[u8; 4] = b"FBS2";
const AAD_MANIFEST: &[u8] = b"FolderBunker v2 manifest ";
const AAD_STATE: &[u8] = b"FolderBunker v2 state ";

/// What a `Tree` needs to keep manifests: the manifest key and which vault and epoch they belong to.
/// The key is wiped from memory when dropped.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Integrity {
    pub key: [u8; 32],
    pub vault_id: String,
    pub epoch: u32,
}

/// One entry of a folder manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub fingerprint: [u8; 32],
    /// The sub-folder's id (folders only).
    pub child: Option<DirId>,
}

/// A folder manifest (`dir.fbm`), in plain form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub folder: DirId,
    pub parent: Option<DirId>,
    /// Keyed by encrypted on-disk name (`<enc>.fbn`).
    pub entries: BTreeMap<String, Entry>,
}

/// SHA-256 of a file's 76-byte header: the file's fingerprint in its folder manifest.
pub fn header_fingerprint(header: &[u8]) -> [u8; 32] {
    Sha256::digest(header).into()
}

/// Fingerprint of an encrypted file on disk (reads only its header).
pub fn file_fingerprint(path: &Path) -> Result<[u8; 32]> {
    let mut h = [0u8; crate::file::HEADER_LEN];
    fs::File::open(path)?.read_exact(&mut h).map_err(|_| Error::Invalid("file too short".into()))?;
    Ok(header_fingerprint(&h))
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if self.0.len() < n {
            return Err(Error::Tampered);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
}

impl Manifest {
    pub fn new(folder: DirId, parent: Option<DirId>) -> Self {
        Manifest { folder, parent, entries: BTreeMap::new() }
    }

    /// The plain encoding (VAULT_FORMAT.md 6.4). Entries are sorted by encrypted name.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = MANIFEST_MAGIC.to_vec();
        b.push(1);
        b.extend_from_slice(&self.folder);
        match &self.parent {
            Some(p) => {
                b.push(1);
                b.extend_from_slice(p);
            }
            None => {
                b.push(0);
                b.extend_from_slice(&[0u8; 16]);
            }
        }
        put_u32(&mut b, self.entries.len() as u32);
        for (name, e) in &self.entries {
            b.push(match e.kind {
                EntryKind::File => 1,
                EntryKind::Folder => 2,
            });
            put_u16(&mut b, name.len() as u16);
            b.extend_from_slice(name.as_bytes());
            b.extend_from_slice(&e.fingerprint);
            if e.kind == EntryKind::Folder {
                b.extend_from_slice(&e.child.unwrap_or_default());
            }
        }
        b
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.take(4)? != MANIFEST_MAGIC || r.u8()? != 1 {
            return Err(Error::Tampered);
        }
        let folder = r.arr::<16>()?;
        let has_parent = r.u8()?;
        let parent_id = r.arr::<16>()?;
        let parent = match has_parent {
            0 if parent_id == [0u8; 16] => None,
            1 => Some(parent_id),
            _ => return Err(Error::Tampered),
        };
        let n = r.u32()?;
        let mut entries = BTreeMap::new();
        for _ in 0..n {
            let kind = match r.u8()? {
                1 => EntryKind::File,
                2 => EntryKind::Folder,
                _ => return Err(Error::Tampered),
            };
            let len = r.u16()? as usize;
            let name = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| Error::Tampered)?;
            let fingerprint = r.arr::<32>()?;
            let child = if kind == EntryKind::Folder { Some(r.arr::<16>()?) } else { None };
            // Exactly one encoding per manifest: names strictly in order, no duplicates.
            if entries.last_key_value().is_some_and(|(last, _): (&String, _)| *last >= name) {
                return Err(Error::Tampered);
            }
            entries.insert(name, Entry { kind, fingerprint, child });
        }
        if !r.0.is_empty() {
            return Err(Error::Tampered);
        }
        Ok(Manifest { folder, parent, entries })
    }

    /// SHA-256 of the plain encoding: this folder's fingerprint in its parent's manifest.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    fn aad(folder: &DirId) -> Vec<u8> {
        let mut a = AAD_MANIFEST.to_vec();
        a.extend_from_slice(folder);
        a
    }

    pub fn seal(&self, key: &[u8; 32]) -> Vec<u8> {
        seal(key, &self.encode(), &Self::aad(&self.folder))
    }

    /// Open the manifest of folder `folder`. A manifest from another folder, or changed in any way, is refused.
    pub fn open(key: &[u8; 32], folder: &DirId, sealed: &[u8]) -> Result<Self> {
        let m = Self::decode(&open(key, sealed, &Self::aad(folder), Error::Tampered)?)?;
        if &m.folder != folder {
            return Err(Error::Tampered);
        }
        Ok(m)
    }

    /// The entry name of sub-folder `child`, if listed.
    pub fn name_of_child(&self, child: &DirId) -> Option<String> {
        self.entries
            .iter()
            .find(|(_, e)| e.kind == EntryKind::Folder && e.child.as_ref() == Some(child))
            .map(|(n, _)| n.clone())
    }
}

/// The state file (`vault.fbs`), in plain form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub vault_id: String,
    pub epoch: u32,
    /// Goes up by one with every change to the vault.
    pub counter: u64,
    /// Digest of the top folder's manifest.
    pub root: [u8; 32],
}

impl State {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = STATE_MAGIC.to_vec();
        b.push(1);
        put_u16(&mut b, self.vault_id.len() as u16);
        b.extend_from_slice(self.vault_id.as_bytes());
        put_u32(&mut b, self.epoch);
        b.extend_from_slice(&self.counter.to_be_bytes());
        b.extend_from_slice(&self.root);
        b
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        if r.take(4)? != STATE_MAGIC || r.u8()? != 1 {
            return Err(Error::Tampered);
        }
        let len = r.u16()? as usize;
        let vault_id = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| Error::Tampered)?;
        let epoch = r.u32()?;
        let counter = r.u64()?;
        let root = r.arr::<32>()?;
        if !r.0.is_empty() {
            return Err(Error::Tampered);
        }
        Ok(State { vault_id, epoch, counter, root })
    }

    fn aad(vault_id: &str) -> Vec<u8> {
        let mut a = AAD_STATE.to_vec();
        a.extend_from_slice(vault_id.as_bytes());
        a
    }

    pub fn seal(&self, key: &[u8; 32]) -> Vec<u8> {
        seal(key, &self.encode(), &Self::aad(&self.vault_id))
    }

    pub fn open(i: &Integrity, sealed: &[u8]) -> Result<Self> {
        let s = Self::decode(&open(&i.key, sealed, &Self::aad(&i.vault_id), Error::Tampered)?)?;
        if s.vault_id != i.vault_id || s.epoch != i.epoch {
            return Err(Error::Tampered);
        }
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// On disk

/// Manifest updates are read-modify-write up to the top folder: one at a time.
static LOCK: Mutex<()> = Mutex::new(());

/// Write a small file atomically (temporary name, then rename).
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
    ));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn integrity(t: &Tree) -> Result<&Integrity> {
    t.integrity().ok_or_else(|| Error::Invalid("this vault has no integrity data (format 1)".into()))
}

pub fn state_path(root: &Path, t: &Tree) -> PathBuf {
    root.join(t.state_file())
}

pub fn load_manifest(root: &Path, t: &Tree, folder: &DirId) -> Result<Manifest> {
    let i = integrity(t)?;
    let p = root.join(t.storage_path(folder)).join(MANIFEST_FILE);
    let sealed = fs::read(&p).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::Integrity("a folder's manifest is missing".into()),
        _ => e.into(),
    })?;
    Manifest::open(&i.key, folder, &sealed)
}

pub fn save_manifest(root: &Path, t: &Tree, m: &Manifest) -> Result<()> {
    let i = integrity(t)?;
    write_atomic(&root.join(t.storage_path(&m.folder)).join(MANIFEST_FILE), &m.seal(&i.key))
}

pub fn load_state(root: &Path, t: &Tree) -> Result<State> {
    let i = integrity(t)?;
    let sealed = fs::read(state_path(root, t)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::Integrity("the vault's state file is missing".into()),
        _ => e.into(),
    })?;
    State::open(i, &sealed)
}

pub fn save_state(root: &Path, t: &Tree, s: &State) -> Result<()> {
    write_atomic(&state_path(root, t), &s.seal(&integrity(t)?.key))
}

/// Apply a change to folder `folder`'s manifest, then carry the new digest up to the
/// top folder and into the state file (VAULT_FORMAT.md 6.6). No-op for a format 1 vault.
pub fn update(root: &Path, t: &Tree, folder: &DirId, change: impl FnOnce(&mut Manifest)) -> Result<()> {
    if t.integrity().is_none() {
        return Ok(());
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = load_manifest(root, t, folder)?;
    change(&mut m);
    bubble(root, t, m)
}

/// Save manifest `m` and carry its digest up to the top and into the state file.
fn bubble(root: &Path, t: &Tree, mut m: Manifest) -> Result<()> {
    loop {
        save_manifest(root, t, &m)?;
        let digest = m.digest();
        match m.parent {
            None => {
                let i = integrity(t)?;
                let counter = load_state(root, t).map(|s| s.counter).unwrap_or(0);
                let s = State { vault_id: i.vault_id.clone(), epoch: i.epoch, counter: counter + 1, root: digest };
                return save_state(root, t, &s);
            }
            Some(p) => {
                let mut pm = load_manifest(root, t, &p)?;
                let name = pm
                    .name_of_child(&m.folder)
                    .ok_or_else(|| Error::Integrity("a folder is not listed in its parent's manifest".into()))?;
                pm.entries.get_mut(&name).expect("listed").fingerprint = digest;
                m = pm;
            }
        }
    }
}

/// Make the manifest of a new, empty folder (before it is listed in its parent).
pub fn create_empty(root: &Path, t: &Tree, folder: &DirId, parent: Option<DirId>) -> Result<[u8; 32]> {
    if t.integrity().is_none() {
        return Ok([0u8; 32]);
    }
    let m = Manifest::new(*folder, parent);
    save_manifest(root, t, &m)?;
    if parent.is_none() {
        let i = integrity(t)?;
        let s = State { vault_id: i.vault_id.clone(), epoch: i.epoch, counter: 1, root: m.digest() };
        save_state(root, t, &s)?;
    }
    Ok(m.digest())
}

/// Move sub-folder `child` (already moved on disk) from `from` to `to`, listed as `new_enc`.
pub fn move_folder(root: &Path, t: &Tree, from: &DirId, old_enc: &str, to: &DirId, new_enc: &str, child: &DirId) -> Result<()> {
    if t.integrity().is_none() {
        return Ok(());
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if from == to {
        let mut m = load_manifest(root, t, from)?;
        if let Some(e) = m.entries.remove(old_enc) {
            m.entries.insert(new_enc.to_string(), e);
        }
        return bubble(root, t, m);
    }
    let mut old = load_manifest(root, t, from)?;
    old.entries.remove(old_enc);
    bubble(root, t, old)?;
    let mut cm = load_manifest(root, t, child)?;
    cm.parent = Some(*to);
    save_manifest(root, t, &cm)?;
    let mut nm = load_manifest(root, t, to)?;
    nm.entries.insert(new_enc.to_string(), Entry { kind: EntryKind::Folder, fingerprint: cm.digest(), child: Some(*child) });
    bubble(root, t, nm)
}

// ---------------------------------------------------------------------------
// Rebuilding from what is on disk (upgrade, "Accept these changes", crash repair)

/// Rebuild the manifests of folder `id` and everything below it from what is on disk,
/// reading each file's header. Returns the folder's new digest. Entries that cannot be
/// opened with this vault's keys are left out (they were not made by a key holder).
pub fn rebuild_tree(root: &Path, t: &Tree, id: &DirId, parent: Option<DirId>) -> Result<[u8; 32]> {
    let storage = root.join(t.storage_path(id));
    let mut m = Manifest::new(*id, parent);
    for e in fs::read_dir(&storage)? {
        let e = e?;
        let enc = e.file_name().to_string_lossy().to_string();
        if !enc.ends_with(SUFFIX) || t.names().decrypt(id, &enc).is_err() {
            continue;
        }
        if e.file_type()?.is_dir() {
            let Ok(sealed) = fs::read(e.path().join(DIR_ID_FILE)) else { continue };
            let Ok(child) = t.open_child_id(id, &enc, &sealed) else { continue };
            if !root.join(t.storage_path(&child)).is_dir() {
                continue;
            }
            let fp = rebuild_tree(root, t, &child, Some(*id))?;
            m.entries.insert(enc, Entry { kind: EntryKind::Folder, fingerprint: fp, child: Some(child) });
        } else {
            let Ok(fp) = file_fingerprint(&e.path()) else { continue };
            m.entries.insert(enc, Entry { kind: EntryKind::File, fingerprint: fp, child: None });
        }
    }
    save_manifest(root, t, &m)?;
    Ok(m.digest())
}

/// Rebuild one folder's own manifest from disk, keeping the fingerprints of sub-folders
/// it already lists (so a rebuild of one folder never re-signs the folders below it), then
/// carry the change up to the top. Used to repair this computer's own interrupted changes.
pub fn rebuild_folder(root: &Path, t: &Tree, id: &DirId) -> Result<()> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = load_manifest(root, t, id).ok();
    let parent = match &old {
        Some(m) => m.parent,
        None if *id == ROOT_DIR_ID => None,
        None => return Err(Error::Integrity("a folder's manifest is missing".into())),
    };
    let storage = root.join(t.storage_path(id));
    let mut m = Manifest::new(*id, parent);
    for e in fs::read_dir(&storage)? {
        let e = e?;
        let enc = e.file_name().to_string_lossy().to_string();
        if !enc.ends_with(SUFFIX) || t.names().decrypt(id, &enc).is_err() {
            continue;
        }
        if e.file_type()?.is_dir() {
            let Ok(sealed) = fs::read(e.path().join(DIR_ID_FILE)) else { continue };
            let Ok(child) = t.open_child_id(id, &enc, &sealed) else { continue };
            let fp = match load_manifest(root, t, &child) {
                Ok(cm) => {
                    if cm.parent != Some(*id) {
                        let mut cm = cm;
                        cm.parent = Some(*id);
                        save_manifest(root, t, &cm)?;
                        cm.digest()
                    } else {
                        cm.digest()
                    }
                }
                Err(_) => continue,
            };
            m.entries.insert(enc, Entry { kind: EntryKind::Folder, fingerprint: fp, child: Some(child) });
        } else {
            let Ok(fp) = file_fingerprint(&e.path()) else { continue };
            m.entries.insert(enc, Entry { kind: EntryKind::File, fingerprint: fp, child: None });
        }
    }
    bubble(root, t, m)
}

/// Re-sign the whole vault exactly as it is on disk now, with a counter above `min_counter`.
pub fn reseal_all(root: &Path, t: &Tree, min_counter: u64) -> Result<State> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let i = integrity(t)?.clone();
    let digest = rebuild_tree(root, t, &ROOT_DIR_ID, None)?;
    let old = load_state(root, t).map(|s| s.counter).unwrap_or(0);
    let s = State { vault_id: i.vault_id.clone(), epoch: i.epoch, counter: old.max(min_counter) + 1, root: digest };
    save_state(root, t, &s)?;
    Ok(s)
}

// ---------------------------------------------------------------------------
// Checking

/// What kind of difference the check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// Listed in the manifest but not on disk: deleted outside FolderBunker.
    Missing,
    /// On disk but not in the manifest: added outside FolderBunker, or a deleted item put back.
    Unexpected,
    /// A folder whose contents are an older or swapped version.
    Changed,
    /// The folder's manifest is missing or damaged.
    ManifestDamaged,
    /// The state file is missing or damaged.
    StateDamaged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub kind: IssueKind,
    /// Plain path inside the vault, `/`-separated ("" = the top folder). Unreadable names show as `?`.
    pub path: String,
    pub is_folder: bool,
}

/// Result of a check of the whole vault.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub issues: Vec<Issue>,
    /// The vault's change counter (0 if the state file could not be read).
    pub counter: u64,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_string() } else { format!("{path}/{name}") }
}

/// Check the whole vault against its manifests and state file (VAULT_FORMAT.md 6.8).
/// Reads directory listings, manifests and folder ids only; file contents are checked when opened.
pub fn check(root: &Path, t: &Tree) -> Result<Report> {
    let mut r = Report::default();
    let state = match load_state(root, t) {
        Ok(s) => {
            r.counter = s.counter;
            Some(s)
        }
        Err(Error::Io(e)) => return Err(Error::Io(e)),
        Err(_) => {
            r.issues.push(Issue { kind: IssueKind::StateDamaged, path: String::new(), is_folder: true });
            None
        }
    };
    let top = match load_manifest(root, t, &ROOT_DIR_ID) {
        Ok(m) => m,
        Err(Error::Io(e)) => return Err(Error::Io(e)),
        Err(_) => {
            r.issues.push(Issue { kind: IssueKind::ManifestDamaged, path: String::new(), is_folder: true });
            return Ok(r);
        }
    };
    if let Some(s) = &state {
        if s.root != top.digest() {
            r.issues.push(Issue { kind: IssueKind::Changed, path: String::new(), is_folder: true });
        }
    }
    check_folder(root, t, &top, "", &mut r, 0)?;
    Ok(r)
}

fn check_folder(root: &Path, t: &Tree, m: &Manifest, path: &str, r: &mut Report, depth: usize) -> Result<()> {
    let id = m.folder;
    let storage = root.join(t.storage_path(&id));
    let mut on_disk: BTreeMap<String, bool> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(&storage) {
        for e in rd {
            let e = e?;
            let enc = e.file_name().to_string_lossy().to_string();
            if enc.ends_with(SUFFIX) {
                on_disk.insert(enc, e.file_type()?.is_dir());
            }
        }
    }
    let name = |enc: &str| t.names().decrypt(&id, enc).unwrap_or_else(|_| "?".into());
    for (enc, e) in &m.entries {
        let p = join(path, &name(enc));
        let is_folder = e.kind == EntryKind::Folder;
        match on_disk.get(enc) {
            None => r.issues.push(Issue { kind: IssueKind::Missing, path: p, is_folder }),
            Some(&dir) if dir != is_folder => r.issues.push(Issue { kind: IssueKind::Changed, path: p, is_folder }),
            Some(_) if is_folder => {
                let child = e.child.unwrap_or_default();
                let sealed = fs::read(storage.join(enc).join(DIR_ID_FILE));
                let ok_id = sealed.ok().and_then(|s| t.open_child_id(&id, enc, &s).ok()) == Some(child);
                if !ok_id {
                    r.issues.push(Issue { kind: IssueKind::Changed, path: p, is_folder });
                    continue;
                }
                if depth >= crate::tree::MAX_FOLDER_DEPTH {
                    // A crafted vault nested deeper than any real one: report it, don't walk it.
                    r.issues.push(Issue { kind: IssueKind::ManifestDamaged, path: p, is_folder });
                    continue;
                }
                match load_manifest(root, t, &child) {
                    Ok(cm) => {
                        if cm.digest() != e.fingerprint || cm.parent != Some(id) {
                            r.issues.push(Issue { kind: IssueKind::Changed, path: p.clone(), is_folder });
                        }
                        check_folder(root, t, &cm, &p, r, depth + 1)?;
                    }
                    Err(Error::Io(e)) => return Err(Error::Io(e)),
                    Err(_) => r.issues.push(Issue { kind: IssueKind::ManifestDamaged, path: p, is_folder }),
                }
            }
            Some(_) => {}
        }
    }
    for (enc, dir) in &on_disk {
        if !m.entries.contains_key(enc) {
            r.issues.push(Issue { kind: IssueKind::Unexpected, path: join(path, &name(enc)), is_folder: *dir });
        }
    }
    Ok(())
}

/// Check the storage folder holds a self id matching `id` (used by repair tools).
pub fn self_id_ok(root: &Path, t: &Tree, id: &DirId) -> bool {
    fs::read(root.join(t.storage_path(id)).join(SELF_ID_FILE))
        .ok()
        .and_then(|s| t.open_self_id(&s).ok())
        == Some(*id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_roundtrip_and_binding() {
        let key = [9u8; 32];
        let mut m = Manifest::new([1u8; 16], Some([0u8; 16]));
        m.entries.insert("abc.fbn".into(), Entry { kind: EntryKind::File, fingerprint: [2u8; 32], child: None });
        m.entries.insert("dir.fbn".into(), Entry { kind: EntryKind::Folder, fingerprint: [3u8; 32], child: Some([4u8; 16]) });
        let sealed = m.seal(&key);
        assert_eq!(Manifest::open(&key, &[1u8; 16], &sealed).unwrap(), m);
        // Another folder's manifest, or a wrong key, is refused.
        assert!(Manifest::open(&key, &[5u8; 16], &sealed).is_err());
        assert!(Manifest::open(&[8u8; 32], &[1u8; 16], &sealed).is_err());
        let mut bad = sealed.clone();
        bad[20] ^= 1;
        assert!(Manifest::open(&key, &[1u8; 16], &bad).is_err());
        assert_eq!(m.name_of_child(&[4u8; 16]).as_deref(), Some("dir.fbn"));
    }

    #[test]
    fn state_roundtrip() {
        let i = Integrity { key: [1u8; 32], vault_id: "abc".into(), epoch: 2 };
        let s = State { vault_id: "abc".into(), epoch: 2, counter: 7, root: [3u8; 32] };
        assert_eq!(State::open(&i, &s.seal(&i.key)).unwrap(), s);
        let mut other = i.clone();
        other.epoch = 3;
        assert!(State::open(&other, &s.seal(&i.key)).is_err());
    }
}
