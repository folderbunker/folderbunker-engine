//! What each computer keeps about a vault, outside the vault folder (VAULT_FORMAT.md 6.7, 6.10, 6.11):
//! the highest change counter it has seen, a copy of the last config that passed its MAC,
//! and a journal of changes in progress. None of it is secret: the config copy holds only
//! wrapped keys. The app chooses the folder (for example its Application Support folder).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::tree::{DirId, Tree};
use crate::Result;

/// Per-computer state for vaults, in one folder chosen by the app.
#[derive(Clone, Debug)]
pub struct LocalState {
    dir: PathBuf,
}

fn safe(vault_id: &str) -> String {
    vault_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect()
}

impl LocalState {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        LocalState { dir: dir.into() }
    }

    fn path(&self, vault_id: &str, ext: &str) -> PathBuf {
        self.dir.join(format!("{}.{ext}", safe(vault_id)))
    }

    /// The journal file `Tree::with_journal` should use for this vault.
    pub fn journal_path(&self, vault_id: &str) -> PathBuf {
        self.path(vault_id, "journal")
    }

    /// Highest change counter seen on this computer (0 if never opened here).
    pub fn seen_counter(&self, vault_id: &str) -> u64 {
        fs::read_to_string(self.path(vault_id, "seen"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn remember_counter(&self, vault_id: &str, counter: u64) -> Result<()> {
        if counter > self.seen_counter(vault_id) {
            fs::create_dir_all(&self.dir)?;
            crate::integrity::write_atomic(&self.path(vault_id, "seen"), counter.to_string().as_bytes())?;
        }
        Ok(())
    }

    /// Forget the counter (after the person accepts an older vault, or after a re-key).
    pub fn reset_counter(&self, vault_id: &str, counter: u64) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        crate::integrity::write_atomic(&self.path(vault_id, "seen"), counter.to_string().as_bytes())
    }

    /// The last config that passed its MAC on this computer.
    pub fn config_backup(&self, vault_id: &str) -> Option<String> {
        fs::read_to_string(self.path(vault_id, "config.json")).ok()
    }

    /// Remember which folder this vault lives in, so its config can be restored even when
    /// the vault's own config is gone (VAULT_FORMAT.md 6.10).
    pub fn remember_path(&self, vault_id: &str, vault_dir: &Path) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        let p = vault_dir.canonicalize().unwrap_or_else(|_| vault_dir.to_path_buf());
        crate::integrity::write_atomic(&self.path(vault_id, "path"), p.to_string_lossy().as_bytes())
    }

    /// The config backup of the vault last seen in `vault_dir`, if any.
    pub fn config_backup_for_path(&self, vault_dir: &Path) -> Option<String> {
        let want = vault_dir.canonicalize().unwrap_or_else(|_| vault_dir.to_path_buf());
        for e in fs::read_dir(&self.dir).ok()? {
            let p = e.ok()?.path();
            if p.extension().is_some_and(|x| x == "path") {
                if fs::read_to_string(&p).ok().map(PathBuf::from).as_deref() == Some(want.as_path()) {
                    let id = p.file_stem()?.to_string_lossy().to_string();
                    return self.config_backup(&id);
                }
            }
        }
        None
    }

    /// Shred everything this device keeps about a vault (its config copy holds wrapped keys).
    /// Best effort: a file that can't be shredded is left.
    pub fn forget(&self, vault_id: &str) {
        for ext in ["config.json", "seen", "path", "journal"] {
            let p = self.path(vault_id, ext);
            if p.is_file() {
                let _ = crate::nuke::shred_file(&p);
            }
        }
    }

    pub fn save_config_backup(&self, vault_id: &str, json: &str) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        crate::integrity::write_atomic(&self.path(vault_id, "config.json"), json.as_bytes())
    }
}

static JOURNAL_LOCK: Mutex<()> = Mutex::new(());

fn hex(id: &DirId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<DirId> {
    if s.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

/// Folders with a change in progress, as noted in a journal file.
pub fn journal_entries(path: &Path) -> Vec<DirId> {
    let _g = JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    read(path)
}

fn read(path: &Path) -> Vec<DirId> {
    fs::read_to_string(path).map(|s| s.lines().filter_map(unhex).collect()).unwrap_or_default()
}

fn write(path: &Path, ids: &[DirId]) -> Result<()> {
    if ids.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    } else {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let s: String = ids.iter().map(|i| hex(i) + "\n").collect();
        crate::integrity::write_atomic(path, s.as_bytes())
    }
}

/// Remove the given folders from the journal (after they have been repaired).
pub fn journal_clear(path: &Path, done: &[DirId]) -> Result<()> {
    let _g = JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ids = read(path);
    for d in done {
        if let Some(pos) = ids.iter().position(|x| x == d) {
            ids.remove(pos);
        }
    }
    write(path, &ids)
}

/// A change in progress: noted in the journal when started, removed by `done`.
/// If the change fails or the app stops, the note stays and the next check repairs that folder.
pub struct Journaled {
    path: Option<PathBuf>,
    ids: Vec<DirId>,
}

impl Journaled {
    pub fn start(t: &Tree, ids: &[DirId]) -> Result<Self> {
        let path = match (t.journal(), t.integrity()) {
            (Some(p), Some(_)) => p.to_path_buf(),
            _ => return Ok(Journaled { path: None, ids: vec![] }),
        };
        let _g = JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = read(&path);
        all.extend_from_slice(ids);
        write(&path, &all)?;
        Ok(Journaled { path: Some(path), ids: ids.to_vec() })
    }

    pub fn done(self) -> Result<()> {
        match &self.path {
            Some(p) => journal_clear(p, &self.ids),
            None => Ok(()),
        }
    }
}
