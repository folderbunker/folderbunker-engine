//! Loading and saving a vault folder on disk.

use std::fs;
use std::path::{Path, PathBuf};

use crate::integrity::{self, Report, STATE_FILE};
use crate::local::LocalState;
use crate::tree::{disk, DirId, EntryKind, Tree, DATA_DIR, ROOT_DIR_ID};
use crate::vault::{parse_config, Created, KdfCost, Vault, VaultConfig, CONFIG_FILE};
use crate::{Error, Result};

/// Is there a vault in this folder?
pub fn is_vault(dir: &Path) -> bool {
    dir.join(CONFIG_FILE).is_file()
}

/// Make a new vault in `dir` (which must be empty or not exist yet).
pub fn create(dir: &Path, password: &str, cost: KdfCost) -> Result<Created> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err(Error::Invalid("please choose an empty folder for the new vault".into()));
    }
    fs::create_dir_all(dir)?;
    let c = Vault::create(password, cost)?;
    disk::init_root(dir, &c.vault.tree())?;
    save_config(dir, &c.vault)?;
    Ok(c)
}

/// Make a vault in `dir` (empty or not there yet) from a vault already made in memory
/// (the decoy vault, `safety.rs`).
pub fn create_from(dir: &Path, v: Vault) -> Result<()> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err(Error::Invalid("please choose an empty folder for the new vault".into()));
    }
    fs::create_dir_all(dir)?;
    disk::init_root(dir, &v.tree())?;
    save_config(dir, &v)
}

/// Read the config, after finishing or rolling back an interrupted swap (VAULT_FORMAT.md 3.11, 7.4).
pub fn load_config(dir: &Path) -> Result<VaultConfig> {
    repair_interrupted_rekey(dir)?;
    parse_config(&fs::read_to_string(dir.join(CONFIG_FILE))?)
}

/// Write the config atomically (temporary file, then rename).
pub fn save_config(dir: &Path, v: &Vault) -> Result<()> {
    let tmp = dir.join(format!("{CONFIG_FILE}.tmp"));
    fs::write(&tmp, v.to_json()?)?;
    fs::rename(&tmp, dir.join(CONFIG_FILE))?;
    forget_stale_v1_backup(dir, v);
    Ok(())
}

/// Like `save_config`, and also refresh this computer's copy of the config (VAULT_FORMAT.md
/// 6.10), so a copy with an old password or recovery key is not kept. Use it after a password
/// change, a new password cost or a new recovery key.
pub fn save_config_local(dir: &Path, v: &Vault, local: Option<&LocalState>) -> Result<()> {
    save_config(dir, v)?;
    if let Some(l) = local {
        l.save_config_backup(&v.config.vault_id, &v.to_json()?)?;
    }
    Ok(())
}

/// `vault.fbk.json.v1` (kept by the upgrade, VAULT_FORMAT.md 8.3) holds the password and
/// recovery slots of the day of the upgrade. Once either changes, or the vault is re-keyed,
/// it would let the old password or recovery key in, so it is shredded.
fn forget_stale_v1_backup(dir: &Path, v: &Vault) {
    let p = dir.join(format!("{CONFIG_FILE}.v1"));
    let Ok(text) = fs::read_to_string(&p) else { return };
    let stale = match parse_config(&text) {
        Ok(old) => {
            old.key_epoch != v.config.key_epoch
                || serde_json::to_value(&old.password).ok() != serde_json::to_value(&v.config.password).ok()
                || serde_json::to_value(&old.recovery).ok() != serde_json::to_value(&v.config.recovery).ok()
        }
        Err(_) => true,
    };
    if stale {
        let _ = crate::nuke::shred_file(&p);
    }
}

/// The tree an app should use for an unlocked vault: with this computer's journal
/// when it keeps local state (VAULT_FORMAT.md 6.7).
pub fn tree_for(v: &Vault, local: Option<&LocalState>) -> Tree {
    let t = v.tree();
    match local {
        Some(l) if v.format() >= 2 => t.with_journal(l.journal_path(&v.config.vault_id)),
        _ => t,
    }
}

/// Open the vault in `dir` with a master key kept by the app (see `Vault::from_master_key`).
/// The key is checked by opening the top folder's sealed id (`dirid.fbid`, VAULT_FORMAT.md 4A.5);
/// a wrong or outdated key gives `BadCredentials`.
pub fn unlock_with_master_key(dir: &Path, master: &[u8; 32]) -> Result<Vault> {
    let v = match Vault::from_master_key(load_config(dir)?, master) {
        Err(Error::ConfigTampered) => return Err(Error::BadCredentials),
        other => other?,
    };
    let t = v.tree();
    // A wrong key points at a storage directory that does not exist.
    let p = disk::storage(dir, &t, &ROOT_DIR_ID).join(crate::tree::SELF_ID_FILE);
    let sealed = match fs::read(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::BadCredentials),
        Err(e) => return Err(e.into()),
    };
    match t.open_self_id(&sealed) {
        Ok(id) if id == ROOT_DIR_ID => Ok(v),
        _ => Err(Error::BadCredentials),
    }
}

fn next_config(dir: &Path) -> PathBuf {
    dir.join(format!("{CONFIG_FILE}.next"))
}

fn has_prev(dir: &Path) -> bool {
    fs::read_to_string(dir.join(CONFIG_FILE))
        .ok()
        .and_then(|s| parse_config(&s).ok())
        .is_some_and(|c| c.prev.is_some())
}

/// A format 2 re-key that was interrupted before its commit: `vault.fbk.json.next` holds the new
/// keys and the old master key, so it can be resumed (VAULT_FORMAT.md 7.4).
fn resumable_next(dir: &Path) -> bool {
    fs::read_to_string(next_config(dir))
        .ok()
        .and_then(|s| parse_config(&s).ok())
        .is_some_and(|c| c.format >= 2 && c.prev.is_some())
}

/// True while a re-key is under way or waiting to be resumed. Other apps open the vault read-only.
pub fn rekey_in_progress(dir: &Path) -> bool {
    dir.join(REKEY_LOCK).exists() || resumable_next(dir)
}

/// True if an interrupted re-key waits to be resumed or cancelled.
pub fn rekey_pending(dir: &Path) -> bool {
    resumable_next(dir)
}

/// VAULT_FORMAT.md 3.11, with the format 2 changes of 7.4: an interrupted format 2 re-key
/// is left for `rekey_resume` or `rekey_cancel`, and `d.old/` is kept while the config still
/// holds the previous key (its leftovers are moved over after unlock, never deleted unread).
pub fn repair_interrupted_rekey(dir: &Path) -> Result<()> {
    let next_cfg = next_config(dir);
    let d = dir.join("d");
    let d_next = dir.join("d.next");
    let d_old = dir.join("d.old");
    let fbs_next = dir.join(format!("{STATE_FILE}.next"));
    if next_cfg.exists() {
        if resumable_next(dir) {
            return Ok(());
        }
        // Format 1: the commit never happened. Roll back.
        if d_next.exists() {
            fs::remove_dir_all(&d_next)?;
        }
        if fbs_next.exists() {
            fs::remove_file(&fbs_next)?;
        }
        fs::remove_file(&next_cfg)?;
    } else if d_next.exists() {
        // Committed: finish the swap.
        if fbs_next.exists() {
            fs::rename(&fbs_next, dir.join(STATE_FILE))?;
        }
        if d.exists() {
            if d_old.exists() {
                if has_prev(dir) {
                    return Err(Error::Integrity("an earlier re-key left old data behind; please contact support".into()));
                }
                fs::remove_dir_all(&d_old)?;
            }
            fs::rename(&d, &d_old)?;
        }
        fs::rename(&d_next, &d)?;
    }
    if d_old.exists() && !has_prev(dir) {
        fs::remove_dir_all(&d_old)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Integrity (format 2)

/// What `check` found when the vault was opened.
#[derive(Debug, Default)]
pub struct Checked {
    pub report: Report,
    /// Highest change counter this computer had seen, if the vault is now older (VAULT_FORMAT.md 6.11).
    pub rolled_back_from: Option<u64>,
    /// Folders this computer's own interrupted changes were repaired in.
    pub repaired: usize,
}

impl Checked {
    pub fn is_clean(&self) -> bool {
        self.report.is_clean() && self.rolled_back_from.is_none()
    }
}

/// Run right after unlock, before showing files (VAULT_FORMAT.md 6.8): finish a re-key's
/// clean-up, repair this computer's own interrupted changes, check every manifest against the
/// disk, and compare the change counter with the highest this computer has seen. When the
/// vault is clean, the counter and a copy of the config are remembered on this computer.
/// A format 1 vault always comes back clean.
pub fn check(dir: &Path, v: &mut Vault, local: Option<&LocalState>) -> Result<Checked> {
    if v.format() < 2 {
        // A format 2 vault whose config was rewritten as format 1 (to drop the MAC) is refused:
        // its state file is still there, or this computer knows it as format 2 (VAULT_FORMAT.md 6.3).
        let known_v2 = local
            .and_then(|l| l.config_backup(&v.config.vault_id))
            .and_then(|j| parse_config(&j).ok())
            .is_some_and(|c| c.format >= 2);
        if dir.join(STATE_FILE).exists() || known_v2 {
            return Err(Error::ConfigTampered);
        }
        return Ok(Checked::default());
    }
    if rekey_pending(dir) {
        return Err(Error::RekeyPending);
    }
    if v.config.prev.is_some() {
        finish_rekey_cleanup(dir, v, local)?;
    }
    let t = tree_for(v, local);
    let mut out = Checked::default();
    if let Some(j) = t.journal() {
        let ids = crate::local::journal_entries(j);
        let mut done = vec![];
        for id in &ids {
            if done.contains(id) {
                continue;
            }
            if !dir.join(t.storage_path(id)).is_dir() || integrity::rebuild_folder(dir, &t, id).is_ok() {
                out.repaired += 1;
            }
            done.push(*id);
        }
        crate::local::journal_clear(j, &done)?;
    }
    out.report = integrity::check(dir, &t)?;
    if let Some(l) = local {
        let seen = l.seen_counter(&v.config.vault_id);
        if out.report.counter < seen {
            out.rolled_back_from = Some(seen);
        }
        if out.is_clean() {
            remember(dir, v, l, out.report.counter)?;
        }
    }
    Ok(out)
}

fn remember(dir: &Path, v: &Vault, l: &LocalState, counter: u64) -> Result<()> {
    l.remember_counter(&v.config.vault_id, counter)?;
    l.save_config_backup(&v.config.vault_id, &fs::read_to_string(dir.join(CONFIG_FILE))?)?;
    l.remember_path(&v.config.vault_id, dir)
}

/// "Accept these changes": re-sign the vault exactly as it is on disk now (VAULT_FORMAT.md 6.9).
/// Nothing is deleted. The new counter is above anything this computer has seen.
pub fn accept_changes(dir: &Path, v: &Vault, local: Option<&LocalState>) -> Result<Checked> {
    if v.format() < 2 {
        return Ok(Checked::default());
    }
    let t = tree_for(v, local);
    let seen = local.map(|l| l.seen_counter(&v.config.vault_id)).unwrap_or(0);
    let s = integrity::reseal_all(dir, &t, seen)?;
    if let Some(l) = local {
        l.reset_counter(&v.config.vault_id, s.counter)?;
        remember(dir, v, l, s.counter)?;
    }
    Ok(Checked { report: integrity::check(dir, &t)?, ..Default::default() })
}

/// Put back the copy of the config this computer last saw intact (VAULT_FORMAT.md 6.10).
/// The current file, if any, is kept as `vault.fbk.json.damaged`. Returns false if this
/// computer has no copy for this folder.
pub fn restore_config_backup(dir: &Path, local: &LocalState) -> Result<bool> {
    let Some(json) = local.config_backup_for_path(dir) else { return Ok(false) };
    parse_config(&json)?;
    let cfg = dir.join(CONFIG_FILE);
    if cfg.exists() {
        fs::copy(&cfg, dir.join(format!("{CONFIG_FILE}.damaged")))?;
    }
    integrity::write_atomic(&cfg, json.as_bytes())?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Upgrade from format 1 (VAULT_FORMAT.md 8)

/// One problem found by `verify_readable`.
#[derive(Debug, Clone)]
pub struct Unreadable {
    pub path: String,
    pub reason: String,
}

/// Check that every name, folder and file header in the vault opens with its keys.
/// Reads only headers (76 bytes per file), not file contents.
pub fn verify_readable(dir: &Path, v: &Vault) -> Result<Vec<Unreadable>> {
    let t = v.tree().without_integrity();
    let mut bad = vec![];
    verify_folder(dir, &t, &ROOT_DIR_ID, "", &mut bad, 0)?;
    Ok(bad)
}

fn verify_folder(dir: &Path, t: &Tree, id: &DirId, path: &str, bad: &mut Vec<Unreadable>, depth: usize) -> Result<()> {
    if depth > crate::tree::MAX_FOLDER_DEPTH {
        bad.push(Unreadable { path: path.into(), reason: "folders nested too deep".into() });
        return Ok(());
    }
    let storage = disk::storage(dir, t, id);
    if !integrity::self_id_ok(dir, t, id) {
        bad.push(Unreadable { path: path.into(), reason: "folder id does not open".into() });
    }
    for e in fs::read_dir(&storage)? {
        let e = e?;
        let enc = e.file_name().to_string_lossy().to_string();
        if !enc.ends_with(crate::names::SUFFIX) {
            continue;
        }
        let name = match t.names().decrypt(id, &enc) {
            Ok(n) => n,
            Err(_) => {
                bad.push(Unreadable { path: format!("{path}/?"), reason: "name does not open".into() });
                continue;
            }
        };
        let p = if path.is_empty() { name } else { format!("{path}/{name}") };
        if e.file_type()?.is_dir() {
            let child = fs::read(e.path().join(crate::tree::DIR_ID_FILE))
                .ok()
                .and_then(|s| t.open_child_id(id, &enc, &s).ok());
            match child {
                Some(c) if disk::storage(dir, t, &c).is_dir() => verify_folder(dir, t, &c, &p, bad, depth + 1)?,
                _ => bad.push(Unreadable { path: p, reason: "folder does not open".into() }),
            }
        } else {
            let mut h = [0u8; crate::file::HEADER_LEN];
            let ok = fs::File::open(e.path())
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut h))
                .is_ok()
                && crate::file::FileCipher::open(t.content_key(), &h).is_ok();
            if !ok {
                bad.push(Unreadable { path: p, reason: "file does not open".into() });
            }
        }
    }
    Ok(())
}

/// Upgrade a format 1 vault to format 2 in place (VAULT_FORMAT.md 8). No file contents,
/// names or folders change. A copy of the format 1 config is kept as `vault.fbk.json.v1`
/// (and on this computer); the config rename at the end is the only commit point.
/// Refuses, changing nothing, if any item in the vault does not open.
pub fn upgrade(dir: &Path, v: &mut Vault, local: Option<&LocalState>) -> Result<()> {
    if v.format() >= 2 {
        return Ok(());
    }
    if rekey_in_progress(dir) {
        return Err(Error::RekeyPending);
    }
    let bad = verify_readable(dir, v)?;
    if !bad.is_empty() {
        let list: Vec<String> = bad.iter().take(5).map(|b| format!("{} ({})", b.path, b.reason)).collect();
        return Err(Error::Integrity(format!("{} item(s) do not open: {}", bad.len(), list.join(", "))));
    }
    let v1_json = fs::read_to_string(dir.join(CONFIG_FILE))?;
    integrity::write_atomic(&dir.join(format!("{CONFIG_FILE}.v1")), v1_json.as_bytes())?;
    if let Some(l) = local {
        l.save_config_backup(&v.config.vault_id, &v1_json)?;
    }
    v.set_format(2);
    // Start above the highest counter this computer has seen for this vault: after "go back to
    // format 1" and a new upgrade, a fresh count would look like a rollback (VAULT_FORMAT.md 6.11).
    let seen = local.map(|l| l.seen_counter(&v.config.vault_id)).unwrap_or(0);
    let result = (|| {
        let t = v.tree();
        let s = integrity::reseal_all(dir, &t, seen)?;
        save_config(dir, v)?;
        Ok::<u64, Error>(s.counter)
    })();
    match result {
        Ok(counter) => {
            if let Some(l) = local {
                remember(dir, v, l, counter)?;
            }
            Ok(())
        }
        Err(e) => {
            v.set_format(1);
            Err(e)
        }
    }
}

/// "Go back to format 1" (VAULT_FORMAT.md 8.4): write the current config as format 1, then
/// remove the manifests and state file. Passwords and keys stay as they are now.
pub fn downgrade(dir: &Path, v: &mut Vault, local: Option<&LocalState>) -> Result<()> {
    if v.format() < 2 {
        return Ok(());
    }
    if v.config.prev.is_some() || rekey_in_progress(dir) {
        return Err(Error::RekeyPending);
    }
    // State file first: a format 1 config next to a state file is treated as tampering.
    let st = dir.join(STATE_FILE);
    if st.exists() {
        fs::remove_file(&st)?;
    }
    v.set_format(1);
    save_config(dir, v)?;
    if let Some(l) = local {
        l.save_config_backup(&v.config.vault_id, &v.to_json()?)?;
    }
    let d = dir.join(DATA_DIR);
    for bucket in fs::read_dir(&d)? {
        let bucket = bucket?.path();
        if !bucket.is_dir() {
            continue;
        }
        for s in fs::read_dir(&bucket)? {
            let m = s?.path().join(integrity::MANIFEST_FILE);
            if m.is_file() {
                fs::remove_file(m)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Re-key (VAULT_FORMAT.md 7)

pub const REKEY_LOCK: &str = "rekey.lock";

/// Hooks for crash tests. Not for apps.
#[doc(hidden)]
pub mod testing {
    /// Make the next re-key stop right after its commit, as if the computer lost power there.
    pub static STOP_AFTER_COMMIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
}

/// Progress of a re-key: files done so far, out of `total`.
#[derive(Clone, Copy, Debug)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

/// Bytes a re-key needs free on the disk: about the size of the vault's data.
pub fn rekey_space_needed(dir: &Path) -> Result<u64> {
    fn du(p: &Path) -> Result<u64> {
        let mut n = 0;
        for e in fs::read_dir(p)? {
            let e = e?;
            let ft = e.file_type()?;
            n += if ft.is_dir() { du(&e.path())? } else { e.metadata()?.len() };
        }
        Ok(n)
    }
    du(&dir.join(DATA_DIR))
}

/// Re-key the vault (VAULT_FORMAT.md 7): `new` comes from `Vault::rekeyed` (after the app showed
/// any new recovery key). Writes the lock and `vault.fbk.json.next`, re-encrypts everything into
/// `d.next/`, commits, swaps, and moves over anything that was added meanwhile. Returns the new vault.
/// If it is interrupted, `rekey_resume` carries on from where it stopped.
pub fn rekey(dir: &Path, old: &mut Vault, new: Vault, local: Option<&LocalState>, progress: &mut dyn FnMut(Progress)) -> Result<Vault> {
    if rekey_in_progress(dir) {
        return Err(Error::RekeyPending);
    }
    // A format 1 config has no MAC, so its recovery public key cannot be trusted for re-wrapping.
    if old.format() < 2 {
        return Err(Error::Invalid("upgrade this vault to format 2 before re-keying".into()));
    }
    let c = check(dir, old, local)?;
    if !c.is_clean() {
        return Err(Error::Integrity("resolve the integrity report before re-keying".into()));
    }
    match new.previous_master()? {
        Some(m) if *m == *old.master_key() => {}
        _ => return Err(Error::Invalid("the new keys were not made from this vault".into())),
    }
    integrity::write_atomic(&dir.join(REKEY_LOCK), b"FolderBunker re-key in progress\n")?;
    integrity::write_atomic(&next_config(dir), new.to_json()?.as_bytes())?;
    let counter = load_counter(dir, old);
    run_rekey(dir, old, new, counter, local, progress)
}

fn load_counter(dir: &Path, v: &Vault) -> u64 {
    if v.format() < 2 {
        return 0;
    }
    integrity::load_state(dir, &v.tree()).map(|s| s.counter).unwrap_or(0)
}

/// Open the keys of an interrupted re-key with the password (the new one, if it was changed)
/// or with the recovery key (the new one, if a new one was made).
pub fn rekey_unlock(dir: &Path, password: Option<&str>, recovery_key: Option<&str>) -> Result<Vault> {
    let cfg = parse_config(&fs::read_to_string(next_config(dir))?)?;
    match (password, recovery_key) {
        (Some(p), _) => Vault::unlock_with_password(cfg, p),
        (None, Some(r)) => Vault::unlock_with_recovery_key(cfg, r),
        _ => Err(Error::BadCredentials),
    }
}

/// Resume an interrupted re-key with the vault from `rekey_unlock`. Files already finished in
/// `d.next/` are kept; everything else is re-encrypted.
pub fn rekey_resume(dir: &Path, new: Vault, local: Option<&LocalState>, progress: &mut dyn FnMut(Progress)) -> Result<Vault> {
    if !rekey_pending(dir) {
        return Err(Error::Invalid("no interrupted re-key to resume".into()));
    }
    let old = new.previous_vault()?.ok_or_else(|| Error::Invalid("no previous key".into()))?;
    integrity::write_atomic(&dir.join(REKEY_LOCK), b"FolderBunker re-key in progress\n")?;
    let counter = fs::read_to_string(dir.join(CONFIG_FILE))
        .ok()
        .and_then(|s| parse_config(&s).ok())
        .filter(|c| c.format >= 2)
        .and_then(|_| integrity::load_state(dir, &old.tree()).ok())
        .map(|s| s.counter)
        .unwrap_or(0);
    run_rekey(dir, &old, new, counter, local, progress)
}

/// "Cancel re-key": roll back to the vault as it was before (needs no keys).
pub fn rekey_cancel(dir: &Path) -> Result<()> {
    let d_next = dir.join("d.next");
    if d_next.exists() {
        fs::remove_dir_all(&d_next)?;
    }
    for f in [format!("{STATE_FILE}.next"), format!("{CONFIG_FILE}.next"), REKEY_LOCK.to_string()] {
        let p = dir.join(f);
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

fn count_files(dir: &Path, t: &Tree, id: &DirId) -> Result<u64> {
    let mut n = 0;
    for (name, kind, _) in disk::list(dir, t, id)? {
        n += match kind {
            EntryKind::File => 1,
            EntryKind::Folder => match disk::child_dir(dir, t, id, &name)? {
                Some(c) => count_files(dir, t, &c)?,
                None => 0,
            },
        };
    }
    Ok(n)
}

fn run_rekey(dir: &Path, old: &Vault, mut new: Vault, counter: u64, local: Option<&LocalState>, progress: &mut dyn FnMut(Progress)) -> Result<Vault> {
    let old_t = old.tree();
    let new_t = new.tree().with_data_dir("d.next");
    let total = count_files(dir, &old_t, &ROOT_DIR_ID)?;
    let mut p = Progress { done: 0, total };
    progress(p);
    copy_folder(dir, &old_t, &new_t, &ROOT_DIR_ID, &mut p, progress)?;
    integrity::reseal_all(dir, &new_t, counter)?;
    // Commit: this rename is the only commit point (VAULT_FORMAT.md 3.10).
    fs::rename(next_config(dir), dir.join(CONFIG_FILE))?;
    if testing::STOP_AFTER_COMMIT.swap(false, std::sync::atomic::Ordering::SeqCst) {
        return Err(Error::Invalid("stopped after commit (test)".into()));
    }
    repair_interrupted_rekey(dir)?;
    finish_rekey_cleanup(dir, &mut new, local)?;
    Ok(new)
}

/// Is `path` an encrypted file that is complete and opens with `t`'s keys, `plain` bytes long?
fn finished_copy(path: &Path, t: &Tree, plain: u64) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    if meta.len() != crate::file::encrypted_len(plain) {
        return false;
    }
    let mut h = [0u8; crate::file::HEADER_LEN];
    fs::File::open(path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut h)).is_ok()
        && crate::file::FileCipher::open(t.content_key(), &h).is_ok()
}

fn copy_folder(dir: &Path, old_t: &Tree, new_t: &Tree, id: &DirId, p: &mut Progress, progress: &mut dyn FnMut(Progress)) -> Result<()> {
    let ns = disk::storage(dir, new_t, id);
    fs::create_dir_all(&ns)?;
    let self_id = ns.join(crate::tree::SELF_ID_FILE);
    if !integrity::self_id_ok(dir, new_t, id) {
        integrity::write_atomic(&self_id, &new_t.seal_self_id(id))?;
    }
    for (name, kind, enc) in disk::list(dir, old_t, id)? {
        let new_enc = new_t.names().encrypt(id, &name)?;
        match kind {
            EntryKind::File => {
                let src = disk::storage(dir, old_t, id).join(&enc);
                let dst = ns.join(&new_enc);
                let plain = disk::file_size(dir, old_t, id, &enc)?;
                if !finished_copy(&dst, new_t, plain) {
                    let tmp = ns.join(format!("{new_enc}.tmp"));
                    let mut w = std::io::BufWriter::new(fs::File::create(&tmp)?);
                    // Chunk by chunk: decrypt with the old keys, encrypt with the new ones.
                    let reader = PlainReader::new(&src, old_t.content_key())?;
                    crate::file::encrypt_stream(new_t.content_key(), reader, &mut w)?;
                    drop(w);
                    fs::rename(&tmp, &dst)?;
                }
                p.done += 1;
                progress(*p);
            }
            EntryKind::Folder => {
                let child = disk::child_dir(dir, old_t, id, &name)?.ok_or_else(|| Error::Invalid("folder vanished".into()))?;
                let entry = ns.join(&new_enc);
                fs::create_dir_all(&entry)?;
                let fbid = entry.join(crate::tree::DIR_ID_FILE);
                let ok = fs::read(&fbid).ok().and_then(|s| new_t.open_child_id(id, &new_enc, &s).ok()) == Some(child);
                if !ok {
                    integrity::write_atomic(&fbid, &new_t.seal_child_id(id, &new_enc, &child))?;
                }
                copy_folder(dir, old_t, new_t, &child, p, progress)?;
            }
        }
    }
    Ok(())
}

/// Reads the plain contents of an encrypted file, one chunk at a time.
struct PlainReader {
    input: std::io::BufReader<fs::File>,
    cipher: crate::file::FileCipher,
    index: u32,
    buf: Vec<u8>,
    pos: usize,
    finished: bool,
    next: Option<Vec<u8>>,
}

impl PlainReader {
    fn new(path: &Path, content_key: &[u8; 32]) -> Result<Self> {
        let mut input = std::io::BufReader::new(fs::File::open(path)?);
        let mut h = [0u8; crate::file::HEADER_LEN];
        std::io::Read::read_exact(&mut input, &mut h).map_err(|_| Error::Invalid("file too short".into()))?;
        let cipher = crate::file::FileCipher::open(content_key, &h)?;
        Ok(PlainReader { input, cipher, index: 0, buf: vec![], pos: 0, finished: false, next: None })
    }

    fn read_sealed(&mut self) -> std::io::Result<Vec<u8>> {
        let full = crate::file::CHUNK_LEN + crate::file::TAG_LEN;
        let mut v = vec![0u8; full];
        let mut n = 0;
        while n < full {
            match std::io::Read::read(&mut self.input, &mut v[n..])? {
                0 => break,
                k => n += k,
            }
        }
        v.truncate(n);
        Ok(v)
    }

    fn fill(&mut self) -> std::io::Result<()> {
        let cur = match self.next.take() {
            Some(c) => c,
            None => self.read_sealed()?,
        };
        let full = crate::file::CHUNK_LEN + crate::file::TAG_LEN;
        let last = if cur.len() == full {
            let nx = self.read_sealed()?;
            let l = nx.is_empty();
            self.next = Some(nx);
            l
        } else {
            true
        };
        if last {
            self.next = None;
        }
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "tampered");
        if cur.len() < crate::file::TAG_LEN {
            return Err(bad());
        }
        self.buf = self.cipher.decrypt_chunk(self.index, last, &cur).map_err(|_| bad())?;
        self.pos = 0;
        self.index = self.index.checked_add(1).ok_or_else(bad)?;
        self.finished = last;
        Ok(())
    }
}

impl std::io::Read for PlainReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.buf.len() {
            if self.finished {
                return Ok(0);
            }
            self.fill()?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Drop for PlainReader {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }
}

/// After the commit (VAULT_FORMAT.md 7.5): move anything in `d.old/` that the copy did not
/// carry over (for example a file another computer synced in meanwhile) into the new vault,
/// then delete `d.old/`, drop the previous key from the config and remove the lock.
fn finish_rekey_cleanup(dir: &Path, new: &mut Vault, local: Option<&LocalState>) -> Result<()> {
    let d_old = dir.join("d.old");
    if d_old.exists() {
        let old = new.previous_vault()?.ok_or_else(|| Error::Invalid("no previous key".into()))?;
        let old_t = old.tree().without_integrity().with_data_dir("d.old");
        let new_t = tree_for(new, local);
        if disk::storage(dir, &old_t, &ROOT_DIR_ID).is_dir() {
            carry_over(dir, &old_t, &new_t, &ROOT_DIR_ID, &ROOT_DIR_ID)?;
        }
        fs::remove_dir_all(&d_old)?;
    }
    new.forget_previous();
    save_config(dir, new)?;
    let lock = dir.join(REKEY_LOCK);
    if lock.exists() {
        fs::remove_file(lock)?;
    }
    if let Some(l) = local {
        let t = new.tree();
        if let Ok(s) = integrity::load_state(dir, &t) {
            l.reset_counter(&new.config.vault_id, s.counter)?;
            remember(dir, new, l, s.counter)?;
        }
    }
    Ok(())
}

fn carry_over(dir: &Path, old_t: &Tree, new_t: &Tree, old_id: &DirId, new_id: &DirId) -> Result<()> {
    for (name, kind, enc) in disk::list_raw(dir, old_t, old_id)? {
        match kind {
            EntryKind::File => {
                let have = disk::list(dir, new_t, new_id)?.into_iter().any(|(n, k, _)| k == EntryKind::File && n == name);
                if !have {
                    let reader = PlainReader::new(&disk::storage(dir, old_t, old_id).join(&enc), old_t.content_key())?;
                    let target = if disk::find_ignore_case(dir, new_t, new_id, &name)?.is_some() {
                        format!("{name} (recovered)")
                    } else {
                        name.clone()
                    };
                    disk::write_file(dir, new_t, new_id, &target, reader, false)?;
                }
            }
            EntryKind::Folder => {
                let Some(old_child) = disk::child_dir(dir, old_t, old_id, &name)? else { continue };
                if !disk::storage(dir, old_t, &old_child).is_dir() {
                    continue;
                }
                let new_child = match disk::child_dir(dir, new_t, new_id, &name)? {
                    Some(c) => c,
                    None => disk::mkdir(dir, new_t, new_id, &name)?,
                };
                carry_over(dir, old_t, new_t, &old_child, &new_child)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_rules() {
        let dir = std::env::temp_dir().join(format!("fbstore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("d/old")).unwrap();
        fs::create_dir_all(dir.join("d.next/new")).unwrap();
        fs::write(dir.join(CONFIG_FILE), "{}").unwrap();
        // Not committed: roll back.
        fs::write(dir.join(format!("{CONFIG_FILE}.next")), "{}").unwrap();
        repair_interrupted_rekey(&dir).unwrap();
        assert!(dir.join("d/old").exists() && !dir.join("d.next").exists());
        // Committed: finish.
        fs::create_dir_all(dir.join("d.next/new")).unwrap();
        repair_interrupted_rekey(&dir).unwrap();
        assert!(dir.join("d/new").exists() && !dir.join("d.old").exists() && !dir.join("d.next").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn master_key_unlock() {
        let dir = std::env::temp_dir().join(format!("fbstore3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let c = create(&dir, "pw-long-enough", KdfCost { m_kib: 1024, t: 1, p: 1 }).unwrap();
        let key = c.vault.master_key();
        assert!(unlock_with_master_key(&dir, &key).is_ok());
        assert!(matches!(unlock_with_master_key(&dir, &[7u8; 32]), Err(Error::BadCredentials)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_refuses_non_empty() {
        let dir = std::env::temp_dir().join(format!("fbstore2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), "x").unwrap();
        assert!(create(&dir, "pw-long-enough", KdfCost { m_kib: 1024, t: 1, p: 1 }).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
