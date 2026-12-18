//! Format 2: whole-vault integrity, upgrade from format 1, and re-key with resume.
//! Each test plays one attack or one interruption from VAULT_FORMAT.md sections 6 to 8.

use std::fs;
use std::path::{Path, PathBuf};

use folderbunker_core::integrity::{IssueKind, MANIFEST_FILE, STATE_FILE};
use folderbunker_core::local::LocalState;
use folderbunker_core::store::{self, Progress};
use folderbunker_core::tree::{disk, EntryKind, ROOT_DIR_ID};
use folderbunker_core::vault::{parse_config, KdfCost, Vault, CONFIG_FILE};
use folderbunker_core::Error;

const FAST: KdfCost = KdfCost { m_kib: 1024, t: 1, p: 1 };

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fbv2-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn vault(&self) -> PathBuf {
        self.0.join("vault")
    }
    fn local(&self) -> LocalState {
        LocalState::new(self.0.join("local"))
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unlock(dir: &Path, pw: &str) -> Vault {
    Vault::unlock_with_password(store::load_config(dir).unwrap(), pw).unwrap()
}

/// A vault with: a.txt, b.txt, Docs/ (c.txt, Sub/ (d.txt)).
fn sample(tmp: &Tmp) -> Vault {
    let dir = tmp.vault();
    let mut v = store::create(&dir, "pw-long-enough", FAST).unwrap().vault;
    let l = tmp.local();
    let t = store::tree_for(&v, Some(&l));
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "a.txt", &b"alpha"[..], false).unwrap();
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "b.txt", &b"bravo"[..], false).unwrap();
    let docs = disk::mkdir(&dir, &t, &ROOT_DIR_ID, "Docs").unwrap();
    disk::write_file(&dir, &t, &docs, "c.txt", &vec![7u8; 200_000][..], false).unwrap();
    let sub = disk::mkdir(&dir, &t, &docs, "Sub").unwrap();
    disk::write_file(&dir, &t, &sub, "d.txt", &b"delta"[..], false).unwrap();
    let c = store::check(&dir, &mut v, Some(&l)).unwrap();
    assert!(c.is_clean(), "{:?}", c.report.issues);
    v
}

fn read(dir: &Path, v: &Vault, path: &str) -> Result<Vec<u8>, Error> {
    let t = v.tree();
    let mut parts: Vec<&str> = path.split('/').collect();
    let name = parts.pop().unwrap();
    let id = disk::resolve_dir(dir, &t, &parts)?;
    let mut out = vec![];
    disk::read_file(dir, &t, &id, name, &mut out)?;
    Ok(out)
}

fn enc_path(dir: &Path, v: &Vault, folder: &[&str], name: &str) -> PathBuf {
    let t = v.tree();
    let id = disk::resolve_dir(dir, &t, folder).unwrap();
    disk::storage(dir, &t, &id).join(t.names().encrypt(&id, name).unwrap())
}

fn kinds(c: &store::Checked) -> Vec<(IssueKind, String)> {
    c.report.issues.iter().map(|i| (i.kind.clone(), i.path.clone())).collect()
}

#[test]
fn new_vault_is_format_2_and_clean() {
    let tmp = Tmp::new("new");
    let v = sample(&tmp);
    assert_eq!(v.format(), 2);
    let json = fs::read_to_string(tmp.vault().join(CONFIG_FILE)).unwrap();
    assert!(json.contains("\"format\": 2") && json.contains("\"mac\""));
    assert!(tmp.vault().join(STATE_FILE).is_file());
    assert_eq!(read(&tmp.vault(), &v, "Docs/Sub/d.txt").unwrap(), b"delta");
}

#[test]
fn deleted_file_is_reported() {
    let tmp = Tmp::new("del");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    fs::remove_file(enc_path(&dir, &v, &["Docs"], "c.txt")).unwrap();
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert_eq!(kinds(&c), vec![(IssueKind::Missing, "Docs/c.txt".to_string())]);
}

#[test]
fn swapped_files_are_refused() {
    let tmp = Tmp::new("swap");
    let dir = tmp.vault();
    let v = sample(&tmp);
    let a = enc_path(&dir, &v, &[], "a.txt");
    let b = enc_path(&dir, &v, &[], "b.txt");
    let (da, db) = (fs::read(&a).unwrap(), fs::read(&b).unwrap());
    fs::write(&a, db).unwrap();
    fs::write(&b, da).unwrap();
    assert!(matches!(read(&dir, &v, "a.txt"), Err(Error::Changed)));
    assert!(matches!(read(&dir, &v, "b.txt"), Err(Error::Changed)));
    // "Open the older version anyway" still reads the authentic (swapped) bytes.
    let t = v.tree();
    let mut out = vec![];
    disk::read_file_unchecked(&dir, &t, &ROOT_DIR_ID, "a.txt", &mut out).unwrap();
    assert_eq!(out, b"bravo");
    // Accepting that version makes it open normally, and the vault stays consistent.
    disk::accept_file_version(&dir, &t, &ROOT_DIR_ID, "a.txt").unwrap();
    assert_eq!(read(&dir, &v, "a.txt").unwrap(), b"bravo");
}

#[test]
fn rolled_back_file_is_refused() {
    let tmp = Tmp::new("rollfile");
    let dir = tmp.vault();
    let v = sample(&tmp);
    let p = enc_path(&dir, &v, &[], "a.txt");
    let old = fs::read(&p).unwrap();
    let t = v.tree();
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "a.txt", &b"alpha v2"[..], true).unwrap();
    fs::write(&p, old).unwrap();
    assert!(matches!(read(&dir, &v, "a.txt"), Err(Error::Changed)));
}

#[test]
fn re_added_file_is_reported_and_hidden() {
    let tmp = Tmp::new("readd");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let p = enc_path(&dir, &v, &[], "b.txt");
    let copy = fs::read(&p).unwrap();
    let t = v.tree();
    disk::remove(&dir, &t, &ROOT_DIR_ID, "b.txt").unwrap();
    fs::write(&p, copy).unwrap();
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert_eq!(kinds(&c), vec![(IssueKind::Unexpected, "b.txt".to_string())]);
    let names: Vec<String> = disk::list(&dir, &t, &ROOT_DIR_ID).unwrap().into_iter().map(|e| e.0).collect();
    assert_eq!(names, vec!["Docs", "a.txt"]);
    // Accepting brings it back and the vault is clean again.
    let c = store::accept_changes(&dir, &v, Some(&tmp.local())).unwrap();
    assert!(c.is_clean());
    assert_eq!(read(&dir, &v, "b.txt").unwrap(), b"bravo");
}

#[test]
fn rolled_back_folder_is_reported() {
    let tmp = Tmp::new("rollfolder");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let t = v.tree();
    let docs = disk::resolve_dir(&dir, &t, &["Docs"]).unwrap();
    let storage = disk::storage(&dir, &t, &docs);
    let snapshot: Vec<(PathBuf, Vec<u8>)> = fs::read_dir(&storage)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| (e.path(), fs::read(e.path()).unwrap()))
        .collect();
    disk::write_file(&dir, &t, &docs, "e.txt", &b"echo"[..], false).unwrap();
    // Put back the folder's older files and manifest, consistent with each other.
    fs::remove_file(storage.join(t.names().encrypt(&docs, "e.txt").unwrap())).unwrap();
    for (p, b) in snapshot {
        fs::write(p, b).unwrap();
    }
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert!(kinds(&c).contains(&(IssueKind::Changed, "Docs".to_string())), "{:?}", kinds(&c));
}

#[test]
fn whole_vault_rollback_is_detected_on_this_computer() {
    let tmp = Tmp::new("rollvault");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let backup = tmp.0.join("backup");
    copy_dir(&dir, &backup);
    let t = store::tree_for(&v, Some(&tmp.local()));
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "new.txt", &b"x"[..], false).unwrap();
    assert!(store::check(&dir, &mut v, Some(&tmp.local())).unwrap().is_clean());
    fs::remove_dir_all(&dir).unwrap();
    copy_dir(&backup, &dir);
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert!(c.report.is_clean());
    assert!(c.rolled_back_from.is_some());
}

#[test]
fn tampered_config_is_refused_and_restorable() {
    let tmp = Tmp::new("cfg");
    let dir = tmp.vault();
    let _ = sample(&tmp);
    let good = fs::read_to_string(dir.join(CONFIG_FILE)).unwrap();
    // Swap the recovery public key for someone else's.
    let other = Vault::create("x-long-enough", FAST).unwrap().vault;
    let mut cfg = parse_config(&good).unwrap();
    cfg.recovery.public = other.config.recovery.public.clone();
    fs::write(dir.join(CONFIG_FILE), serde_json::to_string(&cfg).unwrap()).unwrap();
    assert!(matches!(
        Vault::unlock_with_password(store::load_config(&dir).unwrap(), "pw-long-enough"),
        Err(Error::ConfigTampered)
    ));
    // Dropping the MAC (pretending to be format 1) does not help either: format stays 2 or the MAC is checked.
    let mut cfg = parse_config(&good).unwrap();
    cfg.mac = None;
    fs::write(dir.join(CONFIG_FILE), serde_json::to_string(&cfg).unwrap()).unwrap();
    assert!(matches!(
        Vault::unlock_with_password(store::load_config(&dir).unwrap(), "pw-long-enough"),
        Err(Error::ConfigTampered)
    ));
    // Rewriting it as format 1 (no MAC) is caught: the state file is still there.
    let mut cfg = parse_config(&good).unwrap();
    cfg.format = 1;
    cfg.mac = None;
    fs::write(dir.join(CONFIG_FILE), serde_json::to_string(&cfg).unwrap()).unwrap();
    let mut v1 = Vault::unlock_with_password(store::load_config(&dir).unwrap(), "pw-long-enough").unwrap();
    assert!(matches!(store::check(&dir, &mut v1, Some(&tmp.local())), Err(Error::ConfigTampered)));
    // ...and also when the state file is deleted too, because this computer knows it as format 2.
    fs::remove_file(dir.join(STATE_FILE)).unwrap();
    assert!(matches!(store::check(&dir, &mut v1, Some(&tmp.local())), Err(Error::ConfigTampered)));
    // Deleted password slot: this computer's copy puts it back.
    let mut cfg = parse_config(&good).unwrap();
    cfg.password = None;
    fs::write(dir.join(CONFIG_FILE), serde_json::to_string(&cfg).unwrap()).unwrap();
    assert!(store::restore_config_backup(&dir, &tmp.local()).unwrap());
    let _ = unlock(&dir, "pw-long-enough");
    assert!(dir.join(format!("{CONFIG_FILE}.damaged")).is_file());
}

#[test]
fn password_change_keeps_mac_valid() {
    let tmp = Tmp::new("pwchange");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    v.change_password("new-password", FAST).unwrap();
    store::save_config(&dir, &v).unwrap();
    let mut v = unlock(&dir, "new-password");
    v.set_password_cost("new-password", KdfCost { m_kib: 2048, t: 1, p: 1 }).unwrap();
    store::save_config(&dir, &v).unwrap();
    let _ = unlock(&dir, "new-password");
}

#[test]
fn own_crash_is_repaired_silently() {
    let tmp = Tmp::new("crash");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let l = tmp.local();
    let t = store::tree_for(&v, Some(&l));
    // Simulate a crash after the file was renamed into place but before the manifest update:
    // write the file with a tree that keeps no manifests, after noting it in the journal.
    let j = folderbunker_core::local::Journaled::start(&t, &[ROOT_DIR_ID]).unwrap();
    disk::write_file(&dir, &v.tree().without_integrity(), &ROOT_DIR_ID, "late.txt", &b"late"[..], false).unwrap();
    std::mem::forget(j);
    let c = store::check(&dir, &mut v, Some(&l)).unwrap();
    assert!(c.is_clean(), "{:?}", kinds(&c));
    assert_eq!(c.repaired, 1);
    assert_eq!(read(&dir, &v, "late.txt").unwrap(), b"late");
}

#[test]
fn moves_renames_deletes_and_nuke_stay_consistent() {
    let tmp = Tmp::new("ops");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let t = store::tree_for(&v, Some(&tmp.local()));
    let docs = disk::resolve_dir(&dir, &t, &["Docs"]).unwrap();
    let sub = disk::resolve_dir(&dir, &t, &["Docs", "Sub"]).unwrap();
    disk::rename(&dir, &t, &ROOT_DIR_ID, "a.txt", &ROOT_DIR_ID, "A.txt").unwrap();
    disk::rename(&dir, &t, &ROOT_DIR_ID, "A.txt", &sub, "moved.txt").unwrap();
    disk::rename(&dir, &t, &docs, "Sub", &ROOT_DIR_ID, "Top").unwrap();
    disk::rename(&dir, &t, &ROOT_DIR_ID, "Top", &ROOT_DIR_ID, "Top2").unwrap();
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "b.txt", &b"bravo 2"[..], true).unwrap();
    disk::remove(&dir, &t, &ROOT_DIR_ID, "Docs").unwrap();
    folderbunker_core::nuke::nuke_entry(&dir, &t, &ROOT_DIR_ID, "b.txt").unwrap();
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert!(c.is_clean(), "{:?}", kinds(&c));
    assert_eq!(read(&dir, &v, "Top2/moved.txt").unwrap(), b"alpha");
    let names: Vec<(String, EntryKind)> = disk::list(&dir, &t, &ROOT_DIR_ID).unwrap().into_iter().map(|e| (e.0, e.1)).collect();
    assert_eq!(names, vec![("Top2".to_string(), EntryKind::Folder)]);
}

// ---------------------------------------------------------------------------
// Upgrade

fn v1_vault(tmp: &Tmp) -> Vault {
    let dir = tmp.vault();
    let mut v = store::create(&dir, "pw-long-enough", FAST).unwrap().vault;
    // Turn it into a format 1 vault, as a 0.x app would have made it.
    store::downgrade(&dir, &mut v, None).unwrap();
    let t = v.tree();
    assert!(t.integrity().is_none());
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "a.txt", &b"alpha"[..], false).unwrap();
    let docs = disk::mkdir(&dir, &t, &ROOT_DIR_ID, "Docs").unwrap();
    disk::write_file(&dir, &t, &docs, "c.txt", &b"charlie"[..], false).unwrap();
    v
}

#[test]
fn upgrade_and_undo() {
    let tmp = Tmp::new("upgrade");
    let dir = tmp.vault();
    let mut v = v1_vault(&tmp);
    let before = fs::read(enc_path(&dir, &v, &["Docs"], "c.txt")).unwrap();
    assert!(!dir.join(STATE_FILE).exists());
    store::upgrade(&dir, &mut v, Some(&tmp.local())).unwrap();
    // File bytes are unchanged; only manifests, the state file and the config were added or changed.
    assert_eq!(fs::read(enc_path(&dir, &v, &["Docs"], "c.txt")).unwrap(), before);
    assert!(dir.join(format!("{CONFIG_FILE}.v1")).is_file());
    let mut v = unlock(&dir, "pw-long-enough");
    assert_eq!(v.format(), 2);
    assert!(store::check(&dir, &mut v, Some(&tmp.local())).unwrap().is_clean());
    // Undo.
    store::downgrade(&dir, &mut v, Some(&tmp.local())).unwrap();
    let v = unlock(&dir, "pw-long-enough");
    assert_eq!(v.format(), 1);
    assert!(!dir.join(STATE_FILE).exists());
    let t = v.tree();
    let docs = disk::resolve_dir(&dir, &t, &["Docs"]).unwrap();
    assert!(!disk::storage(&dir, &t, &docs).join(MANIFEST_FILE).exists());
    assert_eq!(read(&dir, &v, "Docs/c.txt").unwrap(), b"charlie");
}

#[test]
fn upgrade_again_after_going_back_is_not_a_rollback() {
    let tmp = Tmp::new("upgradeagain");
    let dir = tmp.vault();
    let mut v = v1_vault(&tmp);
    store::upgrade(&dir, &mut v, Some(&tmp.local())).unwrap();
    let mut v = unlock(&dir, "pw-long-enough");
    let t = store::tree_for(&v, Some(&tmp.local()));
    for i in 0..3 {
        disk::write_file(&dir, &t, &ROOT_DIR_ID, &format!("n{i}.txt"), &b"x"[..], true).unwrap();
    }
    assert!(store::check(&dir, &mut v, Some(&tmp.local())).unwrap().is_clean());
    store::downgrade(&dir, &mut v, Some(&tmp.local())).unwrap();
    let mut v = unlock(&dir, "pw-long-enough");
    store::upgrade(&dir, &mut v, Some(&tmp.local())).unwrap();
    let mut v = unlock(&dir, "pw-long-enough");
    let c = store::check(&dir, &mut v, Some(&tmp.local())).unwrap();
    assert!(c.rolled_back_from.is_none(), "{:?}", c.rolled_back_from);
    assert!(c.is_clean());
}

#[test]
fn upgrade_refuses_a_damaged_vault() {
    let tmp = Tmp::new("upgradebad");
    let dir = tmp.vault();
    let mut v = v1_vault(&tmp);
    let p = enc_path(&dir, &v, &["Docs"], "c.txt");
    let mut b = fs::read(&p).unwrap();
    b[40] ^= 1;
    fs::write(&p, b).unwrap();
    assert!(matches!(store::upgrade(&dir, &mut v, None), Err(Error::Integrity(_))));
    assert_eq!(v.format(), 1);
    assert_eq!(unlock(&dir, "pw-long-enough").format(), 1);
}

#[test]
fn v1_test_vectors_upgrade() {
    for name in ["v1-basic", "v1-mac"] {
        let tmp = Tmp::new(&format!("vec-{name}"));
        let dir = tmp.vault();
        copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(name).join("vault"), &dir);
        let mut v = unlock(&dir, "folderbunker-test-vector");
        store::upgrade(&dir, &mut v, None).unwrap();
        let mut v = unlock(&dir, "folderbunker-test-vector");
        assert!(store::check(&dir, &mut v, None).unwrap().is_clean());
        assert_eq!(read(&dir, &v, "hello.txt").unwrap(), fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(name).join("plain/hello.txt")).unwrap());
    }
}

// ---------------------------------------------------------------------------
// Re-key

fn all_files(dir: &Path, v: &Vault) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, v: &Vault, t: &folderbunker_core::tree::Tree, id: &[u8; 16], path: &str, out: &mut Vec<(String, Vec<u8>)>) {
        for (name, kind, _) in disk::list(dir, t, id).unwrap() {
            let p = if path.is_empty() { name.clone() } else { format!("{path}/{name}") };
            match kind {
                EntryKind::File => {
                    let mut b = vec![];
                    disk::read_file(dir, t, id, &name, &mut b).unwrap();
                    out.push((p, b));
                }
                EntryKind::Folder => {
                    let c = disk::child_dir(dir, t, id, &name).unwrap().unwrap();
                    walk(dir, v, t, &c, &p, out);
                }
            }
        }
    }
    let mut out = vec![];
    walk(dir, v, &v.tree(), &ROOT_DIR_ID, "", &mut out);
    out
}

/// Re-key tests run one at a time: `STOP_AFTER_COMMIT` is global, so a re-key running in a
/// parallel test could take the crash meant for another one.
fn rekey_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn rekey_with_new_password_and_recovery_key() {
    let _one_at_a_time = rekey_lock();
    let tmp = Tmp::new("rekey");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let before = all_files(&dir, &v);
    let old_json = fs::read_to_string(dir.join(CONFIG_FILE)).unwrap();
    let (new, rk) = v.rekeyed("pw-long-enough", Some("pw2-long-enough"), FAST, true).unwrap();
    let rk = rk.unwrap();
    let mut seen = vec![];
    let new = store::rekey(&dir, &mut v, new, Some(&tmp.local()), &mut |p: Progress| seen.push(p.done)).unwrap();
    assert_eq!(seen.last(), Some(&4));
    assert_eq!(new.config.key_epoch, 2);
    assert!(new.config.prev.is_none());
    for leftover in ["d.next", "d.old", "rekey.lock", "vault.fbk.json.next", "vault.fbs.next"] {
        assert!(!dir.join(leftover).exists(), "{leftover}");
    }
    let mut v2 = unlock(&dir, "pw2-long-enough");
    assert!(store::check(&dir, &mut v2, Some(&tmp.local())).unwrap().is_clean());
    assert_eq!(all_files(&dir, &v2), before);
    // The new recovery key opens it; the old password and the old config do not open the new data.
    let r = Vault::unlock_with_recovery_key(store::load_config(&dir).unwrap(), &rk).unwrap();
    assert_eq!(r.content_key(), v2.content_key());
    assert!(Vault::unlock_with_password(store::load_config(&dir).unwrap(), "pw-long-enough").is_err());
    let old = Vault::unlock_with_password(parse_config(&old_json).unwrap(), "pw-long-enough").unwrap();
    assert_ne!(old.content_key(), v2.content_key());
}

#[test]
fn rekey_keeps_recovery_key_when_asked() {
    let _one_at_a_time = rekey_lock();
    let tmp = Tmp::new("rekeykeep");
    let dir = tmp.vault();
    let c = store::create(&dir, "pw-long-enough", FAST).unwrap();
    let rk = c.recovery_key.clone();
    let mut v = c.vault;
    let (new, none) = v.rekeyed("pw-long-enough", None, FAST, false).unwrap();
    assert!(none.is_none());
    store::rekey(&dir, &mut v, new, None, &mut |_| {}).unwrap();
    let r = Vault::unlock_with_recovery_key(store::load_config(&dir).unwrap(), &rk).unwrap();
    assert_eq!(r.config.key_epoch, 2);
}

#[test]
fn rekey_wrong_password_changes_nothing() {
    let tmp = Tmp::new("rekeywrong");
    let v = sample(&tmp);
    assert!(matches!(v.rekeyed("nope", None, FAST, true), Err(Error::BadCredentials)));
}

#[test]
fn interrupted_rekey_resumes() {
    let _one_at_a_time = rekey_lock();
    let tmp = Tmp::new("resume");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let before = all_files(&dir, &v);
    let (new, _) = v.rekeyed("pw-long-enough", Some("pw2-long-enough"), FAST, true).unwrap();
    // Stop after the second file, as if the computer lost power.
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store::rekey(&dir, &mut v, new, None, &mut |p: Progress| {
            if p.done == 2 {
                panic!("power cut");
            }
        })
    }));
    assert!(r.is_err());
    assert!(store::rekey_pending(&dir));
    assert!(store::rekey_in_progress(&dir));
    // The old vault still opens (read-only for the app), and the pending re-key blocks the check.
    let mut old = unlock(&dir, "pw-long-enough");
    assert!(matches!(store::check(&dir, &mut old, None), Err(Error::RekeyPending)));
    // Resume with the new password.
    let new = store::rekey_unlock(&dir, Some("pw2-long-enough"), None).unwrap();
    let mut done = vec![];
    store::rekey_resume(&dir, new, None, &mut |p: Progress| done.push(p.done)).unwrap();
    assert!(!store::rekey_in_progress(&dir));
    let mut v2 = unlock(&dir, "pw2-long-enough");
    assert!(store::check(&dir, &mut v2, None).unwrap().is_clean());
    assert_eq!(all_files(&dir, &v2), before);
}

#[test]
fn interrupted_rekey_can_be_cancelled() {
    let _one_at_a_time = rekey_lock();
    let tmp = Tmp::new("cancel");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let before = all_files(&dir, &v);
    let (new, _) = v.rekeyed("pw-long-enough", None, FAST, true).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store::rekey(&dir, &mut v, new, None, &mut |p: Progress| {
            if p.done == 1 {
                panic!("stop");
            }
        })
    }));
    store::rekey_cancel(&dir).unwrap();
    let mut v = unlock(&dir, "pw-long-enough");
    assert!(store::check(&dir, &mut v, None).unwrap().is_clean());
    assert_eq!(all_files(&dir, &v), before);
}

#[test]
fn crash_after_commit_finishes_and_carries_over_late_files() {
    let _one_at_a_time = rekey_lock();
    let tmp = Tmp::new("aftercommit");
    let dir = tmp.vault();
    let mut v = sample(&tmp);
    let before = all_files(&dir, &v);
    let (new, _) = v.rekeyed("pw-long-enough", Some("pw2-long-enough"), FAST, false).unwrap();
    store::testing::STOP_AFTER_COMMIT.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(store::rekey(&dir, &mut v, new, None, &mut |_| {}).is_err());
    // Committed, swap not done. Meanwhile another computer syncs a file into the old tree.
    let old_t = v.tree();
    disk::write_file(&dir, &old_t, &ROOT_DIR_ID, "synced-late.txt", &b"late"[..], false).unwrap();
    // Next unlock: the swap finishes at load, and the check carries the late file over.
    let mut v2 = unlock(&dir, "pw2-long-enough");
    assert!(v2.config.prev.is_some());
    assert!(dir.join("d.old").exists());
    let c = store::check(&dir, &mut v2, None).unwrap();
    assert!(c.is_clean(), "{:?}", kinds(&c));
    assert!(!dir.join("d.old").exists());
    assert!(unlock(&dir, "pw2-long-enough").config.prev.is_none());
    let mut after = all_files(&dir, &v2);
    assert!(after.contains(&("synced-late.txt".to_string(), b"late".to_vec())));
    after.retain(|(n, _)| n != "synced-late.txt");
    assert_eq!(after, before);
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &p);
        } else {
            fs::copy(e.path(), p).unwrap();
        }
    }
}

#[test]
fn old_password_copies_are_removed_after_a_password_change() {
    let tmp = Tmp::new("oldcopies");
    let dir = tmp.vault();
    let l = tmp.local();
    let mut v = v1_vault(&tmp);
    store::upgrade(&dir, &mut v, Some(&l)).unwrap();
    let v1 = dir.join(format!("{CONFIG_FILE}.v1"));
    assert!(v1.is_file());
    // Saving without a key change keeps the format 1 copy.
    store::save_config(&dir, &v).unwrap();
    assert!(v1.is_file());
    v.change_password("new-password", FAST).unwrap();
    store::save_config_local(&dir, &v, Some(&l)).unwrap();
    assert!(!v1.exists(), "the format 1 copy still opens with the old password");
    let backup = l.config_backup(&v.config.vault_id).unwrap();
    let c = folderbunker_core::vault::parse_config(&backup).unwrap();
    assert!(Vault::unlock_with_password(c.clone(), "pw-long-enough").is_err());
    assert!(Vault::unlock_with_password(c, "new-password").is_ok());
}

/// The in-app video player reads any part of a file, in any order, through one reader.
#[test]
fn reader_reads_any_part_and_refuses_a_swapped_file() {
    let tmp = Tmp::new("reader");
    let dir = tmp.vault();
    let v = sample(&tmp);
    let t = v.tree();
    let film: Vec<u8> = (0..300_011u32).map(|i| (i * 7 % 251) as u8).collect();
    disk::write_file(&dir, &t, &ROOT_DIR_ID, "film.mp4", &film[..], false).unwrap();
    let mut r = disk::open_reader(&dir, &t, &ROOT_DIR_ID, "film.mp4").unwrap();
    assert_eq!(r.size(), film.len() as u64);
    // Backwards and across chunk edges, as a player seeking about would.
    for (at, len) in [(299_000u64, 5_000usize), (0, 10), (65_530, 20), (131_072, 65_536), (12, 1), (300_010, 1), (300_011, 9)] {
        let mut buf = vec![0u8; len];
        let n = r.read_at(at, &mut buf).unwrap();
        let end = (at as usize + len).min(film.len());
        let start = (at as usize).min(film.len());
        assert_eq!(&buf[..n], &film[start..end], "at {at} len {len}");
    }
    // A different file's contents put in place of this one (the attack in section 6) is refused on open.
    fs::copy(enc_path(&dir, &v, &[], "a.txt"), enc_path(&dir, &v, &[], "film.mp4")).unwrap();
    assert!(matches!(disk::open_reader(&dir, &t, &ROOT_DIR_ID, "film.mp4"), Err(Error::Changed)));
}

/// Adding a big file in steps: encrypted to a temporary file, checked against the original, then
/// put in place. A staged file is not in the vault until committed, and a discarded one leaves nothing.
#[test]
fn staged_write_checks_then_commits_and_discard_leaves_nothing() {
    let tmp = Tmp::new("staged");
    let dir = tmp.vault();
    let v = sample(&tmp);
    let t = v.tree();
    let film: Vec<u8> = (0..400_003u32).map(|i| (i * 13 % 253) as u8).collect();

    let staged = disk::stage_file(&dir, &t, &ROOT_DIR_ID, "film.mp4", &film[..]).unwrap();
    assert!(disk::find_ignore_case(&dir, &t, &ROOT_DIR_ID, "film.mp4").unwrap().is_none(), "not in the vault yet");
    assert!(staged.matches(&t, &film[..]).unwrap());
    let mut changed = film.clone();
    changed[300_000] ^= 1;
    assert!(!staged.matches(&t, &changed[..]).unwrap());
    assert!(!staged.matches(&t, &film[..film.len() - 1]).unwrap(), "a shorter original");
    let mut longer = film.clone();
    longer.push(0);
    assert!(!staged.matches(&t, &longer[..]).unwrap(), "a longer original");
    disk::commit_staged(&dir, &t, &ROOT_DIR_ID, "film.mp4", staged, true).unwrap();
    let mut back = vec![];
    disk::read_file(&dir, &t, &ROOT_DIR_ID, "film.mp4", &mut back).unwrap();
    assert_eq!(back, film);
    let report = folderbunker_core::integrity::check(&dir, &t).unwrap();
    assert!(report.issues.is_empty(), "the manifest lists it: {:?}", report.issues);

    let before = count_files(&dir);
    let staged = disk::stage_file(&dir, &t, &ROOT_DIR_ID, "other.mp4", &film[..]).unwrap();
    staged.discard();
    assert_eq!(count_files(&dir), before, "nothing left behind");

    // An input that fails half way (Cancel) leaves no temporary file either.
    struct Failing(usize);
    impl std::io::Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("cancelled"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(9);
            self.0 -= n;
            Ok(n)
        }
    }
    assert!(disk::stage_file(&dir, &t, &ROOT_DIR_ID, "half.mp4", Failing(200_000)).is_err());
    assert_eq!(count_files(&dir), before);
}

fn count_files(d: &std::path::Path) -> usize {
    fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| if e.path().is_dir() { count_files(&e.path()) } else { 1 })
        .sum()
}

/// A vault nested deeper than MAX_FOLDER_DEPTH is reported, not walked (no stack overflow on open).
#[test]
fn folders_nested_too_deep_are_reported_not_walked() {
    let tmp = Tmp::new("deep");
    let dir = tmp.vault();
    let mut v = store::create(&dir, "pw-long-enough", FAST).unwrap().vault;
    let l = tmp.local();
    let t = store::tree_for(&v, Some(&l));
    let mut id = ROOT_DIR_ID;
    for _ in 0..folderbunker_core::tree::MAX_FOLDER_DEPTH + 2 {
        id = disk::mkdir(&dir, &t, &id, "d").unwrap();
    }
    let c = store::check(&dir, &mut v, Some(&l)).unwrap();
    assert!(c.report.issues.iter().any(|i| i.kind == IssueKind::ManifestDamaged), "{:?}", c.report.issues);
    assert!(disk::usage(&dir, &t, &ROOT_DIR_ID).is_err());
    assert!(store::verify_readable(&dir, &v).unwrap().iter().any(|u| u.reason.contains("too deep")));
}
