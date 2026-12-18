//! Shared test vectors: these vaults must open identically in every
//! FolderBunker app (Windows, Mac). Do not regenerate them casually.

use std::fs;
use std::path::Path;

use folderbunker_core::file::decrypt_stream;
use folderbunker_core::tree::{disk, DirId, EntryKind, Tree, ROOT_DIR_ID};
use folderbunker_core::vault::{parse_config, Vault, CONFIG_FILE};

const PASSWORD: &str = "folderbunker-test-vector";

/// Walk the vault and compare every file with `plain/`. Returns the number of files.
fn walk(root: &Path, t: &Tree, id: &DirId, plain: &Path) -> usize {
    let mut n = 0;
    for (name, kind, enc) in disk::list(root, t, id).unwrap() {
        match kind {
            EntryKind::Folder => {
                let child = disk::child_dir(root, t, id, &name).unwrap().unwrap();
                n += walk(root, t, &child, &plain.join(&name));
            }
            EntryKind::File => {
                let mut out = Vec::new();
                let f = fs::File::open(disk::storage(root, t, id).join(&enc)).unwrap();
                decrypt_stream(t.content_key(), f, &mut out).unwrap();
                assert_eq!(out, fs::read(plain.join(&name)).unwrap(), "{name}");
                n += 1;
            }
        }
    }
    n
}

fn check(v: &Vault, base: &Path) {
    assert_eq!(walk(&base.join("vault"), &v.tree(), &ROOT_DIR_ID, &base.join("plain")), 2);
}

fn base(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(name)
}

fn by_password(name: &str) {
    let b = base(name);
    let cfg = parse_config(&fs::read_to_string(b.join("vault").join(CONFIG_FILE)).unwrap()).unwrap();
    check(&Vault::unlock_with_password(cfg, PASSWORD).unwrap(), &b);
}

fn by_recovery_key(name: &str) {
    let b = base(name);
    let cfg = parse_config(&fs::read_to_string(b.join("vault").join(CONFIG_FILE)).unwrap()).unwrap();
    let rk = fs::read_to_string(b.join("recovery.txt")).unwrap();
    let rk = rk.lines().filter(|l| !l.trim().is_empty()).last().unwrap().trim();
    check(&Vault::unlock_with_recovery_key(cfg, rk).unwrap(), &b);
}

/// Made by this Rust engine.
#[test]
fn v1_basic_password() {
    by_password("v1-basic");
}

#[test]
fn v1_basic_recovery_key() {
    by_recovery_key("v1-basic");
}

/// Made by the Mac app (Swift VaultCore): proves Mac vaults open on Windows.
#[test]
fn v1_mac_password() {
    by_password("v1-mac");
}

#[test]
fn v1_mac_recovery_key() {
    by_recovery_key("v1-mac");
}

// ---------------------------------------------------------------------------
// Format 2 (VAULT_FORMAT.md sections 6 to 8). Made by `cargo test --test vectors -- --ignored make_v2_vectors`.

use folderbunker_core::integrity::IssueKind;
use folderbunker_core::store;
use folderbunker_core::Error;

fn unlock_dir(dir: &Path) -> Vault {
    Vault::unlock_with_password(store::load_config(dir).unwrap(), PASSWORD).unwrap()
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

/// A scratch copy, because opening a vault may write to it (repairs, clean-up).
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fbvec-{}-{}", name.replace('/', "-"), std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    copy_dir(&base(name).join("vault"), &dir);
    dir
}

/// Made by this Rust engine as format 2: opens, checks clean, and every file matches.
#[test]
fn v2_basic() {
    let dir = scratch("v2-basic");
    let mut v = unlock_dir(&dir);
    assert_eq!(v.format(), 2);
    assert!(store::check(&dir, &mut v, None).unwrap().is_clean());
    assert_eq!(walk_checked(&dir, &v.tree(), &ROOT_DIR_ID, &base("v2-basic").join("plain")), 2);
    let rk = fs::read_to_string(base("v2-basic").join("recovery.txt")).unwrap();
    let rk = rk.lines().filter(|l| !l.trim().is_empty()).last().unwrap().trim().to_string();
    assert!(Vault::unlock_with_recovery_key(store::load_config(&dir).unwrap(), &rk).is_ok());
    fs::remove_dir_all(&dir).unwrap();
}

/// Like `walk`, through `disk::read_file`, so the manifest fingerprints are checked too.
fn walk_checked(root: &Path, t: &Tree, id: &DirId, plain: &Path) -> usize {
    let mut n = 0;
    for (name, kind, _) in disk::list(root, t, id).unwrap() {
        match kind {
            EntryKind::Folder => {
                let child = disk::child_dir(root, t, id, &name).unwrap().unwrap();
                n += walk_checked(root, t, &child, &plain.join(&name));
            }
            EntryKind::File => {
                let mut out = Vec::new();
                disk::read_file(root, t, id, &name, &mut out).unwrap();
                assert_eq!(out, fs::read(plain.join(&name)).unwrap(), "{name}");
                n += 1;
            }
        }
    }
    n
}

/// A re-key stopped halfway (2 files of 2 not yet finished, or some finished): resumes with the
/// new password `folderbunker-test-vector-2`, ending clean with every file intact.
#[test]
fn v2_rekey_interrupted() {
    let dir = scratch("v2-rekey-interrupted");
    assert!(store::rekey_pending(&dir));
    let new = store::rekey_unlock(&dir, Some("folderbunker-test-vector-2"), None).unwrap();
    let mut v = store::rekey_resume(&dir, new, None, &mut |_| {}).unwrap();
    assert_eq!(v.config.key_epoch, 2);
    assert!(store::check(&dir, &mut v, None).unwrap().is_clean());
    assert_eq!(walk_checked(&dir, &v.tree(), &ROOT_DIR_ID, &base("v2-rekey-interrupted").join("plain")), 2);
    fs::remove_dir_all(&dir).unwrap();
}

/// Each tampered vault, and what every app must report for it (see `expected.txt` in each).
#[test]
fn v2_tampered() {
    // deleted-file: hello.txt was deleted from the folder.
    let dir = scratch("v2-tampered/deleted-file");
    let mut v = unlock_dir(&dir);
    let c = store::check(&dir, &mut v, None).unwrap();
    assert_eq!(c.report.issues.len(), 1);
    assert_eq!((c.report.issues[0].kind.clone(), c.report.issues[0].path.as_str()), (IssueKind::Missing, "hello.txt"));
    fs::remove_dir_all(&dir).unwrap();

    // re-added-file: hello.txt was deleted in the app, then its old encrypted copy put back.
    let dir = scratch("v2-tampered/re-added-file");
    let mut v = unlock_dir(&dir);
    let c = store::check(&dir, &mut v, None).unwrap();
    assert_eq!(c.report.issues.len(), 1);
    assert_eq!((c.report.issues[0].kind.clone(), c.report.issues[0].path.as_str()), (IssueKind::Unexpected, "hello.txt"));
    fs::remove_dir_all(&dir).unwrap();

    // rolled-back-file: hello.txt was saved again, then its older encrypted copy put back.
    let dir = scratch("v2-tampered/rolled-back-file");
    let mut v = unlock_dir(&dir);
    assert!(store::check(&dir, &mut v, None).unwrap().is_clean());
    let mut out = Vec::new();
    assert!(matches!(disk::read_file(&dir, &v.tree(), &ROOT_DIR_ID, "hello.txt", &mut out), Err(Error::Changed)));
    fs::remove_dir_all(&dir).unwrap();

    // recovery-key-swapped: the config's recovery public key was replaced with someone else's.
    let dir = scratch("v2-tampered/recovery-key-swapped");
    assert!(matches!(
        Vault::unlock_with_password(store::load_config(&dir).unwrap(), PASSWORD),
        Err(Error::ConfigTampered)
    ));
    fs::remove_dir_all(&dir).unwrap();
}

/// Writes the format 2 vectors. Run once, by hand; then commit them and never regenerate casually.
#[test]
#[ignore]
fn make_v2_vectors() {
    use folderbunker_core::vault::KdfCost;
    let fast = KdfCost { m_kib: 1024, t: 1, p: 1 };
    let plain = base("v1-basic").join("plain");
    let fill = |dir: &Path| -> Vault {
        let c = store::create(dir, PASSWORD, fast).unwrap();
        let t = c.vault.tree();
        disk::write_file(dir, &t, &ROOT_DIR_ID, "hello.txt", &fs::read(plain.join("hello.txt")).unwrap()[..], false).unwrap();
        let p = disk::mkdir(dir, &t, &ROOT_DIR_ID, "Projects").unwrap();
        let y = disk::mkdir(dir, &t, &p, "2026").unwrap();
        let name = "exact-chunk – Şçğ.bin";
        disk::write_file(dir, &t, &y, name, &fs::read(plain.join("Projects/2026").join(name)).unwrap()[..], false).unwrap();
        fs::write(dir.parent().unwrap().join("recovery.txt"), format!(
            "Recovery key of this test vault (published on purpose; password: {PASSWORD}):\n\n{}\n", c.recovery_key.as_str()
        )).unwrap();
        c.vault
    };
    let fresh = |name: &str| {
        let b = base(name);
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(&b).unwrap();
        copy_dir(&plain, &b.join("plain"));
        b.join("vault")
    };
    // v2-basic
    let dir = fresh("v2-basic");
    fill(&dir);
    // v2-rekey-interrupted
    let dir = fresh("v2-rekey-interrupted");
    let mut v = fill(&dir);
    let (new, _) = v.rekeyed(PASSWORD, Some("folderbunker-test-vector-2"), fast, false).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        store::rekey(&dir, &mut v, new, None, &mut |p| {
            if p.done == 1 {
                panic!("stop for the test vector");
            }
        })
    }));
    assert!(store::rekey_pending(&dir));
    // v2-tampered
    let enc = |dir: &Path, v: &Vault| disk::storage(dir, &v.tree(), &ROOT_DIR_ID).join(v.tree().names().encrypt(&ROOT_DIR_ID, "hello.txt").unwrap());
    let dir = fresh("v2-tampered/deleted-file");
    let v = fill(&dir);
    fs::remove_file(enc(&dir, &v)).unwrap();
    let dir = fresh("v2-tampered/re-added-file");
    let v = fill(&dir);
    let copy = fs::read(enc(&dir, &v)).unwrap();
    disk::remove(&dir, &v.tree(), &ROOT_DIR_ID, "hello.txt").unwrap();
    fs::write(enc(&dir, &v), copy).unwrap();
    let dir = fresh("v2-tampered/rolled-back-file");
    let v = fill(&dir);
    let copy = fs::read(enc(&dir, &v)).unwrap();
    disk::write_file(&dir, &v.tree(), &ROOT_DIR_ID, "hello.txt", &b"a newer version\n"[..], true).unwrap();
    fs::write(enc(&dir, &v), copy).unwrap();
    let dir = fresh("v2-tampered/recovery-key-swapped");
    let _ = fill(&dir);
    let other = Vault::create("x-long-enough", fast).unwrap().vault;
    let mut cfg = parse_config(&fs::read_to_string(dir.join(CONFIG_FILE)).unwrap()).unwrap();
    cfg.recovery.public = other.config.recovery.public.clone();
    fs::write(dir.join(CONFIG_FILE), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
}
