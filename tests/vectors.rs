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
