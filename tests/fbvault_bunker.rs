//! The `fbvault` commands for .bunker files.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Runs `fbvault` with a cheap password cost; true when it succeeded.
fn fbvault(password: &str, args: &[&Path]) -> bool {
    Command::new(env!("CARGO_BIN_EXE_fbvault"))
        .args(args)
        .env("FB_PASSWORD", password)
        .env("FB_FAST_KDF", "1")
        .env_remove("FB_BUNKER_TO")
        .env_remove("FB_ID_SEED")
        .output()
        .unwrap()
        .status
        .success()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fbvault-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const PASSWORD: &str = "a long enough password";

#[test]
fn unpacking_keeps_every_file() {
    let dir = scratch("unpack");
    let (from, bunker, out) = (dir.join("in"), dir.join("t.bunker"), dir.join("out"));
    fs::create_dir_all(&from).unwrap();
    fs::write(from.join("a.fb-partial"), "one").unwrap();
    fs::write(from.join("a.txt"), "two").unwrap();
    assert!(fbvault(PASSWORD, &["bunker-pack".as_ref(), &bunker, &from]));

    // A file with a similar name that is already there stays as it was.
    fs::create_dir_all(out.join("in")).unwrap();
    fs::write(out.join("in/b.fb-partial"), "mine").unwrap();
    assert!(fbvault(PASSWORD, &["bunker-unpack".as_ref(), &bunker, &out]));
    for (name, text) in [("a.fb-partial", "one"), ("a.txt", "two"), ("b.fb-partial", "mine")] {
        assert_eq!(fs::read_to_string(out.join("in").join(name)).unwrap(), text, "{name}");
    }
    assert_eq!(fs::read_dir(out.join("in")).unwrap().count(), 3, "nothing temporary is left");

    // A second time, the names are taken: refused, and nothing is replaced.
    fs::write(out.join("in/a.txt"), "changed").unwrap();
    assert!(!fbvault(PASSWORD, &["bunker-unpack".as_ref(), &bunker, &out]));
    assert_eq!(fs::read_to_string(out.join("in/a.txt")).unwrap(), "changed");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn packing_needs_a_long_enough_password() {
    let dir = scratch("password");
    let (file, bunker) = (dir.join("a.txt"), dir.join("t.bunker"));
    fs::write(&file, "text").unwrap();
    assert!(!fbvault("short", &["bunker-pack".as_ref(), &bunker, &file]));
    assert!(!bunker.exists());
    assert!(fbvault("ten chars!", &["bunker-pack".as_ref(), &bunker, &file]));
    let _ = fs::remove_dir_all(&dir);
}
