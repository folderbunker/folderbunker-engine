//! Shared test vectors for .bunker files (docs/BUNKER_FORMAT.md): every FolderBunker app must open them
//! identically, and refuse the damaged ones. Do not regenerate them casually.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use folderbunker_core::bunker::{Bunker, LockedBunker};
use folderbunker_core::hybrid::Identity;
use folderbunker_core::{Error, Result};

const PASSWORD: &str = "folderbunker-test-vector";

/// The vectors of one version of the format. What is inside them is the same: `plain/` in `bunker-v1`.
fn base(version: u32) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/bunker-v{version}"))
}

fn plain() -> PathBuf {
    base(1).join("plain")
}

fn locked(version: u32, name: &str) -> Result<LockedBunker<Cursor<Vec<u8>>>> {
    LockedBunker::open(Cursor::new(fs::read(base(version).join(name)).unwrap()))
}

fn identity() -> Identity {
    let seed = fs::read_to_string(base(1).join("id-seed.txt")).unwrap();
    let seed = base64::engine::general_purpose::STANDARD.decode(seed.trim()).unwrap();
    Identity::from_seed(seed.try_into().unwrap())
}

/// Every file under `dir`, as a path with "/" between folders.
fn plain_files(dir: &Path, inside: &str, out: &mut Vec<String>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let path = format!("{inside}{}", e.file_name().to_str().unwrap());
        if e.path().is_dir() {
            plain_files(&e.path(), &format!("{path}/"), out);
        } else {
            out.push(path);
        }
    }
}

/// The file holds exactly what is in `plain/`, plus one empty folder.
fn check(mut b: Bunker<Cursor<Vec<u8>>>) {
    let mut expected = vec![];
    plain_files(&plain(), "", &mut expected);
    let entries = b.entries().to_vec();
    let mut files: Vec<String> = entries.iter().filter(|e| !e.dir).map(|e| e.path.clone()).collect();
    files.sort();
    expected.sort();
    assert_eq!(files, expected);
    let folders: Vec<&str> = entries.iter().filter(|e| e.dir).map(|e| e.path.as_str()).collect();
    assert_eq!(folders, ["Empty folder"]);
    for (i, e) in entries.iter().enumerate().filter(|(_, e)| !e.dir) {
        let mut out = vec![];
        b.extract(i, &mut out).unwrap();
        assert!(out == fs::read(plain().join(&e.path)).unwrap(), "{} is different", e.path);
    }
    assert_eq!(entries.iter().find(|e| e.path == "notes.txt").unwrap().comp, "deflate");
}

#[test]
fn opens_with_the_password() {
    for v in [1, 2] {
        check(locked(v, "password.bunker").unwrap().unlock_password(PASSWORD).unwrap());
    }
}

#[test]
fn refuses_another_password() {
    for v in [1, 2] {
        let r = locked(v, "password.bunker").unwrap().unlock_password("folderbunker-test-vector-2");
        assert!(matches!(r, Err(Error::BadCredentials)));
    }
}

#[test]
fn opens_with_the_identity() {
    for v in [1, 2] {
        check(locked(v, "id.bunker").unwrap().unlock_identity(&identity()).unwrap());
        let r = locked(v, "id.bunker").unwrap().unlock_identity(&Identity::generate());
        assert!(matches!(r, Err(Error::BadCredentials)));
    }
}

/// Each file in `damaged/` is `password.bunker` with one change. The right password must not open it, or at
/// least one file inside must fail to extract; nothing different may ever come out.
#[test]
fn refuses_damaged_files() {
    for (v, count) in [(1, 4), (2, 5)] {
        let mut n = 0;
        for e in fs::read_dir(base(v).join("damaged")).unwrap() {
            let name = format!("damaged/{}", e.unwrap().file_name().to_str().unwrap());
            let r = (|| -> Result<()> {
                let mut b = locked(v, &name)?.unlock_password(PASSWORD)?;
                for i in 0..b.entries().len() {
                    if !b.entries()[i].dir {
                        b.extract(i, std::io::sink())?;
                    }
                }
                Ok(())
            })();
            assert!(matches!(r, Err(Error::Tampered)), "version {v}, {name}: {r:?}");
            n += 1;
        }
        assert_eq!(n, count);
    }
}

/// Writes the version 2 vectors. Run once, by hand; then commit them and never regenerate casually.
#[test]
#[ignore]
fn make_bunker_v2_vectors() {
    use folderbunker_core::bunker::{BunkerWriter, PackOptions, PREFIX_V2};
    use folderbunker_core::file::{CHUNK_LEN, HEADER_LEN, TAG_LEN};
    use folderbunker_core::vault::KdfCost;
    let dir = base(2);
    fs::create_dir_all(dir.join("damaged")).unwrap();
    let mut paths = vec![];
    plain_files(&plain(), "", &mut paths);
    paths.sort();
    let make = |name: &str, password: Option<&str>, recipients| {
        let cost = KdfCost { m_kib: 1024, t: 1, p: 1 };
        let opts = PackOptions { password: password.map(Into::into), cost, recipients, compress: true, password_key: None };
        let mut w = BunkerWriter::with_version(vec![], &opts, 2).unwrap();
        w.add_dir("Empty folder", None).unwrap();
        for p in &paths {
            w.add_file(p, None, &fs::read(plain().join(p)).unwrap()[..]).unwrap();
        }
        let bytes = w.finish().unwrap();
        fs::write(dir.join(name), &bytes).unwrap();
        bytes
    };
    make("id.bunker", None, vec![identity().public().clone()]);
    let good = make("password.bunker", Some(PASSWORD), vec![]);

    let b = locked(2, "password.bunker").unwrap().unlock_password(PASSWORD).unwrap();
    let contents_list = b.entries().iter().filter(|e| !e.dir).map(|e| e.len).sum::<u64>() as usize;
    let header_len = u32::from_be_bytes(good[PREFIX_V2.len() + 4..][..4].try_into().unwrap()) as usize;
    let stream = PREFIX_V2.len() + 8 + header_len + 32 + HEADER_LEN;
    let place = |at: usize| stream + at / CHUNK_LEN * (CHUNK_LEN + TAG_LEN) + at % CHUNK_LEN;
    let changed = |at: usize| {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        bytes
    };
    let free = good.windows(4).position(|w| w == b"free").unwrap();
    for (name, bytes) in [
        ("changed-first-line", [&good[..free], b"here", &good[free + 4..]].concat()),
        ("changed-content", changed(place(10))),
        ("changed-contents-list", changed(place(contents_list + 10))),
        ("extra-byte", [&good[..], b"x"].concat()),
        ("cut-short", good[..good.len() - 1000].to_vec()),
    ] {
        fs::write(dir.join(format!("damaged/{name}.bunker")), bytes).unwrap();
    }
}
