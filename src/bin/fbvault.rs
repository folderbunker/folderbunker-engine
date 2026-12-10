//! fbvault: a small command-line tool to try the FolderBunker engine
//! from a terminal on any platform.
//!
//!   fbvault create <vault-dir>
//!   fbvault mkdir  <vault-dir> <folder/path>
//!   fbvault put    <vault-dir> <folder/path or /> <file>...
//!   fbvault ls     <vault-dir> [folder/path]
//!   fbvault get    <vault-dir> <path/to/file> <out-file>
//!   fbvault usage  <vault-dir>                   (total plain size of all files)
//!
//! The password is read from the FB_PASSWORD environment variable,
//! or typed when asked.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use folderbunker_core::file::{decrypt_stream, encrypt_stream, plain_len};
use folderbunker_core::tree::{disk, DirId, EntryKind, Tree, ROOT_DIR_ID};
use folderbunker_core::vault::{parse_config, KdfCost, Vault, CONFIG_FILE};
use folderbunker_core::{Error, Result};

fn password() -> String {
    if let Ok(p) = std::env::var("FB_PASSWORD") {
        return p;
    }
    eprint!("Password: ");
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin().read_line(&mut s).ok();
    s.trim_end_matches(['\r', '\n']).to_string()
}

fn cost() -> KdfCost {
    // FB_FAST_KDF=1 is only for making test vectors quickly.
    if std::env::var("FB_FAST_KDF").is_ok() {
        KdfCost { m_kib: 1024, t: 1, p: 1 }
    } else {
        KdfCost::default()
    }
}

fn unlock(dir: &Path) -> Result<Vault> {
    let cfg = parse_config(&fs::read_to_string(dir.join(CONFIG_FILE))?)?;
    Vault::unlock_with_password(cfg, &password())
}

fn usage_total(root: &Path, t: &Tree, id: &DirId) -> Result<u64> {
    let mut total = 0;
    for (_, kind, enc) in disk::list(root, t, id)? {
        let p = disk::storage(root, t, id).join(&enc);
        total += match kind {
            EntryKind::File => plain_len(fs::metadata(&p)?.len())?,
            EntryKind::Folder => {
                let child = t.open_child_id(id, &enc, &fs::read(p.join(folderbunker_core::tree::DIR_ID_FILE))?)?;
                usage_total(root, t, &child)?
            }
        };
    }
    Ok(total)
}

fn run(args: &[String]) -> Result<()> {
    let usage = || Error::Invalid("usage: fbvault create|mkdir|put|ls|get|usage|nuke|nuke-vault <vault-dir> ...".into());
    let cmd = args.first().ok_or_else(usage)?;
    let dir = PathBuf::from(args.get(1).ok_or_else(usage)?);
    if cmd == "create" {
        if dir.join(CONFIG_FILE).exists() {
            return Err(Error::Invalid("a vault already exists here".into()));
        }
        fs::create_dir_all(&dir)?;
        let c = Vault::create(&password(), cost())?;
        disk::init_root(&dir, &c.vault.tree())?;
        fs::write(dir.join(CONFIG_FILE), c.vault.to_json()?)?;
        println!("Vault created.");
        println!("Recovery key (write it down, it is shown only once):");
        println!("  {}", c.recovery_key.as_str());
        return Ok(());
    }
    let v = unlock(&dir)?;
    let t = v.tree();
    let arg = |i: usize| args.get(i).map(String::as_str).ok_or_else(usage);
    match cmd.as_str() {
        "mkdir" => {
            let parts = Tree::split(arg(2)?);
            let mut id = ROOT_DIR_ID;
            for part in parts {
                id = match disk::child_dir(&dir, &t, &id, part)? {
                    Some(existing) => existing,
                    None => disk::mkdir(&dir, &t, &id, part)?,
                };
            }
            println!("ok");
        }
        "put" => {
            let target = disk::resolve_dir(&dir, &t, &Tree::split(arg(2)?))?;
            for f in &args[3..] {
                let p = Path::new(f);
                let name = p.file_name().and_then(|n| n.to_str()).ok_or_else(usage)?;
                let enc = t.names().encrypt(&target, name)?;
                let out = BufWriter::new(File::create(disk::storage(&dir, &t, &target).join(&enc))?);
                encrypt_stream(t.content_key(), BufReader::new(File::open(p)?), out)?;
                println!("added {name}");
            }
        }
        "ls" => {
            let id = disk::resolve_dir(&dir, &t, &Tree::split(args.get(2).map(String::as_str).unwrap_or("/")))?;
            for (name, kind, enc) in disk::list(&dir, &t, &id)? {
                match kind {
                    EntryKind::Folder => println!("{:>12}  {name}/", "<folder>"),
                    EntryKind::File => {
                        let size = plain_len(fs::metadata(disk::storage(&dir, &t, &id).join(enc))?.len())?;
                        println!("{size:>12}  {name}");
                    }
                }
            }
        }
        "get" => {
            let mut parts = Tree::split(arg(2)?);
            let name = parts.pop().ok_or_else(usage)?;
            let id = disk::resolve_dir(&dir, &t, &parts)?;
            let enc = t.names().encrypt(&id, name)?;
            let input = BufReader::new(File::open(disk::storage(&dir, &t, &id).join(enc))?);
            decrypt_stream(t.content_key(), input, BufWriter::new(File::create(arg(3)?)?))?;
            println!("wrote {}", arg(3)?);
        }
        "nuke" => {
            let mut parts = Tree::split(arg(2)?);
            let name = parts.pop().ok_or_else(usage)?;
            let id = disk::resolve_dir(&dir, &t, &parts)?;
            folderbunker_core::nuke::nuke_entry(&dir, &t, &id, name)?;
            println!("nuked {name}");
        }
        "nuke-vault" => {
            folderbunker_core::nuke::nuke_vault(&dir)?;
            println!("nuked the vault at {}", dir.display());
        }
        "usage" => {
            let total = usage_total(&dir, &t, &ROOT_DIR_ID)?;
            println!("{total} bytes ({:.2} GB)", total as f64 / 1e9);
        }
        _ => return Err(usage()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
