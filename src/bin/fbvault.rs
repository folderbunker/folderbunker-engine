//! fbvault: a small command-line tool to try the FolderBunker engine
//! from a terminal on any platform.
//!
//!   fbvault create <vault-dir>
//!   fbvault mkdir  <vault-dir> <folder/path>
//!   fbvault put    <vault-dir> <folder/path or /> <file>...
//!   fbvault ls     <vault-dir> [folder/path]
//!   fbvault get    <vault-dir> <path/to/file> <out-file>
//!   fbvault usage  <vault-dir>                   (total plain size of all files)
//!   fbvault check  <vault-dir>                   (format 2: whole-vault integrity report)
//!   fbvault accept <vault-dir>                   (format 2: re-sign the vault as it is now)
//!   fbvault upgrade <vault-dir>                  (format 1 -> 2, no file is re-encrypted)
//!   fbvault downgrade <vault-dir>                (format 2 -> 1)
//!   fbvault rekey  <vault-dir>                   (new master key; FB_NEW_PASSWORD optional)
//!   fbvault rekey-resume <vault-dir>             (finish an interrupted re-key)
//!   fbvault rekey-cancel <vault-dir>             (roll back an interrupted re-key)
//!   fbvault bunker-pack   <out.bunker> <file or folder>...   (one encrypted .bunker file)
//!   fbvault bunker-ls     <in.bunker>
//!   fbvault bunker-unpack <in.bunker> <out-dir>
//!
//! .bunker files: FB_PASSWORD sets the password (or it is asked for). FB_BUNKER_TO=<file>
//! adds a FolderBunker ID (public ID JSON: {"x25519":..,"mlkem1024":..}) that can open it;
//! with FB_BUNKER_TO and no FB_PASSWORD, the file has no password. FB_ID_SEED=<base64 seed>
//! opens a .bunker with that identity instead of a password.
//!
//! The password is read from the FB_PASSWORD environment variable,
//! or typed when asked (not shown on screen; asked twice when creating a vault).
//! New passwords need at least 10 characters. To open a vault with its recovery key instead (a forgotten password),
//! set FB_RECOVERY_KEY; every command that reads the vault then uses it.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use folderbunker_core::bunker;
use folderbunker_core::file::plain_len;
use folderbunker_core::store;
use folderbunker_core::tree::{disk, DirId, EntryKind, Tree, ROOT_DIR_ID};
use folderbunker_core::vault::{check_new_password, KdfCost, Vault, CONFIG_FILE};
use folderbunker_core::{Error, Result};

/// Ask for a password. Typed at a terminal, it is not shown (echo off). Piped in (not a
/// terminal), one line is read from standard input.
fn ask(prompt: &str) -> String {
    use std::io::IsTerminal;
    if io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).unwrap_or_default();
    }
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let mut s = String::new();
    io::stdin().read_line(&mut s).ok();
    s.trim_end_matches(['\r', '\n']).to_string()
}

fn password() -> String {
    if let Ok(p) = std::env::var("FB_PASSWORD") {
        return p;
    }
    ask("Password: ")
}

/// A new password: typed twice at a terminal, so a typo can't lock the owner out.
fn new_password() -> Result<String> {
    if let Ok(p) = std::env::var("FB_PASSWORD") {
        return Ok(p);
    }
    let first = ask("New password (at least 10 characters): ");
    use std::io::IsTerminal;
    if io::stdin().is_terminal() && ask("Type it again: ") != first {
        return Err(Error::Invalid("the two passwords are not the same".into()));
    }
    Ok(first)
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
    if let Ok(k) = std::env::var("FB_RECOVERY_KEY") {
        return Vault::unlock_with_recovery_key(store::load_config(dir)?, &k);
    }
    Vault::unlock_with_password(store::load_config(dir)?, &password())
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
    let usage = || Error::Invalid("usage: fbvault create|mkdir|put|ls|get|usage|check|accept|upgrade|downgrade|rekey|rekey-resume|rekey-cancel|nuke|nuke-vault <vault-dir> ...".into());
    let cmd = args.first().ok_or_else(usage)?;
    let dir = PathBuf::from(args.get(1).ok_or_else(usage)?);
    if cmd == "create" {
        if dir.join(CONFIG_FILE).exists() {
            return Err(Error::Invalid("a vault already exists here".into()));
        }
        let c = store::create(&dir, &new_password()?, cost())?;
        println!("Vault created (format {}).", c.vault.format());
        println!("Recovery key (write it down, it is shown only once):");
        println!("  {}", c.recovery_key.as_str());
        return Ok(());
    }
    if cmd == "rekey-cancel" {
        store::rekey_cancel(&dir)?;
        println!("re-key cancelled; the vault is as it was before");
        return Ok(());
    }
    if cmd == "rekey-resume" {
        let new = store::rekey_unlock(&dir, Some(&password()), None)?;
        let v = store::rekey_resume(&dir, new, None, &mut |p| eprint!("\r{}/{} files", p.done, p.total))?;
        eprintln!();
        println!("re-key finished (key epoch {})", v.config.key_epoch);
        return Ok(());
    }
    if let Some(r) = bunker_cmd(cmd, &dir, &args[2..]) {
        return r;
    }
    let mut v = unlock(&dir)?;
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
                disk::write_file(&dir, &t, &target, name, BufReader::new(File::open(p)?), true)?;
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
            let out = PathBuf::from(arg(3)?);
            let r = File::create(&out).map_err(Error::from).and_then(|f| {
                let mut w = BufWriter::new(f);
                disk::read_file(&dir, &t, &id, name, &mut w)?;
                w.flush()?;
                Ok(())
            });
            if let Err(e) = r {
                // Don't leave the part read before the damage was found.
                let _ = fs::remove_file(&out);
                return Err(e);
            }
            println!("wrote {}", out.display());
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
        "check" => {
            let c = store::check(&dir, &mut v, None)?;
            if v.format() < 2 {
                println!("format 1: no whole-vault integrity data (run `fbvault upgrade`)");
            } else if c.is_clean() {
                println!("ok: format 2, change counter {}", c.report.counter);
            } else {
                for i in &c.report.issues {
                    println!("{:?}: /{}", i.kind, i.path);
                }
                return Err(Error::Integrity(format!("{} issue(s)", c.report.issues.len())));
            }
        }
        "accept" => {
            let c = store::accept_changes(&dir, &v, None)?;
            println!("re-signed; change counter {}", c.report.counter);
        }
        "upgrade" => {
            store::upgrade(&dir, &mut v, None)?;
            println!("upgraded to format 2 (old config kept as {CONFIG_FILE}.v1)");
        }
        "downgrade" => {
            store::downgrade(&dir, &mut v, None)?;
            println!("back to format 1");
        }
        "rekey" => {
            let pw = password();
            let new_pw = std::env::var("FB_NEW_PASSWORD").ok();
            let (new, rk) = v.rekeyed(&pw, new_pw.as_deref(), cost(), true)?;
            if let Some(rk) = &rk {
                println!("New recovery key (write it down, it is shown only once):");
                println!("  {}", rk.as_str());
            }
            let v2 = store::rekey(&dir, &mut v, new, None, &mut |p| eprint!("\r{}/{} files", p.done, p.total))?;
            eprintln!();
            println!("re-keyed (key epoch {})", v2.config.key_epoch);
        }
        "usage" => {
            let total = usage_total(&dir, &t, &ROOT_DIR_ID)?;
            println!("{total} bytes ({:.2} GB)", total as f64 / 1e9);
        }
        _ => return Err(usage()),
    }
    Ok(())
}

fn bunker_cmd(cmd: &str, path: &Path, rest: &[String]) -> Option<Result<()>> {
    match cmd {
        "bunker-pack" => Some(bunker_pack(path, rest)),
        "bunker-ls" => Some(bunker_open(path).map(|b| {
            for e in b.entries() {
                if e.dir {
                    println!("{}/", e.path);
                } else {
                    println!("{}  ({} bytes{})", e.path, e.size, if e.comp == "deflate" { ", compressed" } else { "" });
                }
            }
        })),
        "bunker-unpack" => Some(bunker_unpack(path, rest)),
        _ => None,
    }
}

fn bunker_pack(out: &Path, inputs: &[String]) -> Result<()> {
    if inputs.is_empty() || out.exists() {
        return Err(Error::Invalid("usage: fbvault bunker-pack <new.bunker> <file or folder>...".into()));
    }
    let mut recipients = vec![];
    if let Ok(f) = std::env::var("FB_BUNKER_TO") {
        recipients.push(serde_json::from_slice(&fs::read(f)?)?);
    }
    let pw = if recipients.is_empty() || std::env::var("FB_PASSWORD").is_ok() { Some(new_password()?) } else { None };
    if let Some(pw) = &pw {
        check_new_password(pw)?;
    }
    let opts = bunker::PackOptions { password: pw, cost: cost(), recipients, compress: true, password_key: None };
    let mut w = bunker::BunkerWriter::new(BufWriter::new(File::create_new(out)?), &opts)?;
    fn add(w: &mut bunker::BunkerWriter<BufWriter<File>>, src: &Path, name: &str) -> Result<()> {
        let mtime = fs::metadata(src)?
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        if src.is_dir() {
            let mut kids: Vec<_> = fs::read_dir(src)?.collect::<std::io::Result<_>>()?;
            kids.sort_by_key(|e| e.file_name());
            if kids.is_empty() {
                w.add_dir(name, mtime)?;
            }
            for k in kids {
                let n = k.file_name().to_string_lossy().into_owned();
                add(w, &k.path(), &format!("{name}/{n}"))?;
            }
            Ok(())
        } else {
            w.add_file(name, mtime, BufReader::new(File::open(src)?))
        }
    }
    for i in inputs {
        let p = Path::new(i);
        let name = p.file_name().ok_or_else(|| Error::Invalid(format!("bad input {i}")))?.to_string_lossy().into_owned();
        add(&mut w, p, &name)?;
    }
    w.finish()?.flush()?;
    println!("wrote {}", out.display());
    Ok(())
}

fn bunker_open(path: &Path) -> Result<bunker::Bunker<BufReader<File>>> {
    let locked = bunker::LockedBunker::open(BufReader::new(File::open(path)?))?;
    if let Ok(seed) = std::env::var("FB_ID_SEED") {
        let seed = base64::engine::general_purpose::STANDARD
            .decode(seed.trim())
            .map_err(|_| Error::Invalid("FB_ID_SEED is not base64".into()))?;
        let seed: [u8; 32] = seed.try_into().map_err(|_| Error::Invalid("FB_ID_SEED must be 32 bytes".into()))?;
        return locked.unlock_identity(&folderbunker_core::hybrid::Identity::from_seed(seed));
    }
    locked.unlock_password(&password())
}

fn bunker_unpack(path: &Path, rest: &[String]) -> Result<()> {
    let out = PathBuf::from(rest.first().ok_or_else(|| Error::Invalid("usage: fbvault bunker-unpack <in.bunker> <out-dir>".into()))?);
    let mut b = bunker_open(path)?;
    for i in 0..b.entries().len() {
        let e = b.entries()[i].clone();
        // check_path already refused "..", absolute paths and backslashes.
        let dest = out.join(&e.path);
        if e.dir {
            fs::create_dir_all(&dest)?;
            continue;
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if dest.exists() {
            return Err(Error::Invalid(format!("{} already exists", dest.display())));
        }
        // A random name that must not exist yet, so nothing already there (or inside the .bunker) is lost.
        let random: String = bunker::random_bytes16().iter().map(|b| format!("{b:02x}")).collect();
        let tmp = dest.with_file_name(format!(".{random}.fb-partial"));
        let r = b.extract(i, BufWriter::new(File::create_new(&tmp)?));
        if let Err(err) = r {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, &dest)?;
        println!("{}", e.path);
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
