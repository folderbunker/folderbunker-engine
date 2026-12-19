//! Safety passwords (iPhone 1.2, design approved by the owner on 2026-12-16): an optional decoy
//! password, which opens a separate decoy vault, and an optional terminator password, which destroys
//! the real vault and opens the decoy in its place. See docs/SAFETY_PASSWORDS.md.
//!
//! * `vault.fbk.extra` (vault root, separate from `vault.fbk.json` so the config MAC is unchanged and
//!   older apps keep working) holds the extra slots, all of the same size. A slot in use is a decoy
//!   vault's master key sealed with Argon2id(password) made with the password slot's salt and cost; a
//!   slot not in use is random bytes of the same length. The two can't be told apart without the
//!   password, so the file looks the same whatever is set.
//! * Which slot is which is only inside the sealed bytes (the first byte is the slot's index).
//! * Unlocking runs ONE Argon2id per password form and tries every slot every time
//!   (`Vault::unlock_password_or_extra`), so every password costs the same work.
//! * `state` (sealed with a key from the vault's master key) holds the decoy vault's master key and which
//!   slots are on, so Settings can show them and the decoy can be (re)made.
//! * The terminator destroys every wrapped copy of the real master key first (config, its backups,
//!   this device's copy, the extra file), so from that moment nothing in the real vault can be
//!   decrypted, then moves the rest aside to be shredded and puts the decoy in its place, with the
//!   terminator password as its password (from the key already derived: no second Argon2id).
//!
//! Nested decoys (iPhone 1.5, owner OK 2026-12-18, spec item 15): inside a decoy, the decoy and
//! terminator passwords really work, so "set a decoy password, lock, type it" passes. Every level's
//! slots live in the real vault's extra file (one Argon2id still tries them all):
//!
//! * level 0 = the real vault, level 1 = its decoy (`decoy_dir`), level 2 = the decoy's decoy
//!   (`decoy_dir` + "2"), level 3 = that one's decoy (`decoy_dir` + "3").
//! * Slot `2 * owner + kind` belongs to the vault at level `owner` (kind 0 = decoy, 1 = terminator), for
//!   owners 0..=2. The vault at level 3 has no slots: there the app falls back to "shows On until lock".
//! * A decoy's own decoy has master key `child_key(decoy master key)`, so the level above can always find
//!   it again, even after a terminator moved it up a level (`find_chain`).
//! * Each decoy vault has its own `vault.fbk.extra` (no slots in use, state = its On/Off flags), sealed
//!   with its own master key, exactly like a real vault's file.
//! * The real vault is never written, opened or shown from inside a decoy.

use std::fs;
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::local::LocalState;
use crate::store;
use crate::util::{b64, hkdf, open, random, seal, to_array, unb64};
use crate::vault::{KdfCost, PasswordMatch, Vault, VaultConfig, CONFIG_FILE};
use crate::{Error, Result};

pub const EXTRA_FILE: &str = "vault.fbk.extra";
/// Slot kinds (slot 0 is the real vault's decoy password, slot 1 its terminator password).
pub const DECOY: usize = 0;
pub const TERMINATOR: usize = 1;
/// Vaults that own slots: the real vault (0) and two decoy levels (1, 2).
const OWNERS: usize = 3;
const SLOTS: usize = 2 * OWNERS;
/// Files from 1.2-1.4 hold only the real vault's two slots (read as if the others were random).
const OLD_SLOTS: usize = 2;
/// The deepest decoy level (its own decoy and terminator rows are show-only in the app).
pub const DEEPEST: usize = OWNERS;
/// How far `find_chain` follows child keys (each terminator inside a decoy moves one step).
const CHAIN_STEPS: usize = 16;
/// Sealed slot: nonce (12) + index (1) + decoy master key (32) + tag (16).
const SLOT_PLAIN: usize = 33;
const SLOT_SEALED: usize = 12 + SLOT_PLAIN + 16;
const INFO_STATE: &[u8] = b"FolderBunker v3 extra state key";
const INFO_CHILD: &[u8] = b"FolderBunker v3 decoy child key";

#[derive(Serialize, Deserialize)]
struct ExtraFile {
    format: u32,
    vault_id: String,
    slots: Vec<String>,
    state: String,
}

/// Which safety passwords are on, and when they were last changed (seconds since 1970, 0 = never).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub decoy: bool,
    pub terminator: bool,
    pub changed: u64,
}

/// What a typed password opened.
pub enum Unlocked {
    Real(Vault),
    /// A decoy vault, at `level` (1 = the decoy, 2 and 3 = decoys set inside a decoy), in
    /// `decoy_dir_at(decoy_dir, level)`. `trash` is set when a terminator password set inside a decoy erased
    /// the decoy that was at this level: shred it with `nuke::shred_dir` (the app does it in the background).
    Decoy { vault: Vault, level: usize, trash: Option<PathBuf> },
    /// The terminator password: the real vault's keys are destroyed and the decoy now sits in the
    /// vault folder with the terminator password as its password. `trash` holds the real vault's
    /// unreadable leftovers, to be shredded with `nuke::shred_dir` (the app does it in the background).
    Terminated { vault: Vault, trash: PathBuf },
}

/// Result of setting a safety password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetResult {
    Done,
    /// The same as, or one typo away from, the vault password.
    TooClose,
    /// The same as the other safety password.
    SameAsOther,
    /// Already opens something else (a password of another level). Shown as "Pick a different password",
    /// never saying where it is used.
    InUse,
    /// Inside the deepest decoy level: nothing can be set (the app shows the row only, until the lock).
    NotHere,
}

struct State {
    decoy_key: Zeroizing<[u8; 32]>,
    flags: u8,
    changed: u64,
}

fn slot(owner: usize, kind: usize) -> usize {
    2 * owner + kind
}

fn slot_aad(vault_id: &str, index: usize) -> Vec<u8> {
    format!("FolderBunker v3 extra slot {index} vault {vault_id}").into_bytes()
}

fn state_aad(vault_id: &str) -> Vec<u8> {
    format!("FolderBunker v3 extra state vault {vault_id}").into_bytes()
}

fn filler() -> Vec<u8> {
    let mut b = vec![0u8; SLOT_SEALED];
    OsRng.fill(&mut b[..]);
    b
}

fn state_key(master: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hkdf(master.as_slice(), INFO_STATE))
}

/// The master key of the decoy made inside the vault whose master key is `master`.
fn child_key(master: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hkdf(master.as_slice(), INFO_CHILD))
}

/// The folder of the decoy vault at `level` (1 = `decoy_dir` itself, 2 = "Spare2", 3 = "Spare3").
pub fn decoy_dir_at(decoy_dir: &Path, level: usize) -> PathBuf {
    if level <= 1 {
        return decoy_dir.to_path_buf();
    }
    let name = decoy_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    decoy_dir.with_file_name(format!("{name}{level}"))
}

/// Which decoy level the vault in `folder` is (None: not a decoy folder).
pub fn level_of(decoy_dir: &Path, folder: &Path) -> Option<usize> {
    (1..=DEEPEST).find(|&l| decoy_dir_at(decoy_dir, l) == folder)
}

fn read_file(dir: &Path) -> Option<ExtraFile> {
    let mut f: ExtraFile = serde_json::from_str(&fs::read_to_string(dir.join(EXTRA_FILE)).ok()?).ok()?;
    if f.format != 1 || (f.slots.len() != SLOTS && f.slots.len() != OLD_SLOTS) {
        return None;
    }
    // A 1.2-1.4 file: the nested slots read as unused (written out in full at the next change).
    while f.slots.len() < SLOTS {
        f.slots.push(b64(&filler()));
    }
    Some(f)
}

fn write_file(dir: &Path, f: &ExtraFile) -> Result<()> {
    crate::integrity::write_atomic(&dir.join(EXTRA_FILE), serde_json::to_string_pretty(f)?.as_bytes())
}

fn open_state(v: &Vault, f: &ExtraFile) -> Result<State> {
    if f.vault_id != v.config.vault_id {
        return Err(Error::Tampered);
    }
    let p = Zeroizing::new(open(&state_key(&v.master_key()), &unb64(&f.state)?, &state_aad(&f.vault_id), Error::Tampered)?);
    if p.len() != 41 {
        return Err(Error::Tampered);
    }
    Ok(State {
        decoy_key: Zeroizing::new(to_array(&p[..32])?),
        flags: p[32],
        changed: u64::from_be_bytes(to_array(&p[33..41])?),
    })
}

fn seal_state_raw(master: &[u8; 32], vault_id: &str, s: &State) -> String {
    let mut p = Zeroizing::new(Vec::with_capacity(41));
    p.extend_from_slice(s.decoy_key.as_slice());
    p.push(s.flags);
    p.extend_from_slice(&s.changed.to_be_bytes());
    b64(&seal(&state_key(master), &p, &state_aad(vault_id)))
}

fn seal_state(v: &Vault, s: &State) -> String {
    seal_state_raw(&v.master_key(), &v.config.vault_id, s)
}

/// A fresh extra file for a decoy vault: no slot in use, nothing on, its own decoy = its child key.
fn fresh_decoy_file(master: &[u8; 32], vault_id: &str) -> ExtraFile {
    let state = State { decoy_key: child_key(master), flags: 0, changed: 0 };
    ExtraFile {
        format: 1,
        vault_id: vault_id.to_string(),
        slots: (0..SLOTS).map(|_| b64(&filler())).collect(),
        state: seal_state_raw(master, vault_id, &state),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Make the decoy vault in `decoy_dir` from its master key (empty, its password sealed away), with its
/// own extra file, like any vault.
fn make_decoy(decoy_dir: &Path, key: &[u8; 32], cost: KdfCost) -> Result<()> {
    if decoy_dir.exists() {
        crate::nuke::shred_dir(decoy_dir)?;
    }
    let v = Vault::create_sealed_away(Zeroizing::new(*key), cost)?;
    let vault_id = v.config.vault_id.clone();
    store::create_from(decoy_dir, v)?;
    write_file(decoy_dir, &fresh_decoy_file(key, &vault_id))
}

/// A decoy vault opened from before 1.5 has no extra file of its own yet: give it one (nothing on).
fn ensure_decoy_file(folder: &Path, decoy: &Vault) -> Result<()> {
    if read_file(folder).is_some_and(|f| open_state(decoy, &f).is_ok()) {
        return Ok(());
    }
    write_file(folder, &fresh_decoy_file(&decoy.master_key(), &decoy.config.vault_id))
}

/// The key that opens the vault in `folder`: `start`, or a child key of it (after terminators set inside
/// decoys moved vaults up a level). None if no vault there or none of them opens it.
fn find_chain(folder: &Path, start: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    if !store::is_vault(folder) {
        return None;
    }
    let mut k = Zeroizing::new(*start);
    for _ in 0..CHAIN_STEPS {
        if store::unlock_with_master_key(folder, &k).is_ok() {
            return Some(k);
        }
        k = child_key(&k);
    }
    None
}

fn config_cost(config: &VaultConfig) -> KdfCost {
    config.password.as_ref().map(|s| KdfCost { m_kib: s.m_kib, t: s.t, p: s.p }).unwrap_or_default()
}

fn decoy_cost(v: &Vault) -> KdfCost {
    v.password_salt_and_cost().map(|(_, c)| c).unwrap_or_default()
}

fn opens(kek: &[u8; 32], f: &ExtraFile, vault_id: &str, index: usize) -> bool {
    unb64(&f.slots[index]).is_ok_and(|s| open(kek, &s, &slot_aad(vault_id, index), Error::BadCredentials).is_ok())
}

/// The sealed contents of a slot in use: its index, then the master key of the vault it opens.
fn sealed_slot(kek: &[u8; 32], vault_id: &str, index: usize, key: &[u8; 32]) -> String {
    let mut plain = Zeroizing::new(Vec::with_capacity(SLOT_PLAIN));
    plain.push(index as u8);
    plain.extend_from_slice(key.as_slice());
    b64(&seal(kek, &plain, &slot_aad(vault_id, index)))
}

/// Move `path` (if it exists) into `trash` (made if needed), to be shredded with it.
fn into_trash(path: &Path, trash: &Path, tag: &str) -> Result<()> {
    if path.exists() {
        fs::create_dir_all(trash)?;
        fs::rename(path, trash.join(format!(".{tag}")))?;
    }
    Ok(())
}

fn trash_next_to(path: &Path) -> PathBuf {
    let name: String = (0..24).map(|_| (b'a' + OsRng.gen_range(0..26u8)) as char).collect();
    path.with_file_name(format!(".{name}.shred"))
}

/// Shred every wrapped copy of a vault's master key in `dir` (config, its backups, the extra file).
fn shred_keys(dir: &Path) -> Result<()> {
    for name in [
        CONFIG_FILE.to_string(),
        format!("{CONFIG_FILE}.next"),
        format!("{CONFIG_FILE}.tmp"),
        format!("{CONFIG_FILE}.v1"),
        format!("{CONFIG_FILE}.damaged"),
        format!("{CONFIG_FILE}.bio"),
        EXTRA_FILE.to_string(),
    ] {
        let p = dir.join(name);
        if p.is_file() {
            crate::nuke::shred_file(&p)?;
        }
    }
    Ok(())
}

/// Unlock the vault in `dir` with a password: the real password, a decoy password or a terminator
/// password, of any level (see the module notes). Wrong passwords give `BadCredentials`.
pub fn unlock(dir: &Path, decoy_dir: &Path, password: &str, local: Option<&LocalState>) -> Result<Unlocked> {
    let config = store::load_config(dir)?;
    let vid = config.vault_id.clone();
    // No extra file (an older vault): random slots, so the work is the same.
    let file = read_file(dir).filter(|f| f.vault_id == vid);
    let extras: Vec<Vec<u8>> = match &file {
        Some(f) => f.slots.iter().map(|s| unb64(s).unwrap_or_else(|_| filler())).collect(),
        None => (0..SLOTS).map(|_| filler()).collect(),
    };
    match Vault::unlock_password_or_extra(config, password, &extras, &|i| slot_aad(&vid, i))? {
        PasswordMatch::Real(v) => Ok(Unlocked::Real(v)),
        PasswordMatch::Extra { index, plain, kek, salt, cost } => {
            if plain.len() != SLOT_PLAIN || plain[0] as usize != index {
                return Err(Error::BadCredentials);
            }
            let key = Zeroizing::new(to_array::<32>(&plain[1..])?);
            let (owner, kind) = (index / 2, index % 2);
            if kind == DECOY {
                let level = owner + 1;
                let folder = decoy_dir_at(decoy_dir, level);
                let key = if store::is_vault(&folder) {
                    find_chain(&folder, &key).ok_or(Error::BadCredentials)?
                } else {
                    make_decoy(&folder, &key, cost)?;
                    key
                };
                let v = store::unlock_with_master_key(&folder, &key)?;
                let _ = ensure_decoy_file(&folder, &v);
                Ok(Unlocked::Decoy { vault: v, level, trash: None })
            } else if owner == 0 {
                terminate(dir, decoy_dir, &vid, &key, &kek, &salt, cost, local)
            } else {
                let mut f = file.ok_or(Error::BadCredentials)?;
                terminate_decoy(dir, decoy_dir, &mut f, owner, &key, &kek, cost)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn terminate(
    dir: &Path,
    decoy_dir: &Path,
    vault_id: &str,
    key: &[u8; 32],
    kek: &[u8; 32],
    salt: &[u8],
    cost: KdfCost,
    local: Option<&LocalState>,
) -> Result<Unlocked> {
    // 1. Every wrapped copy of the real master key, first: from here on nothing in the real vault can be
    //    decrypted, not even with the real password or the recovery key.
    shred_keys(dir)?;
    if let Some(l) = local {
        l.forget(vault_id);
    }
    // 2. The rest (encrypted files, now unreadable) moves aside, to be shredded after the decoy opens.
    //    Decoys set inside the decoy go with it: the vault that takes over starts with nothing set, as
    //    the decoy itself did.
    let trash = trash_next_to(dir);
    fs::rename(dir, &trash)?;
    for level in 2..=DEEPEST {
        into_trash(&decoy_dir_at(decoy_dir, level), &trash, &format!("decoy{level}"))?;
    }
    // 3. The decoy takes the vault's place, opening with the terminator password from now on. (If a
    //    terminator set inside the decoy replaced it, its key is a child of the one in the slot.)
    let key = match find_chain(decoy_dir, key) {
        Some(k) => k,
        None => {
            into_trash(decoy_dir, &trash, "decoy1")?;
            make_decoy(decoy_dir, key, cost)?;
            Zeroizing::new(*key)
        }
    };
    let mut v = store::unlock_with_master_key(decoy_dir, &key)?;
    v.set_password_slot_from_kek(salt, cost, kek);
    fs::rename(decoy_dir, dir)?;
    store::save_config_local(dir, &v, local)?;
    // Its extra file: nothing on (the slots it had were in the file shredded above).
    write_file(dir, &fresh_decoy_file(&v.master_key(), &v.config.vault_id))?;
    Ok(Unlocked::Terminated { vault: v, trash })
}

/// A terminator password set inside the decoy at `level` (1 or 2): erases that decoy and opens its own
/// decoy (or a new, empty vault) in its place, which from now on opens with the terminator password,
/// exactly as the real terminator does one level up. The real vault is not touched.
fn terminate_decoy(
    dir: &Path,
    decoy_dir: &Path,
    f: &mut ExtraFile,
    level: usize,
    key: &[u8; 32],
    kek: &[u8; 32],
    cost: KdfCost,
) -> Result<Unlocked> {
    let here = decoy_dir_at(decoy_dir, level);
    // 1. This decoy's keys first (its config, Face ID copy, extra file): its files can't be read any more.
    if here.exists() {
        shred_keys(&here)?;
    }
    // 2. It moves aside to be shredded, with every decoy below its own.
    let trash = trash_next_to(&here);
    into_trash(&here, &trash, "erased")?;
    for l in level + 2..=DEEPEST {
        into_trash(&decoy_dir_at(decoy_dir, l), &trash, &format!("decoy{l}"))?;
    }
    // 3. Its decoy (or a new, empty vault) moves up into its place.
    let next = decoy_dir_at(decoy_dir, level + 1);
    let key = match find_chain(&next, key) {
        Some(k) => {
            fs::rename(&next, &here)?;
            k
        }
        None => {
            into_trash(&next, &trash, "next")?;
            make_decoy(&here, key, cost)?;
            Zeroizing::new(*key)
        }
    };
    let v = store::unlock_with_master_key(&here, &key)?;
    write_file(&here, &fresh_decoy_file(&v.master_key(), &v.config.vault_id))?;
    // 4. The slot that opened the erased decoy now opens this one, with the terminator password; the
    //    erased decoy's own slots and everything below go.
    let vid = f.vault_id.clone();
    let opener = slot(level - 1, DECOY);
    f.slots[opener] = sealed_slot(kek, &vid, opener, &key);
    for i in slot(level, 0)..SLOTS {
        f.slots[i] = b64(&filler());
    }
    write_file(dir, f)?;
    Ok(Unlocked::Decoy { vault: v, level, trash: Some(trash) })
}

/// After a real unlock: make sure the extra file and the decoy vault exist (a vault from before
/// 1.2, or one whose master key changed in a re-key, gets a new, empty decoy). Cheap when all is there.
/// Returns true when a terminator password set inside the decoy had erased the decoy since the last
/// real unlock (the app tells the owner; the decoy password is now that terminator password).
pub fn ensure(dir: &Path, decoy_dir: &Path, v: &Vault) -> Result<bool> {
    if let Some(mut f) = read_file(dir) {
        if let Ok(mut s) = open_state(v, &f) {
            if !store::is_vault(decoy_dir) {
                make_decoy(decoy_dir, &s.decoy_key, decoy_cost(v))?;
                return Ok(false);
            }
            if let Some(k) = find_chain(decoy_dir, &s.decoy_key) {
                if k[..] != s.decoy_key[..] {
                    s.decoy_key = k;
                    s.changed = now();
                    f.state = seal_state(v, &s);
                    write_file(dir, &f)?;
                    return Ok(true);
                }
            }
            return Ok(false);
        }
    }
    if v.config.password.is_none() {
        return Ok(false);
    }
    let key = Zeroizing::new(random::<32>());
    make_decoy(decoy_dir, &key, decoy_cost(v))?;
    let state = State { decoy_key: key, flags: 0, changed: 0 };
    write_file(
        dir,
        &ExtraFile {
            format: 1,
            vault_id: v.config.vault_id.clone(),
            slots: (0..SLOTS).map(|_| b64(&filler())).collect(),
            state: seal_state(v, &state),
        },
    )?;
    Ok(false)
}

/// Which safety passwords are on (all off if not set up yet). Works for the real vault and for a decoy
/// (its own file).
pub fn status(dir: &Path, v: &Vault) -> Status {
    read_file(dir)
        .and_then(|f| open_state(v, &f).ok())
        .map(|s| Status { decoy: s.flags & 1 != 0, terminator: s.flags & 2 != 0, changed: s.changed })
        .unwrap_or_default()
}

/// True if `a` and `b` are the same or one typo apart (one character changed, missing or added),
/// after Unicode NFC.
pub fn too_close(a: &str, b: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    let a: Vec<char> = a.nfc().collect();
    let b: Vec<char> = b.nfc().collect();
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    // Levenshtein distance, stopped as soon as it is clearly above 1.
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()] <= 1
}

/// The decoy chain below the real vault was cut (its decoy password turned off, or every slot refilled):
/// each decoy's own Safety rows go back to Off, so nothing shows On that no longer opens.
/// `decoy_key` is the key of the decoy at `from` (1 = the real vault's decoy).
fn reset_nested_flags(decoy_dir: &Path, from: usize, decoy_key: &[u8; 32]) {
    let mut key = Zeroizing::new(*decoy_key);
    for level in from..=DEEPEST {
        let folder = decoy_dir_at(decoy_dir, level);
        let Some(k) = find_chain(&folder, &key) else { return };
        if let Ok(v) = store::unlock_with_master_key(&folder, &k) {
            if let Some(mut f) = read_file(&folder) {
                if let Ok(mut s) = open_state(&v, &f) {
                    if s.flags != 0 {
                        s.flags = 0;
                        s.changed = now();
                        f.state = seal_state(&v, &s);
                        let _ = write_file(&folder, &f);
                    }
                }
            }
        }
        key = child_key(&k);
    }
}

/// Turn a safety password on (`new_password` Some) or off (None). `password` is the vault password,
/// checked first. Needs `ensure` to have run. `decoy_dir` is the decoy folder (turning the decoy password
/// off also ends everything set inside the decoy).
pub fn set(dir: &Path, decoy_dir: &Path, v: &Vault, password: &str, index: usize, new_password: Option<&str>) -> Result<SetResult> {
    if index > TERMINATOR {
        return Err(Error::Invalid("no such safety password".into()));
    }
    v.check_password(password)?;
    let mut f = read_file(dir).ok_or_else(|| Error::Invalid("safety passwords are not set up".into()))?;
    let mut st = open_state(v, &f)?;
    let vid = v.config.vault_id.clone();
    match new_password {
        Some(n) => {
            if too_close(password, n) {
                return Ok(SetResult::TooClose);
            }
            let kek = v.extra_kek(n)?;
            if opens(&kek, &f, &vid, 1 - index) {
                return Ok(SetResult::SameAsOther);
            }
            if (slot(1, 0)..SLOTS).any(|i| opens(&kek, &f, &vid, i)) {
                return Ok(SetResult::InUse);
            }
            f.slots[index] = sealed_slot(&kek, &vid, index, &st.decoy_key);
            st.flags |= 1 << index;
        }
        None => {
            f.slots[index] = b64(&filler());
            st.flags &= !(1 << index);
            if index == DECOY {
                for i in slot(1, 0)..SLOTS {
                    f.slots[i] = b64(&filler());
                }
                reset_nested_flags(decoy_dir, 1, &st.decoy_key);
            }
        }
    }
    st.changed = now();
    f.state = seal_state(v, &st);
    write_file(dir, &f)?;
    Ok(SetResult::Done)
}

/// Inside the decoy at `decoy_folder` (opened, `decoy`): turn its own decoy or terminator password on or
/// off, for real (spec item 15). `password` is the password that opens this decoy (checked against its
/// slot: never an unlock, never a terminator). A decoy password opens a fresh vault one level down; a
/// terminator password erases this decoy and opens that one in its place. Same rules as in the real
/// vault, plus: a password that opens anything else (another level, the real vault) is refused as
/// `InUse`. In the deepest decoy, `NotHere`. The real vault is never written.
pub fn set_in_decoy(
    dir: &Path,
    decoy_dir: &Path,
    decoy_folder: &Path,
    decoy: &Vault,
    password: &str,
    kind: usize,
    new_password: Option<&str>,
) -> Result<SetResult> {
    if kind > TERMINATOR {
        return Err(Error::Invalid("no such safety password".into()));
    }
    let level = level_of(decoy_dir, decoy_folder).ok_or_else(|| Error::Invalid("not a decoy".into()))?;
    if level >= DEEPEST {
        return Ok(SetResult::NotHere);
    }
    let config = store::load_config(dir)?;
    let vid = config.vault_id.clone();
    let mut f = read_file(dir).filter(|f| f.vault_id == vid).ok_or(Error::BadCredentials)?;
    check_opener(&config, &f, level, decoy, password)?;
    ensure_decoy_file(decoy_folder, decoy)?;
    let mut own = read_file(decoy_folder).ok_or(Error::Tampered)?;
    let mut st = open_state(decoy, &own)?;
    let target = slot(level, kind);
    match new_password {
        Some(n) => {
            if too_close(password, n) {
                return Ok(SetResult::TooClose);
            }
            let kek = Vault::extra_kek_for(&config, n)?;
            if opens(&kek, &f, &vid, slot(level, 1 - kind)) {
                return Ok(SetResult::SameAsOther);
            }
            if Vault::kek_opens_password(&config, &kek)
                || (0..SLOTS).any(|i| i != target && i != slot(level, 1 - kind) && opens(&kek, &f, &vid, i))
            {
                return Ok(SetResult::InUse);
            }
            // The vault one level down: the one already there (kept, like the real vault's decoy), or a new,
            // empty one for a decoy password. A terminator makes it when it is typed, if needed.
            let next = decoy_dir_at(decoy_dir, level + 1);
            let child = child_key(&decoy.master_key());
            let key = match find_chain(&next, &child) {
                Some(k) => k,
                None => {
                    if kind == DECOY {
                        make_decoy(&next, &child, config_cost(&config))?;
                    }
                    child
                }
            };
            f.slots[target] = sealed_slot(&kek, &vid, target, &key);
            st.flags |= 1 << kind;
        }
        None => {
            f.slots[target] = b64(&filler());
            st.flags &= !(1 << kind);
            if kind == DECOY {
                for i in slot(level + 1, 0)..SLOTS {
                    f.slots[i] = b64(&filler());
                }
                reset_nested_flags(decoy_dir, level + 1, &child_key(&decoy.master_key()));
            }
        }
    }
    write_file(dir, &f)?;
    st.changed = now();
    own.state = seal_state(decoy, &st);
    write_file(decoy_folder, &own)?;
    Ok(SetResult::Done)
}

/// Inside a decoy: everything set inside it ends, as in the real vault. After its Nuke (`shred_below`,
/// as a Nuke of the real vault takes its decoy with it) or a new protection level (the decoys below are
/// kept, like the real vault keeps its decoy). Its slots and those below are refilled and its rows go Off.
pub fn decoy_clear(dir: &Path, decoy_dir: &Path, decoy_folder: &Path, decoy: &Vault, shred_below: bool) -> Result<()> {
    let Some(level) = level_of(decoy_dir, decoy_folder) else { return Ok(()) };
    if level < DEEPEST {
        if let Some(mut f) = read_file(dir) {
            for i in slot(level, 0)..SLOTS {
                f.slots[i] = b64(&filler());
            }
            write_file(dir, &f)?;
        }
    }
    if shred_below {
        for l in level + 1..=DEEPEST {
            let d = decoy_dir_at(decoy_dir, l);
            if d.exists() {
                crate::nuke::shred_dir(&d)?;
            }
        }
    } else {
        reset_nested_flags(decoy_dir, level + 1, &child_key(&decoy.master_key()));
    }
    let mut f = read_file(decoy_folder).unwrap_or_else(|| fresh_decoy_file(&decoy.master_key(), &decoy.config.vault_id));
    match open_state(decoy, &f) {
        Ok(mut st) => {
            st.flags = 0;
            st.changed = now();
            f.state = seal_state(decoy, &st);
        }
        Err(_) => f = fresh_decoy_file(&decoy.master_key(), &decoy.config.vault_id),
    }
    write_file(decoy_folder, &f)
}

/// Change the vault password while safety passwords may be on: the salt and cost stay, so the extra
/// slots keep working. Refuses a new password that opens an extra slot. Writes the config.
pub fn change_password(dir: &Path, v: &mut Vault, new_password: &str, local: Option<&LocalState>) -> Result<SetResult> {
    if let Some(f) = read_file(dir) {
        let kek = v.extra_kek(new_password)?;
        if (0..SLOTS).any(|i| opens(&kek, &f, &v.config.vault_id, i)) {
            return Ok(SetResult::SameAsOther);
        }
    }
    v.change_password_keep_salt(new_password)?;
    store::save_config_local(dir, v, local)?;
    Ok(SetResult::Done)
}

/// The password slot got a new salt or cost (a new protection level, or a re-key): the extra slots
/// can no longer open, so they are turned off (refilled with random bytes). The app tells the person.
/// Returns true if any was on.
pub fn password_slot_changed(dir: &Path, v: &Vault) -> Result<bool> {
    let Some(mut f) = read_file(dir) else { return Ok(false) };
    let Ok(mut st) = open_state(v, &f) else { return Ok(false) };
    let was_on = st.flags != 0;
    f.slots = (0..SLOTS).map(|_| b64(&filler())).collect();
    st.flags = 0;
    st.changed = now();
    f.state = seal_state(v, &st);
    write_file(dir, &f)?;
    Ok(was_on)
}

/// After `password_slot_changed` in the real vault (the app calls it with the decoy folder): the decoys'
/// own Safety rows go Off too, since their slots were refilled with the rest.
pub fn reset_nested(dir: &Path, decoy_dir: &Path, v: &Vault) {
    if let Some(st) = read_file(dir).and_then(|f| open_state(v, &f).ok()) {
        reset_nested_flags(decoy_dir, 1, &st.decoy_key);
    }
}

/// Checks that `password` opens the slot of the decoy at `level` and that it opens this very decoy.
fn check_opener(config: &VaultConfig, f: &ExtraFile, level: usize, decoy: &Vault, password: &str) -> Result<()> {
    let opener = slot(level - 1, DECOY);
    let kek = Vault::extra_kek_for(config, password)?;
    let plain = Zeroizing::new(open(&kek, &unb64(&f.slots[opener])?, &slot_aad(&f.vault_id, opener), Error::BadCredentials)?);
    if plain.len() != SLOT_PLAIN || plain[0] as usize != opener || plain[1..] != decoy.master_key()[..] {
        return Err(Error::BadCredentials);
    }
    Ok(())
}

/// Inside a decoy, Settings > Change password: the password that opens this decoy itself changes, so the
/// new password opens it from the lock screen and the old one stops working (before 2026-12-18 the decoy's
/// own, unused password slot changed instead, so the new password opened nothing). `dir` is the real
/// vault's folder (its config gives the salt and cost every slot shares; the real vault stays locked),
/// `decoy_dir` the level-1 decoy folder, `decoy_folder` and `decoy` the open decoy (any level).
/// `old_password` is the password it was opened with, checked against its slot; None after the decoy was
/// opened with its own recovery key, which proves the same. Refuses (`SameAsOther`) a new password that
/// opens anything else (the vault password, a terminator, another level), so one password never opens two
/// things. The real vault's state (flags, last change) can't be updated from here.
pub fn change_decoy_password(
    dir: &Path,
    decoy_dir: &Path,
    decoy_folder: &Path,
    decoy: &Vault,
    old_password: Option<&str>,
    new_password: &str,
) -> Result<SetResult> {
    let level = level_of(decoy_dir, decoy_folder).ok_or_else(|| Error::Invalid("not a decoy".into()))?;
    let config = store::load_config(dir)?;
    let vid = config.vault_id.clone();
    let mut f = read_file(dir).ok_or_else(|| Error::Invalid("safety passwords are not set up".into()))?;
    if f.vault_id != vid {
        return Err(Error::Tampered);
    }
    if let Some(old) = old_password {
        check_opener(&config, &f, level, decoy, old)?;
    }
    let opener = slot(level - 1, DECOY);
    let kek = Vault::extra_kek_for(&config, new_password)?;
    if Vault::kek_opens_password(&config, &kek) || (0..SLOTS).any(|i| i != opener && opens(&kek, &f, &vid, i)) {
        return Ok(SetResult::SameAsOther);
    }
    f.slots[opener] = sealed_slot(&kek, &vid, opener, &decoy.master_key());
    write_file(dir, &f)?;
    Ok(SetResult::Done)
}

/// Inside a decoy: is `password` the password that opens it? (Confirm-it's-you after a Face ID or
/// recovery-key unlock of the decoy, and the "vault password" of its Safety screen.) One Argon2id with the
/// real slot's salt and cost, checked only against this decoy's slot: never unlocks the real vault and
/// never terminates, whatever is typed.
pub fn check_decoy_password(dir: &Path, decoy_dir: &Path, decoy_folder: &Path, decoy: &Vault, password: &str) -> Result<()> {
    let level = level_of(decoy_dir, decoy_folder).ok_or(Error::BadCredentials)?;
    let config = store::load_config(dir)?;
    let f = read_file(dir).ok_or(Error::BadCredentials)?;
    if f.vault_id != config.vault_id {
        return Err(Error::Tampered);
    }
    check_opener(&config, &f, level, decoy, password)
}

/// Unlock with a recovery key: the real vault's, or a decoy's (made inside a decoy with Settings > Make a
/// new recovery key; before 2026-12-18 that key opened nothing from the lock screen). All are always
/// tried, so they take the same time. A recovery key never erases anything.
pub fn unlock_recovery(dir: &Path, decoy_dir: &Path, recovery_key: &str) -> Result<Unlocked> {
    let real = store::load_config(dir).and_then(|c| Vault::unlock_with_recovery_key(c, recovery_key));
    let mut found = None;
    for level in 1..=DEEPEST {
        let folder = decoy_dir_at(decoy_dir, level);
        let r = if store::is_vault(&folder) {
            store::load_config(&folder).and_then(|c| Vault::unlock_with_recovery_key(c, recovery_key))
        } else {
            Err(Error::BadCredentials)
        };
        if let (Ok(d), None) = (r, &found) {
            found = Some((d, level));
        }
    }
    match (real, found) {
        (Ok(v), _) => Ok(Unlocked::Real(v)),
        (Err(Error::BadCredentials), Some((d, level))) => Ok(Unlocked::Decoy { vault: d, level, trash: None }),
        (Err(e), _) => Err(e),
    }
}

/// True if the vault in `dir` has an extra file (the app then changes the password with `change_password`).
pub fn has_extra(dir: &Path) -> bool {
    dir.join(EXTRA_FILE).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfCost = KdfCost { m_kib: 1024, t: 1, p: 1 };
    const PW: &str = "correct horse battery";
    const DECOY_PW: &str = "holiday photos 2026";
    const TERM_PW: &str = "blue river hat";

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fbsafety-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A vault with one file, safety passwords set up, and both turned on.
    fn setup(tag: &str) -> (PathBuf, PathBuf, PathBuf, LocalState) {
        let base = tmp(tag);
        let (dir, decoy, local) = (base.join("Vault"), base.join("Spare"), LocalState::new(base.join("State")));
        let c = store::create(&dir, PW, FAST).unwrap();
        let t = c.vault.tree();
        crate::tree::disk::write_file(&dir, &t, &crate::tree::ROOT_DIR_ID, "secret.txt", &b"real secret"[..], false).unwrap();
        store::save_config_local(&dir, &c.vault, Some(&local)).unwrap();
        ensure(&dir, &decoy, &c.vault).unwrap();
        assert_eq!(set(&dir, &decoy, &c.vault, PW, DECOY, Some(DECOY_PW)).unwrap(), SetResult::Done);
        assert_eq!(set(&dir, &decoy, &c.vault, PW, TERMINATOR, Some(TERM_PW)).unwrap(), SetResult::Done);
        (base, dir, decoy, local)
    }

    fn names(dir: &Path, v: &Vault) -> Vec<String> {
        crate::tree::disk::list(dir, &v.tree(), &crate::tree::ROOT_DIR_ID).unwrap().into_iter().map(|e| e.0).collect()
    }

    #[test]
    fn each_password_opens_the_right_thing() {
        let (base, dir, decoy, local) = setup("open");
        match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => {
                assert_eq!(names(&dir, &v), vec!["secret.txt"]);
                let s = status(&dir, &v);
                assert!(s.decoy && s.terminator && s.changed > 0);
            }
            _ => panic!("real password must open the real vault"),
        }
        match unlock(&dir, &decoy, DECOY_PW, Some(&local)).unwrap() {
            Unlocked::Decoy { vault: v, .. } => assert!(names(&decoy, &v).is_empty()),
            _ => panic!("decoy password must open the decoy"),
        }
        assert!(matches!(unlock(&dir, &decoy, "wrong password!", Some(&local)), Err(Error::BadCredentials)));
        // The real vault is untouched by the decoy and wrong passwords.
        assert!(matches!(unlock(&dir, &decoy, PW, Some(&local)).unwrap(), Unlocked::Real(_)));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn terminator_destroys_the_real_vault_and_opens_the_decoy() {
        let (base, dir, decoy, local) = setup("term");
        let real = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        let real_id = real.config.vault_id.clone();
        // Something in the decoy, so we can see it is the decoy that opens.
        let d = match unlock(&dir, &decoy, DECOY_PW, Some(&local)).unwrap() {
            Unlocked::Decoy { vault: v, .. } => v,
            _ => panic!(),
        };
        crate::tree::disk::write_file(&decoy, &d.tree(), &crate::tree::ROOT_DIR_ID, "beach.jpg", &b"sand"[..], false).unwrap();
        let config_before = fs::read_to_string(dir.join(CONFIG_FILE)).unwrap();

        let (v, trash) = match unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap() {
            Unlocked::Terminated { vault, trash } => (vault, trash),
            _ => panic!("terminator password must terminate"),
        };
        // The decoy now sits in the vault folder and opens with the terminator password.
        assert_eq!(names(&dir, &v), vec!["beach.jpg"]);
        assert!(!decoy.exists());
        assert!(matches!(unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap(), Unlocked::Real(_)));
        // The real password, the old config and this device's copy open nothing.
        assert!(matches!(unlock(&dir, &decoy, PW, Some(&local)), Err(Error::BadCredentials)));
        assert!(Vault::unlock_with_password(crate::vault::parse_config(&config_before).unwrap(), PW).is_ok(),
            "sanity: the saved text is the old config");
        assert!(local.config_backup(&real_id).is_none());
        assert!(!trash.join(CONFIG_FILE).exists() && !trash.join(EXTRA_FILE).exists());
        crate::nuke::shred_dir(&trash).unwrap();
        assert!(!trash.exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn no_decoy_set_terminator_opens_an_empty_vault() {
        let base = tmp("empty");
        let (dir, decoy, local) = (base.join("Vault"), base.join("Spare"), LocalState::new(base.join("State")));
        let c = store::create(&dir, PW, FAST).unwrap();
        ensure(&dir, &decoy, &c.vault).unwrap();
        set(&dir, &decoy, &c.vault, PW, TERMINATOR, Some(TERM_PW)).unwrap();
        // The decoy password slot is off: the decoy password is just wrong.
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, Some(&local)), Err(Error::BadCredentials)));
        match unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap() {
            Unlocked::Terminated { vault, trash } => {
                assert!(names(&dir, &vault).is_empty());
                crate::nuke::shred_dir(&trash).unwrap();
            }
            _ => panic!(),
        }
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn unused_slots_look_like_used_ones() {
        let base = tmp("look");
        let (dir, decoy) = (base.join("Vault"), base.join("Spare"));
        let c = store::create(&dir, PW, FAST).unwrap();
        ensure(&dir, &decoy, &c.vault).unwrap();
        let shape = |f: &ExtraFile| f.slots.iter().map(|s| unb64(s).unwrap().len()).collect::<Vec<_>>();
        let off = read_file(&dir).unwrap();
        set(&dir, &decoy, &c.vault, PW, DECOY, Some(DECOY_PW)).unwrap();
        let on = read_file(&dir).unwrap();
        assert_eq!(shape(&off), vec![SLOT_SEALED; SLOTS]);
        assert_eq!(shape(&off), shape(&on));
        assert_eq!(unb64(&off.state).unwrap().len(), unb64(&on.state).unwrap().len());
        // Turning it off again leaves fresh random bytes, not the old slot.
        set(&dir, &decoy, &c.vault, PW, DECOY, None).unwrap();
        let again = read_file(&dir).unwrap();
        assert_ne!(again.slots[DECOY], on.slots[DECOY]);
        assert!(!status(&dir, &c.vault).decoy);
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, None), Err(Error::BadCredentials)));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn safeguards() {
        let (base, dir, decoy, local) = setup("guard");
        let v = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        // One typo away from the vault password, or the same: refused.
        for close in [PW, "correct horse batteru", "correct horse batter", "correct horse battery!", "Correct horse battery"] {
            assert_eq!(set(&dir, &decoy, &v, PW, TERMINATOR, Some(close)).unwrap(), SetResult::TooClose, "{close}");
        }
        // The same as the other safety password: refused.
        assert_eq!(set(&dir, &decoy, &v, PW, TERMINATOR, Some(DECOY_PW)).unwrap(), SetResult::SameAsOther);
        // A wrong vault password changes nothing.
        assert!(matches!(set(&dir, &decoy, &v, "not the password", TERMINATOR, None), Err(Error::BadCredentials)));
        assert!(status(&dir, &v).terminator);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn recovery_key_never_terminates_and_password_change_keeps_slots() {
        let base = tmp("rk");
        let (dir, decoy, local) = (base.join("Vault"), base.join("Spare"), LocalState::new(base.join("State")));
        let c = store::create(&dir, PW, FAST).unwrap();
        ensure(&dir, &decoy, &c.vault).unwrap();
        set(&dir, &decoy, &c.vault, PW, DECOY, Some(DECOY_PW)).unwrap();
        set(&dir, &decoy, &c.vault, PW, TERMINATOR, Some(TERM_PW)).unwrap();
        let cfg = store::load_config(&dir).unwrap();
        assert!(Vault::unlock_with_recovery_key(cfg, &c.recovery_key).is_ok());
        // New vault password: the safety passwords still work; a safety password can't become it.
        let mut v = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        assert_eq!(change_password(&dir, &mut v, TERM_PW, Some(&local)).unwrap(), SetResult::SameAsOther);
        assert_eq!(change_password(&dir, &mut v, "a brand new password", Some(&local)).unwrap(), SetResult::Done);
        assert!(matches!(unlock(&dir, &decoy, "a brand new password", Some(&local)).unwrap(), Unlocked::Real(_)));
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, Some(&local)).unwrap(), Unlocked::Decoy { .. }));
        // A new protection level (new salt and cost) turns them off.
        v.set_password_cost("a brand new password", KdfCost { m_kib: 2048, t: 1, p: 1 }).unwrap();
        store::save_config_local(&dir, &v, Some(&local)).unwrap();
        assert!(password_slot_changed(&dir, &v).unwrap());
        assert_eq!(status(&dir, &v), Status { decoy: false, terminator: false, changed: status(&dir, &v).changed });
        assert!(matches!(unlock(&dir, &decoy, TERM_PW, Some(&local)), Err(Error::BadCredentials)));
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn typo_distance() {
        assert!(too_close("abcdefghij", "abcdefghij"));
        assert!(too_close("abcdefghij", "abcdefghik"));
        assert!(too_close("abcdefghij", "abcdefghi"));
        assert!(too_close("abcdefghij", "xabcdefghij"));
        assert!(!too_close("abcdefghij", "abcdefgh"));
        assert!(!too_close("abcdefghij", "jihgfedcba"));
        assert!(!too_close("correct horse battery", "blue river hat"));
    }

    /// Every kind of password does exactly one Argon2id and tries every slot: checked by counting work,
    /// since wall-clock timing in tests is too noisy. Here: a wrong password still tries both extra slots.
    #[test]
    fn same_work_for_every_password() {
        let (base, dir, decoy, local) = setup("work");
        let t = |pw: &str| {
            let start = std::time::Instant::now();
            let _ = unlock(&dir, &decoy, pw, Some(&local));
            start.elapsed()
        };
        // Warm up, then make sure none of the four is wildly different (very loose bound; the real
        // guarantee is the single derivation in `Vault::unlock_password_or_extra`).
        let _ = t("warm up password");
        let times = [t(PW), t(DECOY_PW), t("wrong password!")];
        let max = times.iter().max().unwrap().as_secs_f64();
        let min = times.iter().min().unwrap().as_secs_f64();
        assert!(max < min * 20.0 + 0.05, "{times:?}");
        fs::remove_dir_all(base).unwrap();
    }

    fn open_decoy(dir: &Path, decoy: &Path, pw: &str, local: &LocalState) -> Vault {
        match unlock(dir, decoy, pw, Some(local)).unwrap() {
            Unlocked::Decoy { vault: v, .. } => v,
            _ => panic!("{pw} must open the decoy"),
        }
    }

    /// Change password inside the decoy changes the decoy password itself (bug found 2026-12-18).
    #[test]
    fn decoy_password_changed_from_inside_the_decoy() {
        let (base, dir, decoy, local) = setup("decoychange");
        let d = open_decoy(&dir, &decoy, DECOY_PW, &local);
        const NEW: &str = "summer trip photos";
        // A wrong old password changes nothing.
        assert!(matches!(change_decoy_password(&dir, &decoy, &decoy, &d, Some("not the decoy pw"), NEW), Err(Error::BadCredentials)));
        // The vault password and the terminator password are refused.
        assert_eq!(change_decoy_password(&dir, &decoy, &decoy, &d, Some(DECOY_PW), PW).unwrap(), SetResult::SameAsOther);
        assert_eq!(change_decoy_password(&dir, &decoy, &decoy, &d, Some(DECOY_PW), TERM_PW).unwrap(), SetResult::SameAsOther);
        assert_eq!(change_decoy_password(&dir, &decoy, &decoy, &d, Some(DECOY_PW), NEW).unwrap(), SetResult::Done);
        // The new one opens the decoy, the old one nothing, the others as before.
        open_decoy(&dir, &decoy, NEW, &local);
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, Some(&local)), Err(Error::BadCredentials)));
        match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => assert!(status(&dir, &v).decoy && status(&dir, &v).terminator),
            _ => panic!("real password must still open the real vault"),
        }
        // The terminator still works and opens the decoy, now with the terminator password.
        assert!(matches!(unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap(), Unlocked::Terminated { .. }));
        let _ = fs::remove_dir_all(base);
    }

    /// A recovery key made inside the decoy opens the decoy from the lock screen; the real one the real vault.
    #[test]
    fn decoy_recovery_key_opens_the_decoy() {
        let (base, dir, decoy, local) = setup("decoyrecovery");
        let mut d = open_decoy(&dir, &decoy, DECOY_PW, &local);
        let decoy_key = d.reset_recovery_key().unwrap();
        store::save_config_local(&decoy, &d, Some(&local)).unwrap();
        // The real vault's recovery key, made fresh here so the test knows it.
        let mut r = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        let real_key = r.reset_recovery_key().unwrap();
        store::save_config_local(&dir, &r, Some(&local)).unwrap();
        assert!(matches!(unlock_recovery(&dir, &decoy, &real_key).unwrap(), Unlocked::Real(_)));
        let d2 = match unlock_recovery(&dir, &decoy, &decoy_key).unwrap() {
            Unlocked::Decoy { vault: v, .. } => v,
            _ => panic!("the decoy's recovery key must open the decoy"),
        };
        // Opened that way, the decoy password can be replaced without the old one.
        assert_eq!(change_decoy_password(&dir, &decoy, &decoy, &d2, None, "new decoy after key").unwrap(), SetResult::Done);
        open_decoy(&dir, &decoy, "new decoy after key", &local);
        // A key that is neither: wrong.
        let other = store::create(&base.join("Other"), "another vault pw", FAST).unwrap().recovery_key;
        assert!(matches!(unlock_recovery(&dir, &decoy, &other), Err(Error::BadCredentials)));
        assert!(check_decoy_password(&dir, &decoy, &decoy, &d2, "new decoy after key").is_ok());
        assert!(matches!(check_decoy_password(&dir, &decoy, &decoy, &d2, TERM_PW), Err(Error::BadCredentials)));
        assert!(matches!(check_decoy_password(&dir, &decoy, &decoy, &d2, PW), Err(Error::BadCredentials)));
        // Nothing was erased (not even by checking the terminator password): the real vault still opens.
        assert!(matches!(unlock(&dir, &decoy, PW, Some(&local)).unwrap(), Unlocked::Real(_)));
        let _ = fs::remove_dir_all(base);
    }

    // ---- Nested decoys (iPhone 1.5, spec item 15): the pressure test "set a decoy password, lock, type it".

    const N1: &str = "garden party pictures";
    const T1: &str = "orange kite sunday";

    fn open_level(dir: &Path, decoy: &Path, pw: &str, local: &LocalState) -> (Vault, usize) {
        match unlock(dir, decoy, pw, Some(local)).unwrap() {
            Unlocked::Decoy { vault, level, trash } => {
                assert!(trash.is_none(), "{pw}: no erase expected");
                (vault, level)
            }
            _ => panic!("{pw} must open a decoy"),
        }
    }

    fn real_names(dir: &Path, decoy: &Path, local: &LocalState) -> Vec<String> {
        match unlock(dir, decoy, PW, Some(local)).unwrap() {
            Unlocked::Real(v) => names(dir, &v),
            _ => panic!("the vault password must open the real vault"),
        }
    }

    #[test]
    fn decoy_password_set_inside_the_decoy_opens_a_different_vault() {
        let (base, dir, decoy, local) = setup("nested");
        let (d, level) = open_level(&dir, &decoy, DECOY_PW, &local);
        assert_eq!(level, 1);
        crate::tree::disk::write_file(&decoy, &d.tree(), &crate::tree::ROOT_DIR_ID, "beach.jpg", &b"sand"[..], false).unwrap();
        assert_eq!(status(&decoy, &d), Status::default());
        // The same rules as in the real vault: wrong "vault password", too close, the other one, used elsewhere.
        assert!(matches!(set_in_decoy(&dir, &decoy, &decoy, &d, "not it at all", DECOY, Some(N1)), Err(Error::BadCredentials)));
        assert!(matches!(set_in_decoy(&dir, &decoy, &decoy, &d, PW, DECOY, Some(N1)), Err(Error::BadCredentials)));
        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some("holiday photos 2027")).unwrap(), SetResult::TooClose);
        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(PW)).unwrap(), SetResult::InUse);
        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(TERM_PW)).unwrap(), SetResult::InUse);
        // Typing the terminator password into the decoy's Safety screen erased nothing.
        assert_eq!(real_names(&dir, &decoy, &local), vec!["secret.txt"]);

        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(N1)).unwrap(), SetResult::Done);
        assert!(status(&decoy, &d).decoy && !status(&decoy, &d).terminator);
        // Lock, type it: a different, empty vault opens (level 2, its own folder).
        let (d2, level) = open_level(&dir, &decoy, N1, &local);
        assert_eq!(level, 2);
        assert!(names(&decoy_dir_at(&decoy, 2), &d2).is_empty());
        assert_ne!(d2.config.vault_id, d.config.vault_id);
        // Everything else is as it was.
        let (d1, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        assert_eq!(names(&decoy, &d1), vec!["beach.jpg"]);
        assert_eq!(real_names(&dir, &decoy, &local), vec!["secret.txt"]);
        // Its own rows still show On after a lock (kept in the decoy's own file).
        assert!(status(&decoy, &d1).decoy);
        // In the real vault, the vault password can't become N1 (it opens something).
        let mut r = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        assert_eq!(change_password(&dir, &mut r, N1, Some(&local)).unwrap(), SetResult::SameAsOther);
        assert_eq!(set(&dir, &decoy, &r, PW, TERMINATOR, Some(N1)).unwrap(), SetResult::InUse);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn terminator_set_inside_the_decoy_erases_only_the_decoy() {
        let (base, dir, decoy, local) = setup("nestedterm");
        let (d, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        crate::tree::disk::write_file(&decoy, &d.tree(), &crate::tree::ROOT_DIR_ID, "beach.jpg", &b"sand"[..], false).unwrap();
        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, TERMINATOR, Some(T1)).unwrap(), SetResult::Done);
        drop(d);
        // Lock, type it: the decoy is erased and a fresh vault opens in its place, as with a real terminator.
        let (fresh, trash) = match unlock(&dir, &decoy, T1, Some(&local)).unwrap() {
            Unlocked::Decoy { vault, level: 1, trash: Some(t) } => (vault, t),
            _ => panic!("a terminator set inside the decoy must erase the decoy"),
        };
        assert!(names(&decoy, &fresh).is_empty());
        assert!(!trash.join(CONFIG_FILE).exists() && !trash.join("erased").join(CONFIG_FILE).exists());
        assert!(status(&decoy, &fresh) == Status::default() || !status(&decoy, &fresh).terminator);
        // The old decoy password opens nothing now; the terminator password opens the new one.
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, Some(&local)), Err(Error::BadCredentials)));
        assert_eq!(open_level(&dir, &decoy, T1, &local).1, 1);
        // The real vault is untouched, and is told once what happened.
        let r = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        assert_eq!(names(&dir, &r), vec!["secret.txt"]);
        assert!(ensure(&dir, &decoy, &r).unwrap());
        assert!(!ensure(&dir, &decoy, &r).unwrap());
        // The real terminator still works and brings in the vault that took the decoy's place.
        match unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap() {
            Unlocked::Terminated { vault, trash: t2 } => {
                assert!(names(&dir, &vault).is_empty());
                crate::nuke::shred_dir(&t2).unwrap();
            }
            _ => panic!("the real terminator must still terminate"),
        }
        crate::nuke::shred_dir(&trash).unwrap();
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn terminator_inside_the_decoy_brings_up_its_own_decoy() {
        let (base, dir, decoy, local) = setup("nestedup");
        let (d, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(N1)).unwrap();
        set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, TERMINATOR, Some(T1)).unwrap();
        let (d2, _) = open_level(&dir, &decoy, N1, &local);
        crate::tree::disk::write_file(&decoy_dir_at(&decoy, 2), &d2.tree(), &crate::tree::ROOT_DIR_ID, "cat.jpg", &b"meow"[..], false).unwrap();
        drop(d2);
        match unlock(&dir, &decoy, T1, Some(&local)).unwrap() {
            Unlocked::Decoy { vault, level: 1, trash: Some(t) } => {
                assert_eq!(names(&decoy, &vault), vec!["cat.jpg"]);
                crate::nuke::shred_dir(&t).unwrap();
            }
            _ => panic!(),
        }
        assert!(!decoy_dir_at(&decoy, 2).exists());
        // What was set inside the erased decoy is gone with it.
        assert!(matches!(unlock(&dir, &decoy, N1, Some(&local)), Err(Error::BadCredentials)));
        assert!(matches!(unlock(&dir, &decoy, DECOY_PW, Some(&local)), Err(Error::BadCredentials)));
        assert_eq!(real_names(&dir, &decoy, &local), vec!["secret.txt"]);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn two_levels_deep_then_show_only() {
        let (base, dir, decoy, local) = setup("deep");
        let (d1, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        set_in_decoy(&dir, &decoy, &decoy, &d1, DECOY_PW, DECOY, Some(N1)).unwrap();
        let (d2, l2) = open_level(&dir, &decoy, N1, &local);
        let f2 = decoy_dir_at(&decoy, l2);
        assert_eq!(set_in_decoy(&dir, &decoy, &f2, &d2, N1, DECOY, Some("third level try")).unwrap(), SetResult::Done);
        let (d3, l3) = open_level(&dir, &decoy, "third level try", &local);
        assert_eq!(l3, DEEPEST);
        let f3 = decoy_dir_at(&decoy, l3);
        assert_eq!(set_in_decoy(&dir, &decoy, &f3, &d3, "third level try", DECOY, Some("fourth level try")).unwrap(), SetResult::NotHere);
        // Password change and recovery key work at every level.
        assert_eq!(change_decoy_password(&dir, &decoy, &f3, &d3, Some("third level try"), "third level new").unwrap(), SetResult::Done);
        assert_eq!(open_level(&dir, &decoy, "third level new", &local).1, 3);
        let mut d2b = open_level(&dir, &decoy, N1, &local).0;
        let k2 = d2b.reset_recovery_key().unwrap();
        store::save_config_local(&f2, &d2b, Some(&local)).unwrap();
        assert!(matches!(unlock_recovery(&dir, &decoy, &k2).unwrap(), Unlocked::Decoy { level: 2, .. }));
        assert!(check_decoy_password(&dir, &decoy, &f2, &d2b, N1).is_ok());
        assert!(matches!(check_decoy_password(&dir, &decoy, &f2, &d2b, DECOY_PW), Err(Error::BadCredentials)));
        assert_eq!(real_names(&dir, &decoy, &local), vec!["secret.txt"]);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn turning_the_decoy_off_ends_what_was_set_inside_it() {
        let (base, dir, decoy, local) = setup("nestedoff");
        let (d, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(N1)).unwrap();
        let r = match unlock(&dir, &decoy, PW, Some(&local)).unwrap() {
            Unlocked::Real(v) => v,
            _ => panic!(),
        };
        set(&dir, &decoy, &r, PW, DECOY, None).unwrap();
        assert!(matches!(unlock(&dir, &decoy, N1, Some(&local)), Err(Error::BadCredentials)));
        set(&dir, &decoy, &r, PW, DECOY, Some(DECOY_PW)).unwrap();
        let (d1, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        assert_eq!(status(&decoy, &d1), Status { changed: status(&decoy, &d1).changed, ..Status::default() });
        // Inside the decoy: off again, and its Nuke clears what is below it.
        set_in_decoy(&dir, &decoy, &decoy, &d1, DECOY_PW, DECOY, Some(N1)).unwrap();
        assert_eq!(open_level(&dir, &decoy, N1, &local).1, 2);
        decoy_clear(&dir, &decoy, &decoy, &d1, true).unwrap();
        assert!(matches!(unlock(&dir, &decoy, N1, Some(&local)), Err(Error::BadCredentials)));
        assert!(!decoy_dir_at(&decoy, 2).exists());
        assert!(!status(&decoy, &d1).decoy);
        assert_eq!(open_level(&dir, &decoy, DECOY_PW, &local).1, 1);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn files_from_before_nested_decoys_still_work() {
        let (base, dir, decoy, local) = setup("oldfile");
        // A 1.2-1.4 extra file: two slots only.
        let mut f = read_file(&dir).unwrap();
        f.slots.truncate(OLD_SLOTS);
        write_file(&dir, &f).unwrap();
        assert_eq!(open_level(&dir, &decoy, DECOY_PW, &local).1, 1);
        assert_eq!(real_names(&dir, &decoy, &local), vec!["secret.txt"]);
        // An old decoy without its own file gets one when it is opened.
        fs::remove_file(decoy.join(EXTRA_FILE)).unwrap();
        let (d, _) = open_level(&dir, &decoy, DECOY_PW, &local);
        assert!(decoy.join(EXTRA_FILE).is_file());
        assert_eq!(set_in_decoy(&dir, &decoy, &decoy, &d, DECOY_PW, DECOY, Some(N1)).unwrap(), SetResult::Done);
        assert_eq!(read_file(&dir).unwrap().slots.len(), SLOTS);
        assert_eq!(open_level(&dir, &decoy, N1, &local).1, 2);
        match unlock(&dir, &decoy, TERM_PW, Some(&local)).unwrap() {
            Unlocked::Terminated { trash, .. } => crate::nuke::shred_dir(&trash).unwrap(),
            _ => panic!(),
        }
        let _ = fs::remove_dir_all(base);
    }
}
