//! C interface to the FolderBunker engine (`include/folderbunker.h`).
//!
//! The Mac app links this as a static library, so it runs exactly the same vault code as
//! Windows. Keys stay in Rust memory (wiped on drop); Swift only holds an opaque handle.
//!
//! Conventions:
//! * Every function returns an `FbStatus` (0 = OK). On failure, `*err` (if not null) gets a
//!   message to free with `fb_string_free`.
//! * Strings are UTF-8, NUL-terminated. Paths inside the vault use `/`; "" is the top folder.
//! * Strings and byte buffers returned to the caller are freed with `fb_string_free` / `fb_bytes_free`.
//! * Handles are thread-safe (one lock per vault) and freed with `fb_vault_free`.
//! * Panics never cross the boundary: they become `FB_INTERNAL`.
//!
//! Safety rules for every `unsafe` function here (the "# Safety" note on each points to this list):
//! * A `*const c_char` argument is null where the header allows it, or points to a NUL-terminated
//!   string that stays valid and unchanged for the whole call.
//! * A byte pointer with a length points to that many readable bytes for the whole call.
//! * An out-pointer (`err`, `out`, `bytes_out`, ...) is null where allowed, or valid for one write.
//! * An `FbVault` handle came from this library and has not been passed to `fb_vault_free`.
//! * A string, buffer or handle given to a `*_free` function came from this library and is freed once.
//! * A callback and its context stay valid until the call returns.

#![allow(clippy::collapsible_if)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use folderbunker_core::hybrid::{Identity, PublicIdentity};
use folderbunker_core::integrity::IssueKind;
use folderbunker_core::local::LocalState;
use folderbunker_core::store::{self, Progress};
use folderbunker_core::tree::{disk, DirId, EntryKind, Tree, ROOT_DIR_ID};
use folderbunker_core::vault::{KdfCost, Vault};
use folderbunker_core::{nuke, safety, Error};
use zeroize::Zeroizing;

/// Result codes (also in `folderbunker.h`).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FbStatus {
    Ok = 0,
    BadCredentials = 1,
    Tampered = 2,
    UnsupportedVersion = 3,
    Invalid = 4,
    NotEnoughMemory = 5,
    Io = 6,
    Changed = 7,
    Integrity = 8,
    ConfigTampered = 9,
    RekeyPending = 10,
    NotFound = 11,
    AlreadyExists = 12,
    NoSuchMember = 13,
    Cancelled = 14,
    Internal = 99,
}

/// An unlocked vault.
pub struct FbVault {
    inner: Mutex<Inner>,
}

struct Inner {
    dir: PathBuf,
    vault: Vault,
    /// Shared, so a long write can encrypt without holding the vault's lock (see `fb_write_file`).
    tree: std::sync::Arc<Tree>,
    local: Option<LocalState>,
}

impl Inner {
    fn new(dir: PathBuf, vault: Vault, local: Option<LocalState>) -> Self {
        let tree = std::sync::Arc::new(store::tree_for(&vault, local.as_ref()));
        Inner { dir, vault, tree, local }
    }
    fn reset_tree(&mut self) {
        self.tree = std::sync::Arc::new(store::tree_for(&self.vault, self.local.as_ref()));
    }
}

/// A plain error carrying its status.
struct Fail(FbStatus, String);

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::BadCredentials => FbStatus::BadCredentials,
            Error::Tampered => FbStatus::Tampered,
            Error::UnsupportedVersion(_) => FbStatus::UnsupportedVersion,
            Error::Invalid(m) if m.starts_with("already exists") => FbStatus::AlreadyExists,
            Error::Invalid(m) if m.starts_with("no such folder") || m.starts_with("not found") => FbStatus::NotFound,
            Error::Invalid(_) => FbStatus::Invalid,
            Error::WeakPassword(_) => FbStatus::Invalid,
            Error::NotEnoughMemory(mb) => return Fail(FbStatus::NotEnoughMemory, mb.to_string()),
            Error::Io(io) if io.kind() == std::io::ErrorKind::NotFound => FbStatus::NotFound,
            Error::Io(_) | Error::Json(_) => FbStatus::Io,
            Error::Changed => FbStatus::Changed,
            Error::Integrity(_) => FbStatus::Integrity,
            Error::ConfigTampered => FbStatus::ConfigTampered,
            Error::RekeyPending => FbStatus::RekeyPending,
            Error::NoSuchMember(_) => FbStatus::NoSuchMember,
        };
        Fail(code, e.to_string())
    }
}

type R<T> = std::result::Result<T, Fail>;

fn invalid(m: &str) -> Fail {
    Fail(FbStatus::Invalid, m.into())
}

/// Run `f`, turning errors and panics into a status and message.
fn guard(err: *mut *mut c_char, f: impl FnOnce() -> R<()>) -> FbStatus {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    let (code, msg) = match r {
        Ok(Ok(())) => return FbStatus::Ok,
        Ok(Err(Fail(c, m))) => (c, m),
        Err(_) => (FbStatus::Internal, "internal error in the FolderBunker engine".to_string()),
    };
    if !err.is_null() {
        unsafe { *err = to_c(&msg) };
    }
    code
}

fn to_c(s: &str) -> *mut c_char {
    CString::new(s.replace('\0', "")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

unsafe fn s<'a>(p: *const c_char) -> R<&'a str> {
    if p.is_null() {
        return Err(invalid("missing string argument"));
    }
    unsafe { CStr::from_ptr(p) }.to_str().map_err(|_| invalid("string is not UTF-8"))
}

unsafe fn opt_s<'a>(p: *const c_char) -> R<Option<&'a str>> {
    if p.is_null() { Ok(None) } else { unsafe { s(p) }.map(Some) }
}

unsafe fn handle<'a>(v: *const FbVault) -> R<&'a FbVault> {
    unsafe { v.as_ref() }.ok_or_else(|| invalid("no vault handle"))
}

fn local_of(p: Option<&str>) -> Option<LocalState> {
    p.filter(|s| !s.is_empty()).map(LocalState::new)
}

fn out<T>(p: *mut T, v: T) -> R<()> {
    if p.is_null() {
        return Err(invalid("missing output argument"));
    }
    unsafe { p.write(v) };
    Ok(())
}

fn boxed(dir: PathBuf, vault: Vault, local: Option<LocalState>) -> *mut FbVault {
    Box::into_raw(Box::new(FbVault { inner: Mutex::new(Inner::new(dir, vault, local)) }))
}

fn lock(v: &FbVault) -> std::sync::MutexGuard<'_, Inner> {
    v.inner.lock().unwrap_or_else(|e| e.into_inner())
}

fn cost(m_kib: u32, t: u32, p: u32) -> KdfCost {
    KdfCost { m_kib, t, p }
}

/// Split "a/b/c.txt" into (folder id of a/b, "c.txt").
fn parent_and_name<'a>(i: &Inner, path: &'a str) -> R<(DirId, &'a str)> {
    let mut parts = Tree::split(path);
    let name = parts.pop().ok_or_else(|| invalid("empty path"))?;
    let id = disk::resolve_dir(&i.dir, &i.tree, &parts).map_err(|_| Fail(FbStatus::NotFound, format!("not found: {path}")))?;
    Ok((id, name))
}

fn folder(i: &Inner, path: &str) -> R<DirId> {
    disk::resolve_dir(&i.dir, &i.tree, &Tree::split(path)).map_err(|_| Fail(FbStatus::NotFound, format!("not found: {path}")))
}

// ---------------------------------------------------------------------------
// Memory

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_string_free(p: *mut c_char) {
    if !p.is_null() {
        let mut c = unsafe { CString::from_raw(p) }.into_bytes();
        zeroize::Zeroize::zeroize(&mut c);
    }
}

/// Bytes returned by the engine.
#[repr(C)]
pub struct FbBytes {
    pub ptr: *mut u8,
    pub len: usize,
}

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_bytes_free(b: FbBytes) {
    if !b.ptr.is_null() {
        let mut v = unsafe { Vec::from_raw_parts(b.ptr, b.len, b.len) };
        zeroize::Zeroize::zeroize(&mut v);
    }
}

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_vault_free(v: *mut FbVault) {
    if !v.is_null() {
        drop(unsafe { Box::from_raw(v) });
    }
}

/// Format version this engine writes (2).
#[unsafe(no_mangle)]
pub extern "C" fn fb_format_version() -> u32 {
    folderbunker_core::FORMAT_VERSION
}

// ---------------------------------------------------------------------------
// Create and unlock. `local_dir` (may be null): this computer's folder for per-vault state.

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_create(
    dir: *const c_char,
    password: *const c_char,
    m_kib: u32,
    t: u32,
    p: u32,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    recovery_key_out: *mut *mut c_char,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, pw, local) = unsafe { (PathBuf::from(s(dir)?), s(password)?, local_of(opt_s(local_dir)?)) };
        let c = store::create(&dir, pw, cost(m_kib, t, p))?;
        out(recovery_key_out, to_c(&c.recovery_key))?;
        out(vault_out, boxed(dir, c.vault, local))
    })
}

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_password(
    dir: *const c_char,
    password: *const c_char,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, pw, local) = unsafe { (PathBuf::from(s(dir)?), s(password)?, local_of(opt_s(local_dir)?)) };
        let v = Vault::unlock_with_password(store::load_config(&dir)?, pw)?;
        out(vault_out, boxed(dir, v, local))
    })
}

/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_recovery_key(
    dir: *const c_char,
    recovery_key: *const c_char,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, rk, local) = unsafe { (PathBuf::from(s(dir)?), s(recovery_key)?, local_of(opt_s(local_dir)?)) };
        let v = Vault::unlock_with_recovery_key(store::load_config(&dir)?, rk)?;
        out(vault_out, boxed(dir, v, local))
    })
}

/// Unlock as a team member, with the 32-byte seed of their FolderBunker identity.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_member(
    dir: *const c_char,
    seed: *const u8,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, local) = unsafe { (PathBuf::from(s(dir)?), local_of(opt_s(local_dir)?)) };
        if seed.is_null() {
            return Err(invalid("missing seed"));
        }
        let mut sd = Zeroizing::new([0u8; 32]);
        sd.copy_from_slice(unsafe { std::slice::from_raw_parts(seed, 32) });
        let v = Vault::unlock_as_member(store::load_config(&dir)?, &Identity::from_seed(*sd))?;
        out(vault_out, boxed(dir, v, local))
    })
}

/// Unlock with a 32-byte master key the app kept (Touch ID); checked against the vault on disk.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_master_key(
    dir: *const c_char,
    key: *const u8,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, local) = unsafe { (PathBuf::from(s(dir)?), local_of(opt_s(local_dir)?)) };
        if key.is_null() {
            return Err(invalid("missing key"));
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(unsafe { std::slice::from_raw_parts(key, 32) });
        let v = store::unlock_with_master_key(&dir, &k)?;
        out(vault_out, boxed(dir, v, local))
    })
}

// ---------------------------------------------------------------------------
// Safety passwords (decoy and terminator, safety.rs; iPhone 1.2)

/// Unlock with a password that may be the real one, a decoy password or a terminator password (of any
/// level, safety.rs). `kind_out`: 0 = the real vault (handle for `dir`), 1 = a decoy (handle for its
/// folder, `fb_safety_decoy_dir(decoy_dir, level)`; `level_out` gets 1, 2 or 3), 2 = terminated: the real
/// vault's keys are destroyed, the decoy now sits in `dir` (handle for `dir`). `trash_out` gets a folder to
/// shred with `fb_shred_dir` (in the background) after a terminator of any level (kind 2, or kind 1 when a
/// terminator set inside a decoy erased that decoy); otherwise NULL. `level_out` may be NULL; 0 unless kind 1.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_safe(
    dir: *const c_char,
    decoy_dir: *const c_char,
    password: *const c_char,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    kind_out: *mut i32,
    level_out: *mut i32,
    trash_out: *mut *mut c_char,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, decoy, pw, local) =
            unsafe { (PathBuf::from(s(dir)?), PathBuf::from(s(decoy_dir)?), s(password)?, local_of(opt_s(local_dir)?)) };
        out(trash_out, std::ptr::null_mut())?;
        if !level_out.is_null() {
            out(level_out, 0)?;
        }
        match safety::unlock(&dir, &decoy, pw, local.as_ref())? {
            safety::Unlocked::Real(v) => {
                out(kind_out, 0)?;
                out(vault_out, boxed(dir, v, local))
            }
            safety::Unlocked::Decoy { vault, level, trash } => {
                out(kind_out, 1)?;
                if !level_out.is_null() {
                    out(level_out, level as i32)?;
                }
                if let Some(t) = trash {
                    out(trash_out, to_c(&t.to_string_lossy()))?;
                }
                out(vault_out, boxed(safety::decoy_dir_at(&decoy, level), vault, local))
            }
            safety::Unlocked::Terminated { vault, trash } => {
                out(kind_out, 2)?;
                out(trash_out, to_c(&trash.to_string_lossy()))?;
                out(vault_out, boxed(dir, vault, local))
            }
        }
    })
}

/// The folder of the decoy vault at `level` (1 = `decoy_dir` itself). Free with `fb_string_free`.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_decoy_dir(decoy_dir: *const c_char, level: u32, path_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let d = PathBuf::from(unsafe { s(decoy_dir)? });
        out(path_out, to_c(&safety::decoy_dir_at(&d, level as usize).to_string_lossy()))
    })
}

/// After a real unlock: make sure the safety passwords' file and the (empty) decoy vault exist.
/// `replaced_out` (may be NULL): 1 if a terminator password set inside the decoy erased the decoy since
/// the last real unlock (tell the owner: the decoy now opens with that password), else 0.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_ensure(v: *const FbVault, decoy_dir: *const c_char, replaced_out: *mut i32, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let replaced = safety::ensure(&i.dir, Path::new(unsafe { s(decoy_dir)? }), &i.vault)?;
        if !replaced_out.is_null() {
            out(replaced_out, i32::from(replaced))?;
        }
        Ok(())
    })
}

/// Which safety passwords are on: bit 0 = decoy, bit 1 = terminator. `changed_out` (may be NULL):
/// when they were last changed, in seconds since 1970 (0 = never). For the real vault or a decoy (its own).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_status(v: *const FbVault, flags_out: *mut u32, changed_out: *mut u64, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let st = safety::status(&i.dir, &i.vault);
        out(flags_out, u32::from(st.decoy) | (u32::from(st.terminator) << 1))?;
        if !changed_out.is_null() {
            out(changed_out, st.changed)?;
        }
        Ok(())
    })
}

fn set_result(r: safety::SetResult) -> i32 {
    match r {
        safety::SetResult::Done => 0,
        safety::SetResult::TooClose => 1,
        safety::SetResult::SameAsOther => 2,
        safety::SetResult::InUse => 3,
        safety::SetResult::NotHere => 4,
    }
}

/// Turn a safety password on (`new_password` given) or off (NULL). `which`: 0 = decoy, 1 = terminator.
/// `password` is the vault password, checked first (FB_BAD_CREDENTIALS if wrong). `decoy_dir`: the decoy
/// folder (turning the decoy off also ends what was set inside it). `result_out`: 0 = done,
/// 1 = refused: the same as or one typo away from the vault password, 2 = refused: the same as the other
/// safety password, 3 = refused: already opens something else.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_set(
    v: *const FbVault,
    decoy_dir: *const c_char,
    password: *const c_char,
    which: u32,
    new_password: *const c_char,
    result_out: *mut i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let d = PathBuf::from(unsafe { s(decoy_dir)? });
        let r = safety::set(&i.dir, &d, &i.vault, unsafe { s(password)? }, which as usize, unsafe { opt_s(new_password)? })?;
        out(result_out, set_result(r))
    })
}

/// Inside a decoy (v = the decoy's handle, any level): turn its own decoy or terminator password on or off,
/// for real (safety.rs `set_in_decoy`). `password` is the password that opens this decoy (wrong: the
/// wrong-password error). result_out: as `fb_safety_set`, plus 4 = the deepest decoy, where nothing can be
/// set (the app shows the row only, until the lock).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_set_in_decoy(
    v: *const FbVault,
    vault_dir: *const c_char,
    decoy_dir: *const c_char,
    password: *const c_char,
    which: u32,
    new_password: *const c_char,
    result_out: *mut i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (dir, d, pw, new) =
            unsafe { (PathBuf::from(s(vault_dir)?), PathBuf::from(s(decoy_dir)?), s(password)?, opt_s(new_password)?) };
        let r = safety::set_in_decoy(&dir, &d, &i.dir, &i.vault, pw, which as usize, new)?;
        out(result_out, set_result(r))
    })
}

/// Inside a decoy: end everything set inside it (safety.rs `decoy_clear`). `shred_below` 1 after its
/// Nuke (the decoys below are shredded), 0 after a new protection level (kept).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_decoy_clear(
    v: *const FbVault,
    vault_dir: *const c_char,
    decoy_dir: *const c_char,
    shred_below: i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (dir, d) = unsafe { (PathBuf::from(s(vault_dir)?), PathBuf::from(s(decoy_dir)?)) };
        Ok(safety::decoy_clear(&dir, &d, &i.dir, &i.vault, shred_below != 0)?)
    })
}

/// In the real vault, after a new protection level turned the safety passwords off: the decoys' own rows
/// go Off too (safety.rs `reset_nested`).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_reset_nested(v: *const FbVault, decoy_dir: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        safety::reset_nested(&i.dir, Path::new(unsafe { s(decoy_dir)? }), &i.vault);
        Ok(())
    })
}

/// Inside a decoy (v = the decoy's handle, any level): change the password that opens it (safety.rs
/// `change_decoy_password`). `vault_dir` is the real vault's folder, `decoy_dir` the level-1 decoy folder.
/// `old_password` is the password it was opened with, or NULL after a recovery-key unlock. result_out:
/// 0 = done, 2 = opens something else (refused). A wrong old password gives the wrong-password error.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_change_decoy_password(
    v: *const FbVault,
    vault_dir: *const c_char,
    decoy_dir: *const c_char,
    old_password: *const c_char,
    new_password: *const c_char,
    result_out: *mut i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (dir, d, old, new) =
            unsafe { (PathBuf::from(s(vault_dir)?), PathBuf::from(s(decoy_dir)?), opt_s(old_password)?, s(new_password)?) };
        let r = safety::change_decoy_password(&dir, &d, &i.dir, &i.vault, old, new)?;
        out(result_out, if r == safety::SetResult::Done { 0 } else { 2 })
    })
}

/// Inside a decoy (v = decoy handle, any level): check the password that opens it. Never unlocks the real
/// vault or terminates. A wrong one gives the wrong-password error.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_safety_check_decoy_password(
    v: *const FbVault,
    vault_dir: *const c_char,
    decoy_dir: *const c_char,
    password: *const c_char,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (dir, d, pw) = unsafe { (PathBuf::from(s(vault_dir)?), PathBuf::from(s(decoy_dir)?), s(password)?) };
        Ok(safety::check_decoy_password(&dir, &d, &i.dir, &i.vault, pw)?)
    })
}

/// Unlock with a recovery key that may be the real vault's or a decoy's (all always tried, same time).
/// kind_out: 0 = real vault (handle for dir), 1 = a decoy (handle for its folder; `level_out`, may be NULL,
/// gets its level).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_unlock_recovery_safe(
    dir: *const c_char,
    decoy_dir: *const c_char,
    recovery_key: *const c_char,
    local_dir: *const c_char,
    vault_out: *mut *mut FbVault,
    kind_out: *mut i32,
    level_out: *mut i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, decoy, rk, local) =
            unsafe { (PathBuf::from(s(dir)?), PathBuf::from(s(decoy_dir)?), s(recovery_key)?, local_of(opt_s(local_dir)?)) };
        if !level_out.is_null() {
            out(level_out, 0)?;
        }
        match safety::unlock_recovery(&dir, &decoy, rk)? {
            safety::Unlocked::Decoy { vault, level, .. } => {
                out(kind_out, 1)?;
                if !level_out.is_null() {
                    out(level_out, level as i32)?;
                }
                out(vault_out, boxed(safety::decoy_dir_at(&decoy, level), vault, local))
            }
            safety::Unlocked::Real(v) | safety::Unlocked::Terminated { vault: v, .. } => {
                out(kind_out, 0)?;
                out(vault_out, boxed(dir, v, local))
            }
        }
    })
}

/// Copy the master key into `out32` (32 bytes), for the app's hardware-protected store.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_master_key(v: *const FbVault, out32: *mut u8, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        if out32.is_null() {
            return Err(invalid("missing output"));
        }
        unsafe { std::ptr::copy_nonoverlapping(i.vault.master_key().as_ptr(), out32, 32) };
        Ok(())
    })
}

/// 1 if `dir` holds a vault config.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_is_vault(dir: *const c_char) -> i32 {
    unsafe { s(dir) }.map(|d| store::is_vault(Path::new(d)) as i32).unwrap_or(0)
}

/// Vault facts as JSON: {"format":2,"vault_id":"…","key_epoch":1,"m_kib":…,"t":…,"p":…,"members":[{"id","name"}]}.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_info(v: *const FbVault, json_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let c = &i.vault.config;
        let pc = i.vault.password_cost();
        let members: Vec<_> = c.members.iter().map(|m| serde_json::json!({"id": m.id, "name": m.name})).collect();
        let j = serde_json::json!({
            "format": c.format, "vault_id": c.vault_id, "key_epoch": c.key_epoch,
            "m_kib": pc.map(|x| x.m_kib), "t": pc.map(|x| x.t), "p": pc.map(|x| x.p),
            "members": members,
        });
        out(json_out, to_c(&j.to_string()))
    })
}

/// Password cost stored in a vault's config, without unlocking (all three 0 if none).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_password_cost_at(dir: *const c_char, m_kib: *mut u32, t: *mut u32, p: *mut u32) -> FbStatus {
    guard(std::ptr::null_mut(), || {
        let dir = PathBuf::from(unsafe { s(dir)? });
        let c = store::load_config(&dir)?;
        let (a, b, cc) = c.password.map(|s| (s.m_kib, s.t, s.p)).unwrap_or((0, 0, 0));
        out(m_kib, a)?;
        out(t, b)?;
        out(p, cc)
    })
}

/// 1 if the vault at `dir` lists a member with this FolderBunker ID.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_has_member_at(dir: *const c_char, id: *const c_char) -> i32 {
    let r = (|| -> R<bool> {
        let (dir, id) = unsafe { (PathBuf::from(s(dir)?), s(id)?) };
        Ok(store::load_config(&dir)?.members.iter().any(|m| m.id == id))
    })();
    r.map(|b| b as i32).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Integrity (format 2)

fn kind_name(k: &IssueKind) -> &'static str {
    match k {
        IssueKind::Missing => "missing",
        IssueKind::Unexpected => "unexpected",
        IssueKind::Changed => "changed",
        IssueKind::ManifestDamaged => "manifest_damaged",
        IssueKind::StateDamaged => "state_damaged",
    }
}

fn checked_json(c: &store::Checked) -> String {
    let issues: Vec<_> = c
        .report
        .issues
        .iter()
        .map(|x| serde_json::json!({"kind": kind_name(&x.kind), "path": x.path, "is_folder": x.is_folder}))
        .collect();
    serde_json::json!({
        "clean": c.is_clean(), "counter": c.report.counter,
        "rolled_back_from": c.rolled_back_from, "repaired": c.repaired, "issues": issues,
    })
    .to_string()
}

/// Run right after unlock: `{"clean":bool,"counter":n,"rolled_back_from":n|null,"repaired":n,"issues":[{"kind","path","is_folder"}]}`.
/// Kinds: missing, unexpected, changed, manifest_damaged, state_damaged.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_check(v: *const FbVault, json_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let Inner { dir, vault, local, .. } = &mut *i;
        let c = store::check(dir, vault, local.as_ref())?;
        i.reset_tree();
        out(json_out, to_c(&checked_json(&c)))
    })
}

/// "Accept these changes": re-sign the vault as it is now. Same JSON as `fb_check`.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_accept_changes(v: *const FbVault, json_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let c = store::accept_changes(&i.dir, &i.vault, i.local.as_ref())?;
        out(json_out, to_c(&checked_json(&c)))
    })
}

/// "Open the older version anyway" for one file.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_accept_file(v: *const FbVault, path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (parent, name) = parent_and_name(&i, unsafe { s(path)? })?;
        Ok(disk::accept_file_version(&i.dir, &i.tree, &parent, name)?)
    })
}

/// Put back this computer's intact copy of the config. `*restored_out` = 1 if there was one.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_restore_config(
    dir: *const c_char,
    local_dir: *const c_char,
    restored_out: *mut i32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, local) = unsafe { (PathBuf::from(s(dir)?), s(local_dir)?) };
        let r = store::restore_config_backup(&dir, &LocalState::new(local))?;
        out(restored_out, r as i32)
    })
}

/// Upgrade a format 1 vault to format 2 (no file re-encrypted).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_upgrade(v: *const FbVault, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let Inner { dir, vault, local, .. } = &mut *i;
        store::upgrade(dir, vault, local.as_ref())?;
        i.reset_tree();
        Ok(())
    })
}

/// "Go back to format 1".
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_downgrade(v: *const FbVault, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let Inner { dir, vault, local, .. } = &mut *i;
        store::downgrade(dir, vault, local.as_ref())?;
        i.reset_tree();
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Files and folders

/// Read a whole file. `unchecked` = 1 skips the format 2 version check ("open the older version anyway").
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_read(
    v: *const FbVault,
    path: *const c_char,
    unchecked: i32,
    bytes_out: *mut FbBytes,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let path = unsafe { s(path)? };
        let (parent, name) = parent_and_name(&i, path)?;
        let mut data = Vec::new();
        if unchecked != 0 {
            disk::read_file_unchecked(&i.dir, &i.tree, &parent, name, &mut data)?;
        } else {
            disk::read_file(&i.dir, &i.tree, &parent, name, &mut data)?;
        }
        data.shrink_to_fit();
        let mut data = std::mem::ManuallyDrop::new(data.into_boxed_slice());
        out(bytes_out, FbBytes { ptr: data.as_mut_ptr(), len: data.len() })
    })
}

/// Read `len` bytes of a file from `offset` (fewer at its end), with the format 2 version check.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_read_range(
    v: *const FbVault,
    path: *const c_char,
    offset: u64,
    len: usize,
    bytes_out: *mut FbBytes,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let path = unsafe { s(path)? };
        let (parent, name) = parent_and_name(&i, path)?;
        let data = disk::read_file_range(&i.dir, &i.tree, &parent, name, offset, len)?;
        let mut data = std::mem::ManuallyDrop::new(data.into_boxed_slice());
        out(bytes_out, FbBytes { ptr: data.as_mut_ptr(), len: data.len() })
    })
}

/// Write (create or replace) a whole file. A new name that differs only in case from an existing
/// entry, or a folder of the same name, gives FB_ALREADY_EXISTS.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_write(
    v: *const FbVault,
    path: *const c_char,
    data: *const u8,
    len: usize,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let path = unsafe { s(path)? };
        let (parent, name) = parent_and_name(&i, path)?;
        match disk::find_ignore_case(&i.dir, &i.tree, &parent, name)? {
            Some((_, EntryKind::Folder)) => return Err(Fail(FbStatus::AlreadyExists, format!("already exists: {path}"))),
            Some((n, EntryKind::File)) if n != name => {
                return Err(Fail(FbStatus::AlreadyExists, format!("already exists: {n}")));
            }
            _ => {}
        }
        let bytes = if len == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(data, len) } };
        Ok(disk::write_file(&i.dir, &i.tree, &parent, name, bytes, true)?)
    })
}

/// Progress for a job that can be stopped: return nonzero to cancel.
pub type FbProgressCancel = Option<extern "C" fn(*mut c_void, u64, u64) -> i32>;

/// A file being read for `fb_write_file`: reports bytes read (encrypting, then checking, so the
/// total is twice the file's size) and stops with FB_CANCELLED when the callback asks.
struct Counted<'a> {
    file: std::io::BufReader<std::fs::File>,
    done: &'a std::cell::Cell<u64>,
    total: u64,
    cb: FbProgressCancel,
    ctx: *mut c_void,
    cancelled: &'a std::cell::Cell<bool>,
}

impl std::io::Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancelled.get() {
            return Err(std::io::Error::other("cancelled"));
        }
        let n = self.file.read(buf)?;
        let done = self.done.get() + n as u64;
        self.done.set(done);
        if let Some(f) = self.cb {
            if f(self.ctx, done, self.total) != 0 {
                self.cancelled.set(true);
            }
        }
        Ok(n)
    }
}

/// Encrypt the file at `source` (a path on this computer) into the vault at `path`, replacing a
/// file there. Made for big files: the source is read in 64 KiB pieces (never all in memory),
/// encrypted to a temporary file without holding the vault's lock (so other calls, such as
/// listing a folder, are not kept waiting), then decrypted again and compared with the source
/// byte for byte, and only then put in place. `progress` (may be NULL) gets bytes done of the
/// total, which is twice the file's size; returning nonzero stops it with FB_CANCELLED, and
/// nothing is left behind. FB_INTEGRITY if the check finds a difference.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_write_file(
    v: *const FbVault,
    path: *const c_char,
    source: *const c_char,
    progress: FbProgressCancel,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let path = unsafe { s(path)? };
        let source = Path::new(unsafe { s(source)? });
        let vault = unsafe { handle(v)? };
        let (dir, tree, parent, name) = {
            let i = lock(vault);
            let (parent, name) = parent_and_name(&i, path)?;
            match disk::find_ignore_case(&i.dir, &i.tree, &parent, name)? {
                Some((_, EntryKind::Folder)) => return Err(Fail(FbStatus::AlreadyExists, format!("already exists: {path}"))),
                Some((n, EntryKind::File)) if n != name => {
                    return Err(Fail(FbStatus::AlreadyExists, format!("already exists: {n}")));
                }
                _ => {}
            }
            (i.dir.clone(), i.tree.clone(), parent, name.to_string())
        };
        let total = std::fs::metadata(source).map_err(Error::from)?.len().saturating_mul(2);
        let (done, cancelled) = (std::cell::Cell::new(0u64), std::cell::Cell::new(false));
        let open = || -> R<Counted<'_>> {
            let file = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(source).map_err(Error::from)?);
            Ok(Counted { file, done: &done, total, cb: progress, ctx, cancelled: &cancelled })
        };
        let stop = || Fail(FbStatus::Cancelled, "cancelled".into());
        let staged = match disk::stage_file(&dir, &tree, &parent, &name, open()?) {
            Ok(staged) => staged,
            Err(_) if cancelled.get() => return Err(stop()),
            Err(e) => return Err(e.into()),
        };
        let same = staged.matches(&tree, open()?);
        if cancelled.get() {
            staged.discard();
            return Err(stop());
        }
        match same {
            Ok(true) => {}
            Ok(false) => {
                staged.discard();
                return Err(Fail(FbStatus::Integrity, format!("the encrypted copy of {name} did not match the original")));
            }
            Err(e) => {
                staged.discard();
                return Err(e.into());
            }
        }
        let i = lock(vault);
        if !std::sync::Arc::ptr_eq(&i.tree, &tree) {
            // The vault's keys changed meanwhile (a re-key or format change): start again.
            staged.discard();
            return Err(Fail(FbStatus::Invalid, "the vault changed while the file was being added; add it again".into()));
        }
        Ok(disk::commit_staged(&i.dir, &i.tree, &parent, &name, staged, true)?)
    })
}

/// Make a folder, and any missing folders above it.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_mkdir(v: *const FbVault, path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let mut id = ROOT_DIR_ID;
        for part in Tree::split(unsafe { s(path)? }) {
            id = match disk::child_dir(&i.dir, &i.tree, &id, part)? {
                Some(c) => c,
                None => {
                    if let Some((n, _)) = disk::find_ignore_case(&i.dir, &i.tree, &id, part)? {
                        return Err(Fail(FbStatus::AlreadyExists, format!("already exists: {n}")));
                    }
                    disk::mkdir(&i.dir, &i.tree, &id, part)?
                }
            };
        }
        Ok(())
    })
}

/// List a folder as JSON: [{"name","dir":bool,"size":plain bytes,"modified":unix seconds}], sorted by name.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_list(v: *const FbVault, path: *const c_char, json_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let id = folder(&i, unsafe { s(path)? })?;
        let storage = disk::storage(&i.dir, &i.tree, &id);
        let mut rows = vec![];
        for (name, kind, enc) in disk::list(&i.dir, &i.tree, &id)? {
            let meta = std::fs::metadata(storage.join(&enc)).ok();
            let modified = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let size = match kind {
                EntryKind::File => disk::file_size(&i.dir, &i.tree, &id, &enc).unwrap_or(0),
                EntryKind::Folder => 0,
            };
            rows.push(serde_json::json!({"name": name, "dir": kind == EntryKind::Folder, "size": size, "modified": modified}));
        }
        out(json_out, to_c(&serde_json::Value::Array(rows).to_string()))
    })
}

/// One item as JSON: {"dir":bool,"size":n,"modified":unix seconds}. "" is the top folder.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_stat(v: *const FbVault, path: *const c_char, json_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let path = unsafe { s(path)? };
        let (url, dir, size) = if Tree::split(path).is_empty() {
            (disk::storage(&i.dir, &i.tree, &ROOT_DIR_ID), true, 0)
        } else {
            let (parent, name) = parent_and_name(&i, path)?;
            let enc = i.tree.names().encrypt(&parent, name)?;
            if !disk::list(&i.dir, &i.tree, &parent)?.iter().any(|(_, _, e)| *e == enc) {
                return Err(Fail(FbStatus::NotFound, format!("not found: {path}")));
            }
            let url = disk::storage(&i.dir, &i.tree, &parent).join(&enc);
            let dir = url.is_dir();
            let size = if dir { 0 } else { disk::file_size(&i.dir, &i.tree, &parent, &enc)? };
            (url, dir, size)
        };
        let modified = std::fs::metadata(&url)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        out(json_out, to_c(&serde_json::json!({"dir": dir, "size": size, "modified": modified}).to_string()))
    })
}

/// Delete a file or a folder with everything in it.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_remove(v: *const FbVault, path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (parent, name) = parent_and_name(&i, unsafe { s(path)? })?;
        Ok(disk::remove(&i.dir, &i.tree, &parent, name)?)
    })
}

/// Rename and/or move.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_move(v: *const FbVault, from: *const c_char, to: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (fp, fname) = parent_and_name(&i, unsafe { s(from)? })?;
        let (tp, tname) = parent_and_name(&i, unsafe { s(to)? })?;
        Ok(disk::rename(&i.dir, &i.tree, &fp, fname, &tp, tname)?)
    })
}

/// Nuke (secure delete) a file or folder.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_nuke(v: *const FbVault, path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (parent, name) = parent_and_name(&i, unsafe { s(path)? })?;
        Ok(nuke::nuke_entry(&i.dir, &i.tree, &parent, name)?)
    })
}

/// Nuke a whole vault folder (needs no keys; the app asks for the password first).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_nuke_vault(dir: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || Ok(nuke::nuke_vault(Path::new(unsafe { s(dir)? }))?))
}

/// Shred one file outside a vault (decrypted temporary copies).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_shred_file(path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || Ok(nuke::shred_file(Path::new(unsafe { s(path)? }))?))
}

/// Shred a folder outside a vault, with everything in it.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_shred_dir(path: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || Ok(nuke::shred_dir(Path::new(unsafe { s(path)? }))?))
}

// ---------------------------------------------------------------------------
// Password, recovery key, members

/// Set a new password (and cost). Writes the config.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_change_password(
    v: *const FbVault,
    new_password: *const c_char,
    m_kib: u32,
    t: u32,
    p: u32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let (pw, c) = (unsafe { s(new_password)? }, cost(m_kib, t, p));
        let i = &mut *i;
        if safety::has_extra(&i.dir) && i.vault.password_cost() == Some(c) {
            // Safety passwords: keep the salt and cost so they keep working (safety.rs).
            return match safety::change_password(&i.dir, &mut i.vault, pw, i.local.as_ref())? {
                safety::SetResult::Done => Ok(()),
                _ => Err(invalid("safety: same as a safety password")),
            };
        }
        i.vault.change_password(pw, c)?;
        store::save_config_local(&i.dir, &i.vault, i.local.as_ref())?;
        safety::password_slot_changed(&i.dir, &i.vault)?;
        Ok(())
    })
}

/// Check the password, then re-make its slot with a new cost. Writes the config.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_set_password_cost(
    v: *const FbVault,
    password: *const c_char,
    m_kib: u32,
    t: u32,
    p: u32,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        i.vault.set_password_cost(unsafe { s(password)? }, cost(m_kib, t, p))?;
        store::save_config_local(&i.dir, &i.vault, i.local.as_ref())?;
        // A new salt and cost: the safety passwords can't open any more and are turned off.
        safety::password_slot_changed(&i.dir, &i.vault)?;
        Ok(())
    })
}

/// 1 if `password` is this vault's password.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_check_password(v: *const FbVault, password: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        Ok(i.vault.check_password(unsafe { s(password)? })?)
    })
}

/// A new recovery key for the same master key (files are not re-encrypted). Writes the config.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_reset_recovery_key(v: *const FbVault, key_out: *mut *mut c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let k = i.vault.reset_recovery_key()?;
        store::save_config_local(&i.dir, &i.vault, i.local.as_ref())?;
        out(key_out, to_c(&k))
    })
}

/// Give a teammate access (their public keys, base64). Writes the config. `id_out` gets their ID.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_add_member(
    v: *const FbVault,
    name: *const c_char,
    x25519_b64: *const c_char,
    mlkem1024_b64: *const c_char,
    id_out: *mut *mut c_char,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let mut i = lock(unsafe { handle(v)? });
        let public = PublicIdentity { x25519: unsafe { s(x25519_b64)? }.into(), mlkem1024: unsafe { s(mlkem1024_b64)? }.into() };
        let id = i.vault.add_member(unsafe { s(name)? }, public)?;
        store::save_config(&i.dir, &i.vault)?;
        out(id_out, to_c(&id))
    })
}

// ---------------------------------------------------------------------------
// Re-key (VAULT_FORMAT.md 7)

/// Progress callback: (context, files done, files in all).
pub type FbProgress = Option<extern "C" fn(*mut c_void, u64, u64)>;

struct Ctx(*mut c_void);
unsafe impl Send for Ctx {}

fn reporter(cb: FbProgress, ctx: *mut c_void) -> impl FnMut(Progress) {
    let c = Ctx(ctx);
    move |p: Progress| {
        if let Some(f) = cb {
            f(c.0, p.done, p.total)
        }
    }
}

/// Step 1: check the password and make the new keys (nothing is written). `new_password` may be
/// null (keep it); `drop_member_id` may be null (or a member ID to remove). `recovery_key_out`
/// gets the new recovery key when `new_recovery` is 1 (show it, then call `fb_rekey_run`).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_rekey_prepare(
    v: *const FbVault,
    password: *const c_char,
    new_password: *const c_char,
    m_kib: u32,
    t: u32,
    p: u32,
    new_recovery: i32,
    drop_member_id: *const c_char,
    new_vault_out: *mut *mut FbVault,
    recovery_key_out: *mut *mut c_char,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let i = lock(unsafe { handle(v)? });
        let (pw, np, drop) = unsafe { (s(password)?, opt_s(new_password)?, opt_s(drop_member_id)?) };
        let (nv, rk) = match drop {
            Some(id) => (i.vault.rekeyed_without_member(id, pw, cost(m_kib, t, p))?, None),
            None => i.vault.rekeyed(pw, np, cost(m_kib, t, p), new_recovery != 0)?,
        };
        if !recovery_key_out.is_null() {
            out(recovery_key_out, rk.map(|k| to_c(&k)).unwrap_or(std::ptr::null_mut()))?;
        }
        out(new_vault_out, boxed(i.dir.clone(), nv, i.local.clone()))
    })
}

/// Step 2: re-encrypt everything with the new keys and commit. `new_vault` (from step 1) is
/// consumed; on success `v` itself now holds the re-keyed vault.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_rekey_run(
    v: *const FbVault,
    new_vault: *mut FbVault,
    progress: FbProgress,
    ctx: *mut c_void,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        if new_vault.is_null() {
            return Err(invalid("missing new vault"));
        }
        let new = unsafe { Box::from_raw(new_vault) }.inner.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut i = lock(unsafe { handle(v)? });
        let Inner { dir, vault, local, .. } = &mut *i;
        let mut rep = reporter(progress, ctx);
        let done = store::rekey(dir, vault, new.vault, local.as_ref(), &mut rep)?;
        i.vault = done;
        i.reset_tree();
        Ok(())
    })
}

/// 1 if an interrupted re-key waits at `dir`.
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_rekey_pending(dir: *const c_char) -> i32 {
    unsafe { s(dir) }.map(|d| store::rekey_pending(Path::new(d)) as i32).unwrap_or(0)
}

/// Finish an interrupted re-key with the password (or the recovery key) of the re-keyed vault.
/// FB_BAD_CREDENTIALS means these are not its new credentials (perhaps the old password).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_rekey_resume(
    dir: *const c_char,
    password: *const c_char,
    recovery_key: *const c_char,
    local_dir: *const c_char,
    progress: FbProgress,
    ctx: *mut c_void,
    vault_out: *mut *mut FbVault,
    err: *mut *mut c_char,
) -> FbStatus {
    guard(err, || {
        let (dir, pw, rk, local) =
            unsafe { (PathBuf::from(s(dir)?), opt_s(password)?, opt_s(recovery_key)?, local_of(opt_s(local_dir)?)) };
        let new = store::rekey_unlock(&dir, pw, rk)?;
        let mut rep = reporter(progress, ctx);
        let v = store::rekey_resume(&dir, new, local.as_ref(), &mut rep)?;
        out(vault_out, boxed(dir, v, local))
    })
}

/// Roll back an interrupted re-key (needs no keys).
/// # Safety
/// Follows the safety rules at the top of this file.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fb_rekey_cancel(dir: *const c_char, err: *mut *mut c_char) -> FbStatus {
    guard(err, || Ok(store::rekey_cancel(Path::new(unsafe { s(dir)? }))?))
}
