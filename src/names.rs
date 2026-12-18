//! File and folder name encryption.
//!
//! Names are encrypted with AES-256-SIV (deterministic: the same name in the
//! same folder always gives the same encrypted name, so files can be looked up
//! without decrypting the whole folder). The folder's 16-byte id is bound in
//! as associated data, so an encrypted name cannot be moved to another folder.

use aes_siv::aead::KeyInit;
use aes_siv::siv::Aes256Siv;
use unicode_normalization::UnicodeNormalization;

use crate::util::{b64url, unb64url};
use crate::{Error, Result};

/// Suffix of an encrypted name on disk.
pub const SUFFIX: &str = ".fbn";

/// Folder id of the vault's top folder.
pub const ROOT_DIR_ID: [u8; 16] = [0u8; 16];

/// Longest encrypted name we write directly. Longer ones need the
/// long-name scheme (see VAULT_FORMAT.md, open item).
pub const MAX_ENCODED_LEN: usize = 220;

/// Wiped from memory when dropped.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct NameCipher {
    key: [u8; 64],
}

impl NameCipher {
    pub fn new(key: [u8; 64]) -> Self {
        NameCipher { key }
    }

    /// Encrypt a plain name (normalized to Unicode NFC first) for the given folder.
    pub fn encrypt(&self, dir_id: &[u8; 16], name: &str) -> Result<String> {
        if !is_safe_name(name) {
            return Err(Error::Invalid(format!("invalid file name: {name:?}")));
        }
        let nfc: String = name.nfc().collect();
        let mut siv = Aes256Siv::new((&self.key).into());
        let ct = siv
            .encrypt([dir_id.as_slice()], nfc.as_bytes())
            .map_err(|_| Error::Invalid("name encryption failed".into()))?;
        let out = format!("{}{SUFFIX}", b64url(&ct));
        if out.len() > MAX_ENCODED_LEN {
            return Err(Error::Invalid("file name too long (long-name support pending)".into()));
        }
        Ok(out)
    }

    /// Decrypt an encrypted name found in the given folder.
    pub fn decrypt(&self, dir_id: &[u8; 16], encrypted: &str) -> Result<String> {
        let body = encrypted
            .strip_suffix(SUFFIX)
            .ok_or_else(|| Error::Invalid("not an encrypted name".into()))?;
        let ct = unb64url(body)?;
        let mut siv = Aes256Siv::new((&self.key).into());
        let pt = siv
            .decrypt([dir_id.as_slice()], &ct)
            .map_err(|_| Error::Tampered)?;
        let name = String::from_utf8(pt).map_err(|_| Error::Tampered)?;
        // Only someone holding the vault key can make a name that decrypts, but
        // a shared vault (Family Vault) gives the key to several people. A name
        // like "../x" must never reach an app that joins it onto a real path.
        if !is_safe_name(&name) {
            return Err(Error::Tampered);
        }
        Ok(name)
    }
}

/// One path component: not empty, not "." or "..", no '/' and no NUL.
fn is_safe_name(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0'))
}

/// Where a decrypted `name` lands when written into the real folder `base`: always a direct child of
/// `base`. Software built on the engine should use this (or `windows_display_name`) before turning a
/// decrypted name into a path. Refuses names that are empty, ".", "..", hold a path separator or NUL,
/// or would leave `base` once the system reads them (on Windows, a drive or "\\" form, after the
/// same clean-up `windows_display_name` does).
pub fn confined_path(base: &std::path::Path, name: &str) -> Result<std::path::PathBuf> {
    use std::path::{Component, Path};
    if !is_safe_name(name) {
        return Err(Error::Tampered);
    }
    let shown = if cfg!(windows) { windows_display_name(name) } else { name.to_string() };
    let mut parts = Path::new(&shown).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(_)), None) => Ok(base.join(&shown)),
        _ => Err(Error::Invalid(format!("name {name:?} can't be used as a file name here"))),
    }
}

/// Windows cannot show some names that are legal on a Mac. Returns a
/// display-safe version for Windows; the real name stays encrypted untouched.
pub fn windows_display_name(name: &str) -> String {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 32 => '_',
            c => c,
        })
        .collect();
    if s.ends_with('.') || s.ends_with(' ') {
        s.pop();
        s.push('_');
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        s.insert(0, '_');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_path_stays_inside_its_folder() {
        let base = std::path::Path::new("out");
        assert_eq!(confined_path(base, "report.pdf").unwrap(), base.join("report.pdf"));
        for bad in ["", ".", "..", "../evil.txt", "a/b", "/etc/passwd", "x\0y"] {
            assert!(confined_path(base, bad).is_err(), "{bad:?}");
        }
        // On Windows a back-slash or drive form is cleaned up into one plain name, never a path.
        for odd in ["..\\evil.txt", "C:evil.txt", "C:\\Windows\\x.txt", "\\\\server\\share"] {
            match confined_path(base, odd) {
                Ok(p) => assert_eq!(p.parent(), Some(base), "{odd:?} -> {p:?}"),
                Err(_) => {}
            }
        }
    }

    #[test]
    fn roundtrip_and_folder_binding() {
        let nc = NameCipher::new([9u8; 64]);
        let e = nc.encrypt(&ROOT_DIR_ID, "Rapor 2026 – Şirket.pdf").unwrap();
        assert!(e.ends_with(SUFFIX));
        assert_eq!(nc.decrypt(&ROOT_DIR_ID, &e).unwrap(), "Rapor 2026 – Şirket.pdf");
        assert_eq!(e, nc.encrypt(&ROOT_DIR_ID, "Rapor 2026 – Şirket.pdf").unwrap());
        assert!(nc.decrypt(&[1u8; 16], &e).is_err());
    }

    #[test]
    fn unsafe_decrypted_names_are_refused() {
        // Build ciphertexts directly, as a key holder could, bypassing encrypt().
        let key = [7u8; 64];
        let nc = NameCipher::new(key);
        for bad in ["", ".", "..", "../escape", "a/b", "nul\0byte"] {
            let ct = Aes256Siv::new((&key).into()).encrypt([ROOT_DIR_ID.as_slice()], bad.as_bytes()).unwrap();
            let enc = format!("{}{SUFFIX}", b64url(&ct));
            assert!(matches!(nc.decrypt(&ROOT_DIR_ID, &enc), Err(Error::Tampered)), "{bad:?} accepted");
            assert!(nc.encrypt(&ROOT_DIR_ID, bad).is_err(), "{bad:?} encrypted");
        }
    }

    #[test]
    fn nfc_normalization() {
        let nc = NameCipher::new([1u8; 64]);
        let composed = "\u{00E7}.txt"; // ç
        let decomposed = "c\u{0327}.txt"; // c + combining cedilla (how macOS may store it)
        assert_eq!(
            nc.encrypt(&ROOT_DIR_ID, composed).unwrap(),
            nc.encrypt(&ROOT_DIR_ID, decomposed).unwrap()
        );
    }

    #[test]
    fn windows_names() {
        assert_eq!(windows_display_name("a:b?.txt"), "a_b_.txt");
        assert_eq!(windows_display_name("CON.txt"), "_CON.txt");
        assert_eq!(windows_display_name("notes."), "notes_");
    }
}
