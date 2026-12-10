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

pub struct NameCipher {
    key: [u8; 64],
}

impl NameCipher {
    pub fn new(key: [u8; 64]) -> Self {
        NameCipher { key }
    }

    /// Encrypt a plain name (normalized to Unicode NFC first) for the given folder.
    pub fn encrypt(&self, dir_id: &[u8; 16], name: &str) -> Result<String> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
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
        String::from_utf8(pt).map_err(|_| Error::Tampered)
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
    fn roundtrip_and_folder_binding() {
        let nc = NameCipher::new([9u8; 64]);
        let e = nc.encrypt(&ROOT_DIR_ID, "Rapor 2026 – Şirket.pdf").unwrap();
        assert!(e.ends_with(SUFFIX));
        assert_eq!(nc.decrypt(&ROOT_DIR_ID, &e).unwrap(), "Rapor 2026 – Şirket.pdf");
        assert_eq!(e, nc.encrypt(&ROOT_DIR_ID, "Rapor 2026 – Şirket.pdf").unwrap());
        assert!(nc.decrypt(&[1u8; 16], &e).is_err());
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
