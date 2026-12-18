use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("wrong password or recovery key")]
    BadCredentials,
    #[error("the data has been modified or is corrupted")]
    Tampered,
    #[error("this vault uses format version {0}; please update FolderBunker")]
    UnsupportedVersion(u32),
    /// A new password is shorter than the minimum (VAULT_FORMAT.md 3.4.7).
    #[error("the new password needs at least {0} characters")]
    WeakPassword(usize),
    #[error("invalid vault data: {0}")]
    Invalid(String),
    /// Argon2id could not get the memory it needs (VAULT_FORMAT.md 3.4.4).
    #[error("this vault's password protection needs {0} MB of free memory and this computer couldn't spare it right now. Close some apps and try again, or unlock with your recovery key")]
    NotEnoughMemory(u64),
    /// Format 2: the file is not the version its folder manifest lists (an older or swapped copy).
    #[error("this file was changed outside FolderBunker: it is an older or swapped version")]
    Changed,
    /// Format 2: the manifests or state file do not match the vault (VAULT_FORMAT.md 6).
    #[error("integrity check failed: {0}")]
    Integrity(String),
    /// Format 2: the config's MAC does not match (VAULT_FORMAT.md 6.2).
    #[error("the vault's settings file was changed outside FolderBunker")]
    ConfigTampered,
    /// A re-key was interrupted and must be resumed or cancelled first (VAULT_FORMAT.md 7).
    #[error("a re-key of this vault was interrupted; resume or cancel it first")]
    RekeyPending,
    #[error("member not found: {0}")]
    NoSuchMember(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
