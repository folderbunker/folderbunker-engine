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
    #[error("invalid vault data: {0}")]
    Invalid(String),
    /// Argon2id could not get the memory it needs (VAULT_FORMAT.md 3.4.4).
    #[error("this vault's password protection needs {0} MB of free memory and this computer couldn't spare it right now. Close some apps and try again, or unlock with your recovery key")]
    NotEnoughMemory(u64),
    #[error("member not found: {0}")]
    NoSuchMember(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
