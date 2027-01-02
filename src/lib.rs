//! FolderBunker core engine.
//!
//! Everything that touches keys or encrypted bytes lives here, so the
//! FolderBunker apps (Windows; the Mac app follows the same spec) share one implementation of
//! the vault format described in `docs/VAULT_FORMAT.md`.

pub mod bunker;
pub mod error;
pub mod file;
pub mod hybrid;
pub mod integrity;
pub mod local;
pub mod names;
pub mod nuke;
pub mod safety;
pub mod store;
pub mod tree;
pub mod vault;

mod util;

pub use error::{Error, Result};

/// Current vault format version written by this engine.
pub const FORMAT_VERSION: u32 = 2;
