//! Loading and saving a vault folder on disk.

use std::fs;
use std::path::Path;

use crate::tree::disk;
use crate::vault::{parse_config, Created, KdfCost, Vault, VaultConfig, CONFIG_FILE};
use crate::{Error, Result};

/// Is there a vault in this folder?
pub fn is_vault(dir: &Path) -> bool {
    dir.join(CONFIG_FILE).is_file()
}

/// Make a new vault in `dir` (which must be empty or not exist yet).
pub fn create(dir: &Path, password: &str, cost: KdfCost) -> Result<Created> {
    if dir.exists() && fs::read_dir(dir)?.next().is_some() {
        return Err(Error::Invalid("please choose an empty folder for the new vault".into()));
    }
    fs::create_dir_all(dir)?;
    let c = Vault::create(password, cost)?;
    disk::init_root(dir, &c.vault.tree())?;
    save_config(dir, &c.vault)?;
    Ok(c)
}

/// Read the config, after finishing or rolling back an interrupted re-key (VAULT_FORMAT.md 3.11).
pub fn load_config(dir: &Path) -> Result<VaultConfig> {
    repair_interrupted_rekey(dir)?;
    parse_config(&fs::read_to_string(dir.join(CONFIG_FILE))?)
}

/// Write the config atomically (temporary file, then rename).
pub fn save_config(dir: &Path, v: &Vault) -> Result<()> {
    let tmp = dir.join(format!("{CONFIG_FILE}.tmp"));
    fs::write(&tmp, v.to_json()?)?;
    fs::rename(&tmp, dir.join(CONFIG_FILE))?;
    Ok(())
}

/// Open the vault in `dir` with a master key kept by the app (see `Vault::from_master_key`).
/// The key is checked by opening the top folder's sealed id (`dirid.fbid`, VAULT_FORMAT.md 4A.5);
/// a wrong or outdated key gives `BadCredentials`.
pub fn unlock_with_master_key(dir: &Path, master: &[u8; 32]) -> Result<Vault> {
    let v = Vault::from_master_key(load_config(dir)?, master)?;
    let t = v.tree();
    // A wrong key points at a storage directory that does not exist.
    let p = disk::storage(dir, &t, &crate::tree::ROOT_DIR_ID).join(crate::tree::SELF_ID_FILE);
    let sealed = match fs::read(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::BadCredentials),
        Err(e) => return Err(e.into()),
    };
    match t.open_self_id(&sealed) {
        Ok(id) if id == crate::tree::ROOT_DIR_ID => Ok(v),
        _ => Err(Error::BadCredentials),
    }
}

/// VAULT_FORMAT.md 3.11.
pub fn repair_interrupted_rekey(dir: &Path) -> Result<()> {
    let next_cfg = dir.join(format!("{CONFIG_FILE}.next"));
    let d = dir.join("d");
    let d_next = dir.join("d.next");
    let d_old = dir.join("d.old");
    if next_cfg.exists() {
        // Commit never happened: roll back.
        if d_next.exists() {
            fs::remove_dir_all(&d_next)?;
        }
        fs::remove_file(&next_cfg)?;
    } else if d_next.exists() {
        // Committed: finish the swap.
        if d.exists() {
            if d_old.exists() {
                fs::remove_dir_all(&d_old)?;
            }
            fs::rename(&d, &d_old)?;
        }
        fs::rename(&d_next, &d)?;
    }
    if d_old.exists() {
        fs::remove_dir_all(&d_old)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_rules() {
        let dir = std::env::temp_dir().join(format!("fbstore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("d/old")).unwrap();
        fs::create_dir_all(dir.join("d.next/new")).unwrap();
        fs::write(dir.join(CONFIG_FILE), "{}").unwrap();
        // Not committed: roll back.
        fs::write(dir.join(format!("{CONFIG_FILE}.next")), "{}").unwrap();
        repair_interrupted_rekey(&dir).unwrap();
        assert!(dir.join("d/old").exists() && !dir.join("d.next").exists());
        // Committed: finish.
        fs::create_dir_all(dir.join("d.next/new")).unwrap();
        repair_interrupted_rekey(&dir).unwrap();
        assert!(dir.join("d/new").exists() && !dir.join("d.old").exists() && !dir.join("d.next").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn master_key_unlock() {
        let dir = std::env::temp_dir().join(format!("fbstore3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let c = create(&dir, "pw", KdfCost { m_kib: 1024, t: 1, p: 1 }).unwrap();
        let key = c.vault.master_key();
        assert!(unlock_with_master_key(&dir, &key).is_ok());
        assert!(matches!(unlock_with_master_key(&dir, &[7u8; 32]), Err(Error::BadCredentials)));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_refuses_non_empty() {
        let dir = std::env::temp_dir().join(format!("fbstore2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x"), "x").unwrap();
        assert!(create(&dir, "pw", KdfCost { m_kib: 1024, t: 1, p: 1 }).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
