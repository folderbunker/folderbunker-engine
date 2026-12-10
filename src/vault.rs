//! The vault: its config file (`vault.fbk.json`) and its keys.
//!
//! One random 256-bit master key per key epoch. It is stored only in
//! wrapped form, once per way to unlock:
//!   * password slot  - Argon2id(password) -> AES-256-GCM
//!   * recovery slot  - hybrid wrap to an identity derived from the recovery key
//!   * member slots   - hybrid wrap to each team member's FolderBunker ID
//! From the master key we derive the content key (file keys) and the name key.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::hybrid::{HybridWrap, Identity, PublicIdentity};
use crate::names::NameCipher;
use crate::util::{b64, b64url, hkdf, open, random, seal, to_array, unb64};
use crate::{Error, Result, FORMAT_VERSION};

pub const CONFIG_FILE: &str = "vault.fbk.json";
const INFO_CONTENT: &[u8] = b"FolderBunker v1 content key";
const INFO_NAMES: &[u8] = b"FolderBunker v1 name key";
const INFO_DIR_PATH: &[u8] = b"FolderBunker v1 dir path key";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultConfig {
    pub format: u32,
    pub vault_id: String,
    pub key_epoch: u32,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub password: Option<PasswordSlot>,
    pub recovery: RecoverySlot,
    #[serde(default)]
    pub members: Vec<MemberSlot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasswordSlot {
    pub kdf: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
    pub sealed: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoverySlot {
    pub public: PublicIdentity,
    pub wrap: HybridWrap,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberSlot {
    /// FolderBunker ID (fingerprint of the public keys).
    pub id: String,
    pub name: String,
    pub public: PublicIdentity,
    pub wrap: HybridWrap,
}

/// Argon2id cost. Stored in the vault so every app uses the same values,
/// and a vault always opens with the values it was made with (VAULT_FORMAT.md 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfCost {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Largest memory cost an app accepts from a vault file (4 GiB), so a damaged or
/// tampered config can't ask for an absurd amount (VAULT_FORMAT.md 3.4.3).
pub const MAX_M_KIB: u32 = 4 * 1024 * 1024;

impl KdfCost {
    /// "Standard" (the default for new vaults): 1 GiB, 2 passes, 4 lanes.
    pub const STANDARD: KdfCost = KdfCost { m_kib: 1024 * 1024, t: 2, p: 4 };
    /// "Maximum" (optional setting): 2 GiB, 2 passes, 4 lanes.
    pub const MAXIMUM: KdfCost = KdfCost { m_kib: 2 * 1024 * 1024, t: 2, p: 4 };
    /// What vaults made before 2026-12-08 use: 256 MiB, 3 passes, 4 lanes.
    pub const LEGACY: KdfCost = KdfCost { m_kib: 256 * 1024, t: 3, p: 4 };

    /// Memory the hash needs, in bytes.
    pub fn memory_bytes(&self) -> u64 {
        self.m_kib as u64 * 1024
    }

    /// True if this cost is weaker than `other` (less memory, or the same memory and fewer passes).
    /// Used to strengthen an older vault on unlock; a vault is never weakened automatically.
    pub fn weaker_than(&self, other: &KdfCost) -> bool {
        self.m_kib < other.m_kib || (self.m_kib == other.m_kib && self.t < other.t)
    }

    /// Rule of thumb for creating or strengthening a vault on this computer: the hash
    /// may use at most half of the installed memory (VAULT_FORMAT.md 3.4.4).
    pub fn fits_in(&self, total_ram_bytes: u64) -> bool {
        self.memory_bytes().saturating_mul(2) <= total_ram_bytes
    }
}

impl Default for KdfCost {
    /// Standard: 1 GiB, 2 passes, 4 lanes. About 2 s on a typical laptop.
    fn default() -> Self {
        KdfCost::STANDARD
    }
}

/// An unlocked vault (holds the master key in memory; wiped on drop).
pub struct Vault {
    pub config: VaultConfig,
    master: Zeroizing<[u8; 32]>,
}

/// What `create` hands back: the vault and the recovery key to show the user once.
pub struct Created {
    pub vault: Vault,
    pub recovery_key: Zeroizing<String>,
}

/// After removing a member: the old content key, so the app can re-encrypt
/// every file with the new one.
pub struct Rotation {
    pub old_content_key: Zeroizing<[u8; 32]>,
}

fn slot_aad(vault_id: &str, epoch: u32, kind: &str) -> Vec<u8> {
    format!("FolderBunker v1 vault {vault_id} epoch {epoch} slot {kind}").into_bytes()
}

fn password_kek(password: &str, salt: &[u8], cost: KdfCost) -> Result<Zeroizing<[u8; 32]>> {
    if cost.m_kib > MAX_M_KIB {
        return Err(Error::Invalid(format!("password memory cost {} KiB is above the 4 GiB limit", cost.m_kib)));
    }
    let params = Params::new(cost.m_kib, cost.t, cost.p, Some(32))
        .map_err(|e| Error::Invalid(format!("argon2 params: {e}")))?;
    // Ask for the memory ourselves, so a computer that can't spare it gets a clear
    // error instead of the app being stopped by the out-of-memory handler.
    let blocks = params.block_count();
    let mut memory: Vec<Block> = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| Error::NotEnoughMemory(cost.memory_bytes().div_ceil(1024 * 1024)))?;
    memory.resize(blocks, Block::default());
    let mut out = Zeroizing::new([0u8; 32]);
    let r = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into_with_memory(
        password.as_bytes(),
        salt,
        out.as_mut(),
        &mut memory,
    );
    memory.iter_mut().for_each(zeroize::Zeroize::zeroize);
    r.map_err(|e| Error::Invalid(format!("argon2: {e}")))?;
    Ok(out)
}

impl Vault {
    /// Make a new vault protected by `password`. Returns the recovery key too.
    pub fn create(password: &str, cost: KdfCost) -> Result<Created> {
        let master = Zeroizing::new(random::<32>());
        let recovery_seed = Zeroizing::new(random::<32>());
        let recovery = Identity::from_seed(*recovery_seed);
        let vault_id = b64url(&random::<16>());
        let mut config = VaultConfig {
            format: FORMAT_VERSION,
            vault_id: vault_id.clone(),
            key_epoch: 1,
            password: None,
            recovery: RecoverySlot {
                public: recovery.public().clone(),
                wrap: recovery.public().wrap(master.as_slice(), &slot_aad(&vault_id, 1, "recovery"))?,
            },
            members: vec![],
        };
        config.password = Some(Self::make_password_slot(&config, &master, password, cost)?);
        Ok(Created {
            vault: Vault { config, master },
            recovery_key: Zeroizing::new(encode_recovery_key(&recovery_seed)),
        })
    }

    fn make_password_slot(c: &VaultConfig, master: &[u8; 32], password: &str, cost: KdfCost) -> Result<PasswordSlot> {
        let salt = random::<16>();
        let kek = password_kek(password, &salt, cost)?;
        Ok(PasswordSlot {
            kdf: "argon2id".into(),
            m_kib: cost.m_kib,
            t: cost.t,
            p: cost.p,
            salt: b64(&salt),
            sealed: b64(&seal(&kek, master, &slot_aad(&c.vault_id, c.key_epoch, "password"))),
        })
    }

    fn check_version(c: &VaultConfig) -> Result<()> {
        if c.format > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(c.format));
        }
        Ok(())
    }

    pub fn unlock_with_password(config: VaultConfig, password: &str) -> Result<Vault> {
        Self::check_version(&config)?;
        let slot = config.password.as_ref().ok_or(Error::BadCredentials)?;
        if slot.kdf != "argon2id" {
            return Err(Error::Invalid(format!("unknown kdf {}", slot.kdf)));
        }
        let cost = KdfCost { m_kib: slot.m_kib, t: slot.t, p: slot.p };
        let kek = password_kek(password, &unb64(&slot.salt)?, cost)?;
        let aad = slot_aad(&config.vault_id, config.key_epoch, "password");
        let m = open(&kek, &unb64(&slot.sealed)?, &aad, Error::BadCredentials)?;
        Ok(Vault { master: Zeroizing::new(to_array(&m)?), config })
    }

    pub fn unlock_with_recovery_key(config: VaultConfig, recovery_key: &str) -> Result<Vault> {
        Self::check_version(&config)?;
        let id = Identity::from_seed(decode_recovery_key(recovery_key)?);
        let aad = slot_aad(&config.vault_id, config.key_epoch, "recovery");
        let m = id.unwrap(&config.recovery.wrap, &aad)?;
        Ok(Vault { master: Zeroizing::new(to_array(&m)?), config })
    }

    pub fn unlock_as_member(config: VaultConfig, me: &Identity) -> Result<Vault> {
        Self::check_version(&config)?;
        let my_id = me.public().fingerprint()?;
        let slot = config
            .members
            .iter()
            .find(|m| m.id == my_id)
            .ok_or_else(|| Error::NoSuchMember(my_id.clone()))?;
        let aad = slot_aad(&config.vault_id, config.key_epoch, &format!("member {my_id}"));
        let m = me.unwrap(&slot.wrap, &aad)?;
        Ok(Vault { master: Zeroizing::new(to_array(&m)?), config })
    }

    /// Re-open a vault from a master key the app kept, for example one wrapped by the
    /// device's hardware keystore for biometric unlock. The key is not checked
    /// here; use `store::unlock_with_master_key`, which checks it against the vault on disk.
    pub fn from_master_key(config: VaultConfig, master: &[u8; 32]) -> Result<Vault> {
        Self::check_version(&config)?;
        Ok(Vault { master: Zeroizing::new(*master), config })
    }

    /// A copy of the master key, for an app that keeps it in a hardware-protected store.
    pub fn master_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.master)
    }

    pub fn content_key(&self) -> [u8; 32] {
        hkdf(self.master.as_slice(), INFO_CONTENT)
    }

    pub fn name_cipher(&self) -> NameCipher {
        NameCipher::new(hkdf(self.master.as_slice(), INFO_NAMES))
    }

    /// Maps folder ids to where their contents are stored.
    pub fn tree(&self) -> crate::tree::Tree {
        crate::tree::Tree::new(hkdf(self.master.as_slice(), INFO_DIR_PATH), self.content_key(), self.name_cipher())
    }

    /// The Argon2id cost of this vault's password slot, if it has one.
    pub fn password_cost(&self) -> Option<KdfCost> {
        self.config.password.as_ref().map(|s| KdfCost { m_kib: s.m_kib, t: s.t, p: s.p })
    }

    /// True if the password slot is weaker than `wanted` (VAULT_FORMAT.md 3.4.5).
    pub fn password_weaker_than(&self, wanted: &KdfCost) -> bool {
        self.password_cost().is_some_and(|c| c.weaker_than(wanted))
    }

    /// Re-make the password slot with the same password and a new cost (new salt, same
    /// master key, so no file needs re-encrypting). Checks the password first.
    pub fn set_password_cost(&mut self, password: &str, cost: KdfCost) -> Result<()> {
        Vault::unlock_with_password(self.config.clone(), password)?;
        self.change_password(password, cost)
    }

    pub fn change_password(&mut self, new_password: &str, cost: KdfCost) -> Result<()> {
        self.config.password = Some(Self::make_password_slot(&self.config, &self.master, new_password, cost)?);
        Ok(())
    }

    /// Give a teammate access. Returns their FolderBunker ID.
    pub fn add_member(&mut self, name: &str, public: PublicIdentity) -> Result<String> {
        let id = public.fingerprint()?;
        if self.config.members.iter().any(|m| m.id == id) {
            return Ok(id);
        }
        let aad = slot_aad(&self.config.vault_id, self.config.key_epoch, &format!("member {id}"));
        let wrap = public.wrap(self.master.as_slice(), &aad)?;
        self.config.members.push(MemberSlot { id: id.clone(), name: name.into(), public, wrap });
        Ok(id)
    }

    /// Remove a teammate: a new master key is made and given only to the
    /// remaining unlock methods. The caller must then re-encrypt every file
    /// (old content key in the returned `Rotation`) so old copies of keys are useless.
    /// `password` is needed to re-create the password slot; pass `None` to drop it.
    pub fn remove_member(&mut self, id: &str, password: Option<&str>, cost: KdfCost) -> Result<Rotation> {
        if !self.config.members.iter().any(|m| m.id == id) {
            return Err(Error::NoSuchMember(id.into()));
        }
        let old_content_key = Zeroizing::new(self.content_key());
        let new_master = Zeroizing::new(random::<32>());
        let epoch = self.config.key_epoch + 1;
        let vid = self.config.vault_id.clone();
        let mut members = vec![];
        for m in self.config.members.iter().filter(|m| m.id != id) {
            let aad = slot_aad(&vid, epoch, &format!("member {}", m.id));
            members.push(MemberSlot { wrap: m.public.wrap(new_master.as_slice(), &aad)?, ..m.clone() });
        }
        let recovery_wrap = self
            .config
            .recovery
            .public
            .wrap(new_master.as_slice(), &slot_aad(&vid, epoch, "recovery"))?;
        self.config.key_epoch = epoch;
        self.config.members = members;
        self.config.recovery.wrap = recovery_wrap;
        self.master = new_master;
        self.config.password = match password {
            Some(p) => Some(Self::make_password_slot(&self.config, &self.master, p, cost)?),
            None => None,
        };
        Ok(Rotation { old_content_key })
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.config)?)
    }
}

pub fn parse_config(json: &str) -> Result<VaultConfig> {
    Ok(serde_json::from_str(json)?)
}

// Recovery key: 32 bytes as RFC 4648 base32 (no padding), "FB-" prefix,
// groups of 4 characters separated by "-". Case and spaces are ignored when typed.
use crate::util::B32;

pub fn encode_recovery_key(seed: &[u8; 32]) -> String {
    let s = crate::util::base32(seed);
    let groups: Vec<String> = s.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into()).collect();
    format!("FB-{}", groups.join("-"))
}

pub fn decode_recovery_key(text: &str) -> Result<[u8; 32]> {
    let mut clean: String = text
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\n' | '\r'))
        .collect();
    // 32 bytes = 52 base32 characters; drop the "FB" prefix if present.
    if clean.len() == 54 && clean.starts_with("FB") {
        clean.drain(..2);
    }
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::with_capacity(32);
    for c in clean.bytes() {
        let v = B32.iter().position(|&x| x == c).ok_or(Error::BadCredentials)? as u32;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    to_array(&out).map_err(|_| Error::BadCredentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfCost = KdfCost { m_kib: 1024, t: 1, p: 1 };

    #[test]
    fn password_and_recovery() {
        let c = Vault::create("correct horse", FAST).unwrap();
        let json = c.vault.to_json().unwrap();
        let key = c.vault.content_key();
        let v = Vault::unlock_with_password(parse_config(&json).unwrap(), "correct horse").unwrap();
        assert_eq!(v.content_key(), key);
        assert!(matches!(
            Vault::unlock_with_password(parse_config(&json).unwrap(), "wrong"),
            Err(Error::BadCredentials)
        ));
        let typed = c.recovery_key.to_lowercase().replace('-', " ");
        let v = Vault::unlock_with_recovery_key(parse_config(&json).unwrap(), &typed).unwrap();
        assert_eq!(v.content_key(), key);
    }

    #[test]
    fn members_and_removal() {
        let mut v = Vault::create("pw", FAST).unwrap().vault;
        let alice = Identity::generate();
        let bob = Identity::generate();
        v.add_member("Alice", alice.public().clone()).unwrap();
        let bob_id = v.add_member("Bob", bob.public().clone()).unwrap();
        let old_json = v.to_json().unwrap();
        assert!(Vault::unlock_as_member(parse_config(&old_json).unwrap(), &bob).is_ok());

        let rot = v.remove_member(&bob_id, Some("pw"), FAST).unwrap();
        assert_ne!(*rot.old_content_key, v.content_key());
        let json = v.to_json().unwrap();
        assert!(Vault::unlock_as_member(parse_config(&json).unwrap(), &bob).is_err());
        let a = Vault::unlock_as_member(parse_config(&json).unwrap(), &alice).unwrap();
        assert_eq!(a.content_key(), v.content_key());
        assert!(Vault::unlock_with_password(parse_config(&json).unwrap(), "pw").is_ok());
    }

    #[test]
    fn newer_format_refused() {
        let c = Vault::create("pw", FAST).unwrap();
        let mut cfg = c.vault.config.clone();
        cfg.format = 99;
        assert!(matches!(Vault::unlock_with_password(cfg, "pw"), Err(Error::UnsupportedVersion(99))));
    }

    #[test]
    fn strengthen_password_cost() {
        let weak = KdfCost { m_kib: 1024, t: 1, p: 1 };
        let strong = KdfCost { m_kib: 2048, t: 1, p: 1 };
        let mut v = Vault::create("pw", weak).unwrap().vault;
        let key = v.content_key();
        assert!(v.password_weaker_than(&strong));
        assert!(!v.password_weaker_than(&weak));
        assert!(matches!(v.set_password_cost("wrong", strong), Err(Error::BadCredentials)));
        v.set_password_cost("pw", strong).unwrap();
        assert_eq!(v.password_cost(), Some(strong));
        let json = v.to_json().unwrap();
        assert!(json.contains("\"m_kib\": 2048"));
        let again = Vault::unlock_with_password(parse_config(&json).unwrap(), "pw").unwrap();
        assert_eq!(again.content_key(), key);
    }

    #[test]
    fn presets() {
        assert_eq!(KdfCost::default(), KdfCost::STANDARD);
        assert_eq!(KdfCost::STANDARD.memory_bytes(), 1 << 30);
        assert_eq!(KdfCost::MAXIMUM.memory_bytes(), 2 << 30);
        assert!(KdfCost::LEGACY.weaker_than(&KdfCost::STANDARD));
        assert!(KdfCost::STANDARD.weaker_than(&KdfCost::MAXIMUM));
        assert!(!KdfCost::MAXIMUM.weaker_than(&KdfCost::STANDARD));
        assert!(KdfCost::MAXIMUM.fits_in(4 << 30));
        assert!(!KdfCost::MAXIMUM.fits_in(3 << 30));
    }

    #[test]
    fn absurd_memory_refused() {
        let c = Vault::create("pw", FAST).unwrap();
        let mut cfg = c.vault.config.clone();
        cfg.password.as_mut().unwrap().m_kib = u32::MAX;
        assert!(matches!(Vault::unlock_with_password(cfg, "pw"), Err(Error::Invalid(_))));
    }

    #[test]
    fn recovery_key_codec() {
        let seed = [0xABu8; 32];
        assert_eq!(decode_recovery_key(&encode_recovery_key(&seed)).unwrap(), seed);
    }
}
