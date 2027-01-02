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
const INFO_CONFIG_MAC: &[u8] = b"FolderBunker v2 config mac key";
const INFO_MANIFEST: &[u8] = b"FolderBunker v2 manifest key";
const INFO_PREVIOUS: &[u8] = b"FolderBunker v2 previous key";
const CONFIG_MAC_PREFIX: &[u8] = b"FolderBunker v2 config\0";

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
    /// Format 2, only while a re-key finishes: the previous epoch's master key, sealed under
    /// this epoch's (VAULT_FORMAT.md 7.3). Removed once the old data is gone.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub prev: Option<String>,
    /// Format 2: HMAC-SHA-256 over every other field (VAULT_FORMAT.md 6.2).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mac: Option<String>,
}

/// RFC 8785 style canonical JSON for the values a config holds (objects with sorted keys,
/// arrays, strings, integers, booleans, null), so every app computes the same MAC.
fn canonical(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string"));
                out.push(':');
                canonical(&m[k.as_str()], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).expect("scalar")),
    }
}

impl VaultConfig {
    /// The bytes the config MAC covers: a fixed prefix, then the config without `mac` as canonical JSON.
    pub fn mac_input(&self) -> Result<Vec<u8>> {
        let mut c = self.clone();
        c.mac = None;
        let mut s = String::new();
        canonical(&serde_json::to_value(&c)?, &mut s);
        let mut b = CONFIG_MAC_PREFIX.to_vec();
        b.extend_from_slice(s.as_bytes());
        Ok(b)
    }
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

/// Most passes a password slot may ask for, and most lanes. Every preset uses 2 to 4 passes.
pub const MAX_T: u32 = 16;
pub const MAX_P: u32 = 16;
/// Most total work (memory x passes, in KiB) a slot may ask for: four times the Maximum preset.
/// A crafted settings file could otherwise ask for years of hashing and hang whoever opens it.
pub const MAX_WORK_KIB: u64 = 4 * 2 * 1024 * 1024 * 2;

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

/// What a typed password opened (`Vault::unlock_password_or_extra`).
pub(crate) enum PasswordMatch {
    Real(Vault),
    /// An extra slot: its index, its opened contents, and the derived key with its salt and cost.
    Extra { index: usize, plain: Zeroizing<Vec<u8>>, kek: Zeroizing<[u8; 32]>, salt: Vec<u8>, cost: KdfCost },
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

/// The forms of a password to try at unlock, best first (VAULT_FORMAT.md 3.4.6): NFC, then the
/// bytes as typed, then NFD, without repeats. New password slots are made from the NFC form, so
/// the same password typed on any keyboard or pasted from any password manager opens the vault.
/// Slots made before this change used the bytes as typed; the other two forms still open them.
fn password_forms(password: &str) -> Vec<Zeroizing<String>> {
    use unicode_normalization::UnicodeNormalization;
    let mut forms: Vec<Zeroizing<String>> = Vec::with_capacity(3);
    for f in [password.nfc().collect::<String>(), password.to_owned(), password.nfd().collect::<String>()] {
        let f = Zeroizing::new(f);
        if !forms.iter().any(|g| **g == *f) {
            forms.push(f);
        }
    }
    forms
}

/// The NFC form a new password slot is made from.
pub(crate) fn password_nfc(password: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(password.nfc().collect())
}

pub(crate) fn password_kek(password: &str, salt: &[u8], cost: KdfCost) -> Result<Zeroizing<[u8; 32]>> {
    if cost.m_kib > MAX_M_KIB {
        return Err(Error::Invalid(format!("password memory cost {} KiB is above the 4 GiB limit", cost.m_kib)));
    }
    if cost.t > MAX_T || cost.p > MAX_P || cost.m_kib as u64 * cost.t as u64 > MAX_WORK_KIB {
        return Err(Error::Invalid(format!(
            "password cost ({} KiB, {} passes, {} lanes) is above the limit this app will run",
            cost.m_kib, cost.t, cost.p
        )));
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

/// Fewest characters (Unicode scalar values, after NFC) a NEW password may have. Every
/// FolderBunker app asks for at least this many; the engine refuses shorter ones too, so a tool
/// built on it can't make a weak vault. Opening a vault never checks this, so older vaults made
/// with shorter passwords still open (VAULT_FORMAT.md 3.4.7).
pub const MIN_PASSWORD_CHARS: usize = 10;

/// Refuse a new password shorter than [`MIN_PASSWORD_CHARS`].
pub fn check_new_password(password: &str) -> Result<()> {
    if password_nfc(password).chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::WeakPassword(MIN_PASSWORD_CHARS));
    }
    Ok(())
}

impl Vault {
    /// Make a new vault protected by `password` (at least [`MIN_PASSWORD_CHARS`] characters).
    /// Returns the recovery key too.
    pub fn create(password: &str, cost: KdfCost) -> Result<Created> {
        check_new_password(password)?;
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
            prev: None,
            mac: None,
        };
        config.password = Some(Self::make_password_slot(&config, &master, password, cost)?);
        Ok(Created {
            vault: Vault { config, master },
            recovery_key: Zeroizing::new(encode_recovery_key(&recovery_seed)),
        })
    }

    fn make_password_slot(c: &VaultConfig, master: &[u8; 32], password: &str, cost: KdfCost) -> Result<PasswordSlot> {
        let salt = random::<16>();
        let kek = password_kek(&password_nfc(password), &salt, cost)?;
        Ok(PasswordSlot {
            kdf: "argon2id".into(),
            m_kib: cost.m_kib,
            t: cost.t,
            p: cost.p,
            salt: b64(&salt),
            sealed: b64(&seal(&kek, master, &slot_aad(&c.vault_id, c.key_epoch, "password"))),
        })
    }

    /// A vault with the given master key whose password slot is sealed with a random key and whose
    /// recovery key is thrown away: it opens only with its master key until `set_password_slot_from_kek`
    /// gives it a password. Used for the decoy vault (`safety.rs`), which looks like any other vault.
    pub(crate) fn create_sealed_away(master: Zeroizing<[u8; 32]>, cost: KdfCost) -> Result<Vault> {
        let recovery = Identity::from_seed(*Zeroizing::new(random::<32>()));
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
            prev: None,
            mac: None,
        };
        let kek = Zeroizing::new(random::<32>());
        config.password = Some(Self::slot_from_kek(&config, &master, &random::<16>(), cost, &kek));
        Ok(Vault { config, master })
    }

    fn slot_from_kek(c: &VaultConfig, master: &[u8; 32], salt: &[u8], cost: KdfCost, kek: &[u8; 32]) -> PasswordSlot {
        PasswordSlot {
            kdf: "argon2id".into(),
            m_kib: cost.m_kib,
            t: cost.t,
            p: cost.p,
            salt: b64(salt),
            sealed: b64(&seal(kek, master, &slot_aad(&c.vault_id, c.key_epoch, "password"))),
        }
    }

    /// Give this vault a password slot made from a key already derived with Argon2id (`salt`, `cost`),
    /// so no second derivation is needed (the terminator password, `safety.rs`).
    pub(crate) fn set_password_slot_from_kek(&mut self, salt: &[u8], cost: KdfCost, kek: &[u8; 32]) {
        self.config.password = Some(Self::slot_from_kek(&self.config, &self.master, salt, cost, kek));
    }

    /// The salt and cost of the password slot (extra slots, `safety.rs`, use the same ones).
    pub(crate) fn password_salt_and_cost(&self) -> Result<(Vec<u8>, KdfCost)> {
        let slot = self.config.password.as_ref().ok_or(Error::BadCredentials)?;
        Ok((unb64(&slot.salt)?, KdfCost { m_kib: slot.m_kib, t: slot.t, p: slot.p }))
    }

    /// The key an extra slot for `password` is sealed with: Argon2id with the password slot's salt and cost.
    pub(crate) fn extra_kek(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        Self::extra_kek_for(&self.config, password)
    }

    /// `extra_kek` from a vault's config alone (the vault itself may be locked: a change of the decoy
    /// password made from inside the decoy, `safety.rs`).
    pub(crate) fn extra_kek_for(config: &VaultConfig, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        let slot = config.password.as_ref().ok_or(Error::BadCredentials)?;
        let cost = KdfCost { m_kib: slot.m_kib, t: slot.t, p: slot.p };
        password_kek(&password_nfc(password), &unb64(&slot.salt)?, cost)
    }

    /// True if `kek` opens the password slot of `config` (used to refuse a decoy password that is the
    /// vault password, without learning anything else).
    pub(crate) fn kek_opens_password(config: &VaultConfig, kek: &[u8; 32]) -> bool {
        let Some(slot) = config.password.as_ref() else { return false };
        let Ok(sealed) = unb64(&slot.sealed) else { return false };
        open(kek, &sealed, &slot_aad(&config.vault_id, config.key_epoch, "password"), Error::BadCredentials).is_ok()
    }

    /// Like `change_password`, but keeps the slot's salt and cost, so the extra slots (made with the same
    /// salt and cost, `safety.rs`) keep working.
    pub(crate) fn change_password_keep_salt(&mut self, new_password: &str) -> Result<()> {
        let (salt, cost) = self.password_salt_and_cost()?;
        let kek = password_kek(&password_nfc(new_password), &salt, cost)?;
        self.set_password_slot_from_kek(&salt, cost, &kek);
        Ok(())
    }

    /// Unlock with a password, trying the password slot and every extra slot with ONE Argon2id per
    /// password form (same salt and cost). Every slot is tried every time, so the real password, an
    /// extra one and a wrong one all cost the same work (`safety.rs`).
    pub(crate) fn unlock_password_or_extra(
        config: VaultConfig,
        password: &str,
        extras: &[Vec<u8>],
        extra_aad: &dyn Fn(usize) -> Vec<u8>,
    ) -> Result<PasswordMatch> {
        Self::check_version(&config)?;
        let slot = config.password.as_ref().ok_or(Error::BadCredentials)?;
        if slot.kdf != "argon2id" {
            return Err(Error::Invalid(format!("unknown kdf {}", slot.kdf)));
        }
        let cost = KdfCost { m_kib: slot.m_kib, t: slot.t, p: slot.p };
        let salt = unb64(&slot.salt)?;
        let sealed = unb64(&slot.sealed)?;
        let aad = slot_aad(&config.vault_id, config.key_epoch, "password");
        for form in password_forms(password) {
            let kek = password_kek(&form, &salt, cost)?;
            let main = open(&kek, &sealed, &aad, Error::BadCredentials);
            let mut hit = None;
            for (i, e) in extras.iter().enumerate() {
                if let Ok(p) = open(&kek, e, &extra_aad(i), Error::BadCredentials) {
                    if hit.is_none() {
                        hit = Some((i, Zeroizing::new(p)));
                    }
                }
            }
            match main {
                Ok(m) => {
                    let m = Zeroizing::new(m);
                    let v = Vault { master: Zeroizing::new(to_array(&m)?), config }.verified()?;
                    return Ok(PasswordMatch::Real(v));
                }
                Err(Error::BadCredentials) => {}
                Err(e) => return Err(e),
            }
            if let Some((index, plain)) = hit {
                return Ok(PasswordMatch::Extra { index, plain, kek, salt, cost });
            }
        }
        Err(Error::BadCredentials)
    }

    fn check_version(c: &VaultConfig) -> Result<()> {
        if c.format > FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(c.format));
        }
        Ok(())
    }

    pub fn unlock_with_password(config: VaultConfig, password: &str) -> Result<Vault> {
        Self::check_version(&config)?;
        let m = Self::password_master(&config, password)?;
        Vault { master: m, config }.verified()
    }

    fn password_master(config: &VaultConfig, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        let slot = config.password.as_ref().ok_or(Error::BadCredentials)?;
        if slot.kdf != "argon2id" {
            return Err(Error::Invalid(format!("unknown kdf {}", slot.kdf)));
        }
        let cost = KdfCost { m_kib: slot.m_kib, t: slot.t, p: slot.p };
        let salt = unb64(&slot.salt)?;
        let sealed = unb64(&slot.sealed)?;
        let aad = slot_aad(&config.vault_id, config.key_epoch, "password");
        for form in password_forms(password) {
            let kek = password_kek(&form, &salt, cost)?;
            match open(&kek, &sealed, &aad, Error::BadCredentials) {
                Ok(m) => {
                    let m = Zeroizing::new(m);
                    return Ok(Zeroizing::new(to_array(&m)?));
                }
                Err(Error::BadCredentials) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::BadCredentials)
    }

    /// Check `password` against this unlocked vault's password slot.
    pub fn check_password(&self, password: &str) -> Result<()> {
        if *Self::password_master(&self.config, password)? == *self.master {
            Ok(())
        } else {
            Err(Error::BadCredentials)
        }
    }

    pub fn unlock_with_recovery_key(config: VaultConfig, recovery_key: &str) -> Result<Vault> {
        Self::check_version(&config)?;
        let id = Identity::from_seed(decode_recovery_key(recovery_key)?);
        let aad = slot_aad(&config.vault_id, config.key_epoch, "recovery");
        let m = id.unwrap(&config.recovery.wrap, &aad)?;
        Vault { master: Zeroizing::new(to_array(&m)?), config }.verified()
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
        Vault { master: Zeroizing::new(to_array(&m)?), config }.verified()
    }

    /// Re-open a vault from a master key the app kept, for example one wrapped by the
    /// device's hardware keystore for biometric unlock. The key is not checked
    /// here; use `store::unlock_with_master_key`, which checks it against the vault on disk.
    pub fn from_master_key(config: VaultConfig, master: &[u8; 32]) -> Result<Vault> {
        Self::check_version(&config)?;
        Vault { master: Zeroizing::new(*master), config }.verified()
    }

    /// Format 2: check the config MAC before anything else uses the config (VAULT_FORMAT.md 6.2).
    /// Format 1 has no MAC and passes unchanged.
    fn verified(self) -> Result<Vault> {
        if self.config.format >= 2 {
            let mac = self.config.mac.as_deref().ok_or(Error::ConfigTampered)?;
            let expected = self.config_mac()?;
            let given = unb64(mac).map_err(|_| Error::ConfigTampered)?;
            if !subtle_eq(&given, &expected) {
                return Err(Error::ConfigTampered);
            }
        }
        Ok(self)
    }

    fn config_mac(&self) -> Result<[u8; 32]> {
        use hmac::{Hmac, Mac};
        let key: [u8; 32] = hkdf(self.master.as_slice(), INFO_CONFIG_MAC);
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key).expect("any key length");
        m.update(&self.config.mac_input()?);
        Ok(m.finalize().into_bytes().into())
    }

    /// The key that seals folder manifests and the state file (format 2).
    pub fn manifest_key(&self) -> [u8; 32] {
        hkdf(self.master.as_slice(), INFO_MANIFEST)
    }

    /// Format 2 vaults keep manifests; this is what their `Tree` needs.
    pub fn integrity(&self) -> crate::integrity::Integrity {
        crate::integrity::Integrity {
            key: self.manifest_key(),
            vault_id: self.config.vault_id.clone(),
            epoch: self.config.key_epoch,
        }
    }

    /// Format version of this vault (1 or 2).
    pub fn format(&self) -> u32 {
        self.config.format
    }

    /// Switch the format in memory (the caller writes the config; see `store::upgrade`, `store::downgrade`).
    pub(crate) fn set_format(&mut self, format: u32) {
        self.config.format = format;
        if format < 2 {
            self.config.mac = None;
            self.config.prev = None;
        }
    }

    /// During a re-key: the previous epoch's master key, kept in the config until the old data is gone.
    pub fn previous_master(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(sealed) = &self.config.prev else { return Ok(None) };
        let key: [u8; 32] = hkdf(self.master.as_slice(), INFO_PREVIOUS);
        let aad = slot_aad(&self.config.vault_id, self.config.key_epoch, "previous");
        let m = open(&key, &unb64(sealed)?, &aad, Error::Tampered)?;
        Ok(Some(Zeroizing::new(to_array(&m)?)))
    }

    /// The previous epoch's vault, rebuilt from `previous_master` (same config apart from epoch).
    pub fn previous_vault(&self) -> Result<Option<Vault>> {
        Ok(self.previous_master()?.map(|m| {
            let mut config = self.config.clone();
            config.key_epoch -= 1;
            config.prev = None;
            Vault { config, master: m }
        }))
    }

    pub fn forget_previous(&mut self) {
        self.config.prev = None;
    }

    /// Make the re-keyed vault (VAULT_FORMAT.md 7): a new master key, key epoch + 1, the password
    /// slot made again (with `new_password` if given), the recovery slot wrapped for a new
    /// recovery key (`new_recovery`) or the same one, members re-wrapped, and the old master
    /// key kept sealed in `prev` until the old data is gone. Nothing is written here.
    pub fn rekeyed(&self, password: &str, new_password: Option<&str>, cost: KdfCost, new_recovery: bool) -> Result<(Vault, Option<Zeroizing<String>>)> {
        self.rekeyed_inner(password, new_password, cost, new_recovery, None)
    }

    /// Remove a teammate (format 2): like `rekeyed`, without their member slot. Pass the result
    /// to `store::rekey`, so every file is re-encrypted and their old copy of the key opens nothing new.
    pub fn rekeyed_without_member(&self, member_id: &str, password: &str, cost: KdfCost) -> Result<Vault> {
        if !self.config.members.iter().any(|m| m.id == member_id) {
            return Err(Error::NoSuchMember(member_id.into()));
        }
        Ok(self.rekeyed_inner(password, None, cost, false, Some(member_id))?.0)
    }

    fn rekeyed_inner(
        &self,
        password: &str,
        new_password: Option<&str>,
        cost: KdfCost,
        new_recovery: bool,
        drop_member: Option<&str>,
    ) -> Result<(Vault, Option<Zeroizing<String>>)> {
        self.check_password(password)?;
        if let Some(p) = new_password {
            check_new_password(p)?;
        }
        let new_master = Zeroizing::new(random::<32>());
        let epoch = self.config.key_epoch + 1;
        let vid = self.config.vault_id.clone();
        let mut recovery_key = None;
        let recovery = if new_recovery {
            let seed = Zeroizing::new(random::<32>());
            let id = Identity::from_seed(*seed);
            recovery_key = Some(Zeroizing::new(encode_recovery_key(&seed)));
            RecoverySlot {
                public: id.public().clone(),
                wrap: id.public().wrap(new_master.as_slice(), &slot_aad(&vid, epoch, "recovery"))?,
            }
        } else {
            RecoverySlot {
                public: self.config.recovery.public.clone(),
                wrap: self.config.recovery.public.wrap(new_master.as_slice(), &slot_aad(&vid, epoch, "recovery"))?,
            }
        };
        let mut members = vec![];
        for m in self.config.members.iter().filter(|m| Some(m.id.as_str()) != drop_member) {
            let aad = slot_aad(&vid, epoch, &format!("member {}", m.id));
            members.push(MemberSlot { wrap: m.public.wrap(new_master.as_slice(), &aad)?, ..m.clone() });
        }
        let prev_key: [u8; 32] = hkdf(new_master.as_slice(), INFO_PREVIOUS);
        let prev = b64(&seal(&prev_key, self.master.as_slice(), &slot_aad(&vid, epoch, "previous")));
        let mut config = VaultConfig {
            format: FORMAT_VERSION,
            vault_id: vid,
            key_epoch: epoch,
            password: None,
            recovery,
            members,
            prev: Some(prev),
            mac: None,
        };
        config.password = Some(Self::make_password_slot(&config, &new_master, new_password.unwrap_or(password), cost)?);
        Ok((Vault { config, master: new_master }, recovery_key))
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

    /// Maps folder ids to where their contents are stored. For a format 2 vault the tree
    /// also keeps the folder manifests and state file up to date.
    pub fn tree(&self) -> crate::tree::Tree {
        let t = crate::tree::Tree::new(hkdf(self.master.as_slice(), INFO_DIR_PATH), self.content_key(), self.name_cipher());
        if self.config.format >= 2 { t.with_integrity(self.integrity()) } else { t }
    }

    /// The Argon2id cost of this vault's password slot, if it has one.
    pub fn password_cost(&self) -> Option<KdfCost> {
        self.config.password.as_ref().map(|s| KdfCost { m_kib: s.m_kib, t: s.t, p: s.p })
    }

    /// True if the password slot is weaker than `wanted` (VAULT_FORMAT.md 3.4.7).
    pub fn password_weaker_than(&self, wanted: &KdfCost) -> bool {
        self.password_cost().is_some_and(|c| c.weaker_than(wanted))
    }

    /// Re-make the password slot with the same password and a new cost (new salt, same
    /// master key, so no file needs re-encrypting). Checks the password first.
    pub fn set_password_cost(&mut self, password: &str, cost: KdfCost) -> Result<()> {
        self.check_password(password)?;
        // Same password: allowed even if shorter than today's minimum (an older vault).
        self.config.password = Some(Self::make_password_slot(&self.config, &self.master, password, cost)?);
        Ok(())
    }

    /// Re-make the password slot for the SAME password with another cost, right after it unlocked the vault
    /// (strengthening at unlock, or a Protection level chosen in Settings). No length check, so a vault made
    /// before the 10-character rule keeps working; no second Argon2id run to re-check the password.
    pub fn reslot_same_password(&mut self, password: &str, cost: KdfCost) -> Result<()> {
        self.config.password = Some(Self::make_password_slot(&self.config, &self.master, password, cost)?);
        Ok(())
    }

    /// Replace the password slot. A new password needs at least [`MIN_PASSWORD_CHARS`] characters.
    pub fn change_password(&mut self, new_password: &str, cost: KdfCost) -> Result<()> {
        check_new_password(new_password)?;
        self.config.password = Some(Self::make_password_slot(&self.config, &self.master, new_password, cost)?);
        Ok(())
    }

    /// Make a new recovery key for the same master key (the old recovery key stops working for
    /// this config; files are not re-encrypted, so use `rekeyed` if the old key may have leaked).
    pub fn reset_recovery_key(&mut self) -> Result<Zeroizing<String>> {
        let seed = Zeroizing::new(random::<32>());
        let id = Identity::from_seed(*seed);
        let aad = slot_aad(&self.config.vault_id, self.config.key_epoch, "recovery");
        self.config.recovery = RecoverySlot { public: id.public().clone(), wrap: id.public().wrap(self.master.as_slice(), &aad)? };
        Ok(Zeroizing::new(encode_recovery_key(&seed)))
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

    /// The config as written to disk. A format 2 config gets a fresh MAC here, so every
    /// change (password, cost, slots) is covered.
    pub fn to_json(&self) -> Result<String> {
        let mut c = self.config.clone();
        if c.format >= 2 {
            c.mac = Some(b64(&self.config_mac()?));
        } else {
            c.mac = None;
        }
        Ok(serde_json::to_string_pretty(&c)?)
    }
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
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
    fn new_passwords_need_ten_characters_but_old_short_ones_still_open() {
        // Refused for a new vault, a password change and a re-key with a new password.
        assert!(matches!(Vault::create("1234", FAST), Err(Error::WeakPassword(10))));
        assert!(matches!(Vault::create("123456789", FAST), Err(Error::WeakPassword(10))));
        let mut v = Vault::create("1234567890", FAST).unwrap().vault;
        assert!(matches!(v.change_password("short", FAST), Err(Error::WeakPassword(10))));
        assert!(matches!(v.rekeyed("1234567890", Some("short"), FAST, false), Err(Error::WeakPassword(10))));
        // Counted in characters, not bytes: ten letters with accents are enough.
        assert!(Vault::create("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}", FAST).is_ok());
        // A vault made before the rule, with a 4-digit password, still opens, and its cost can still change.
        let slot = Vault::make_password_slot(&v.config, &v.master, "1234", FAST).unwrap();
        v.config.password = Some(slot);
        let saved = |v: &Vault| serde_json::from_str::<VaultConfig>(&v.to_json().unwrap()).unwrap();
        let mut old = Vault::unlock_with_password(saved(&v), "1234").unwrap();
        old.set_password_cost("1234", KdfCost { m_kib: 2048, t: 1, p: 1 }).unwrap();
        assert!(Vault::unlock_with_password(saved(&old), "1234").is_ok());
    }

    // "Gökyüzü şifresi" with precomposed letters (NFC) and with base letters plus combining marks (NFD).
    const PW_NFC: &str = "G\u{f6}ky\u{fc}z\u{fc} \u{15f}ifresi";
    const PW_NFD: &str = "Go\u{308}kyu\u{308}zu\u{308} s\u{327}ifresi";

    #[test]
    fn reset_recovery_key_gives_a_working_key_and_retires_the_old_one() {
        let c = Vault::create("pw-long-enough", FAST).unwrap();
        let old = c.recovery_key.clone();
        let mut v = c.vault;
        let new = v.reset_recovery_key().unwrap();
        assert_ne!(new.as_str(), old.as_str());
        let cfg = parse_config(&v.to_json().unwrap()).unwrap();
        let opened = Vault::unlock_with_recovery_key(cfg.clone(), &new).unwrap();
        assert_eq!(opened.master.as_slice(), v.master.as_slice());
        assert!(Vault::unlock_with_recovery_key(cfg.clone(), &old).is_err());
        assert!(Vault::unlock_with_password(cfg, "pw-long-enough").is_ok());
    }

    #[test]
    fn mac_compare_does_not_let_differences_cancel() {
        assert!(subtle_eq(b"same", b"same"));
        // Two bytes that differ in the same bit must not cancel each other out.
        assert!(!subtle_eq(&[1, 1], &[0, 0]));
        assert!(!subtle_eq(&[0, 0, 0, 1], &[0, 0, 0, 0]));
        assert!(!subtle_eq(b"short", b"shorter"));
    }

    #[test]
    fn recovery_key_whose_text_starts_with_fb() {
        // 0x28 0x40 ... encodes to "FB..." in base32; the "FB" must not be taken for the prefix.
        let mut seed = [7u8; 32];
        seed[0] = 0x28;
        seed[1] = 0x40;
        let text = encode_recovery_key(&seed);
        assert!(text.starts_with("FB-FB"), "{text}");
        assert_eq!(decode_recovery_key(&text).unwrap(), seed);
        assert_eq!(decode_recovery_key(&text[3..]).unwrap(), seed);
    }

    #[test]
    fn kdf_cost_order_and_limits() {
        let (l, s, m) = (KdfCost::LEGACY, KdfCost::STANDARD, KdfCost::MAXIMUM);
        assert!(l.weaker_than(&s) && s.weaker_than(&m) && l.weaker_than(&m));
        assert!(!s.weaker_than(&l) && !m.weaker_than(&s) && !s.weaker_than(&s));
        // Same memory, fewer passes is weaker; same memory, more passes is not.
        let s1 = KdfCost { t: 1, ..s };
        assert!(s1.weaker_than(&s) && !s.weaker_than(&s1));
        // More memory with fewer passes is not weaker.
        assert!(!KdfCost { m_kib: m.m_kib, t: 1, p: 4 }.weaker_than(&s));
        assert_eq!(MAX_M_KIB, 4_194_304);
        assert_eq!(s.memory_bytes(), 1 << 30);
        assert_eq!(m.memory_bytes(), 2 << 30);
        // One KiB over the 4 GiB limit is refused before any memory is asked for.
        let over = KdfCost { m_kib: MAX_M_KIB + 1, t: 1, p: 1 };
        assert!(matches!(password_kek("pw-long-enough", &[0u8; 16], over), Err(Error::Invalid(_))));
        // So are absurd pass counts, lane counts and total work (a crafted vault must not hang the app).
        for bad in [
            KdfCost { m_kib: 1024, t: MAX_T + 1, p: 1 },
            KdfCost { m_kib: 1024, t: u32::MAX, p: 1 },
            KdfCost { m_kib: 1024, t: 1, p: MAX_P + 1 },
            KdfCost { m_kib: MAX_M_KIB, t: 9, p: 4 },
        ] {
            assert!(matches!(password_kek("pw-long-enough", &[0u8; 16], bad), Err(Error::Invalid(_))), "{bad:?}");
        }
        // Every preset stays inside the limits.
        for ok in [KdfCost::LEGACY, KdfCost::STANDARD, KdfCost::MAXIMUM] {
            assert!(ok.t <= MAX_T && ok.p <= MAX_P && ok.m_kib as u64 * ok.t as u64 <= MAX_WORK_KIB);
        }
    }

    #[test]
    fn canonical_json_arrays_and_objects() {
        let v: serde_json::Value = serde_json::from_str(r#"{"b":[1, 2 ,3],"a":{"y":[],"x":"\u00e9"}}"#).unwrap();
        let mut out = String::new();
        canonical(&v, &mut out);
        assert_eq!(out, "{\"a\":{\"x\":\"\u{e9}\",\"y\":[]},\"b\":[1,2,3]}");
    }

    #[test]
    fn going_back_to_format_1_drops_mac_and_prev() {
        let mut v = Vault::create("pw-long-enough", FAST).unwrap().vault;
        assert_eq!(v.format(), 2);
        v.config.mac = Some("m".into());
        v.config.prev = Some("x".into());
        v.set_format(2);
        assert!(v.config.mac.is_some() && v.config.prev.is_some());
        v.set_format(1);
        assert!(v.config.mac.is_none() && v.config.prev.is_none());
    }

    #[test]
    fn password_opens_in_any_unicode_form() {
        assert_ne!(PW_NFC.as_bytes(), PW_NFD.as_bytes());
        for made_with in [PW_NFC, PW_NFD] {
            let c = Vault::create(made_with, FAST).unwrap();
            let json = c.vault.to_json().unwrap();
            for typed in [PW_NFC, PW_NFD] {
                let v = Vault::unlock_with_password(parse_config(&json).unwrap(), typed).unwrap();
                assert_eq!(v.content_key(), c.vault.content_key());
                v.check_password(typed).unwrap();
            }
            assert!(matches!(
                Vault::unlock_with_password(parse_config(&json).unwrap(), "Gokyuzu sifresi"),
                Err(Error::BadCredentials)
            ));
        }
    }

    /// Slots made before passwords were normalized hold the bytes as typed. Both forms still open them.
    #[test]
    fn old_slots_from_raw_bytes_still_open() {
        for raw in [PW_NFD, PW_NFC] {
            let mut c = Vault::create("placeholder", FAST).unwrap();
            let salt = random::<16>();
            let kek = password_kek(raw, &salt, FAST).unwrap();
            let cfg = &mut c.vault.config;
            cfg.password = Some(PasswordSlot {
                kdf: "argon2id".into(),
                m_kib: FAST.m_kib,
                t: FAST.t,
                p: FAST.p,
                salt: b64(&salt),
                sealed: b64(&seal(&kek, c.vault.master.as_slice(), &slot_aad(&cfg.vault_id, cfg.key_epoch, "password"))),
            });
            let json = c.vault.to_json().unwrap();
            for typed in [PW_NFC, PW_NFD] {
                let v = Vault::unlock_with_password(parse_config(&json).unwrap(), typed).unwrap();
                assert_eq!(v.content_key(), c.vault.content_key());
            }
        }
    }

    #[test]
    fn plain_ascii_password_is_tried_once() {
        assert_eq!(password_forms("correct horse").len(), 1);
        assert_eq!(password_forms(PW_NFC).len(), 2);
        assert_eq!(password_forms(PW_NFD).len(), 2);
    }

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
        let mut v = Vault::create("pw-long-enough", FAST).unwrap().vault;
        let alice = Identity::generate();
        let bob = Identity::generate();
        v.add_member("Alice", alice.public().clone()).unwrap();
        let bob_id = v.add_member("Bob", bob.public().clone()).unwrap();
        let old_json = v.to_json().unwrap();
        assert!(Vault::unlock_as_member(parse_config(&old_json).unwrap(), &bob).is_ok());

        let rot = v.remove_member(&bob_id, Some("pw-long-enough"), FAST).unwrap();
        assert_ne!(*rot.old_content_key, v.content_key());
        let json = v.to_json().unwrap();
        assert!(Vault::unlock_as_member(parse_config(&json).unwrap(), &bob).is_err());
        let a = Vault::unlock_as_member(parse_config(&json).unwrap(), &alice).unwrap();
        assert_eq!(a.content_key(), v.content_key());
        assert!(Vault::unlock_with_password(parse_config(&json).unwrap(), "pw-long-enough").is_ok());
    }

    #[test]
    fn newer_format_refused() {
        let c = Vault::create("pw-long-enough", FAST).unwrap();
        let mut cfg = c.vault.config.clone();
        cfg.format = 99;
        assert!(matches!(Vault::unlock_with_password(cfg, "pw-long-enough"), Err(Error::UnsupportedVersion(99))));
    }

    #[test]
    fn strengthen_password_cost() {
        let weak = KdfCost { m_kib: 1024, t: 1, p: 1 };
        let strong = KdfCost { m_kib: 2048, t: 1, p: 1 };
        let mut v = Vault::create("pw-long-enough", weak).unwrap().vault;
        let key = v.content_key();
        assert!(v.password_weaker_than(&strong));
        assert!(!v.password_weaker_than(&weak));
        assert!(matches!(v.set_password_cost("wrong", strong), Err(Error::BadCredentials)));
        v.set_password_cost("pw-long-enough", strong).unwrap();
        assert_eq!(v.password_cost(), Some(strong));
        let json = v.to_json().unwrap();
        assert!(json.contains("\"m_kib\": 2048"));
        let again = Vault::unlock_with_password(parse_config(&json).unwrap(), "pw-long-enough").unwrap();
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
        let c = Vault::create("pw-long-enough", FAST).unwrap();
        let mut cfg = c.vault.config.clone();
        cfg.password.as_mut().unwrap().m_kib = u32::MAX;
        assert!(matches!(Vault::unlock_with_password(cfg, "pw-long-enough"), Err(Error::Invalid(_))));
    }

    #[test]
    fn recovery_key_codec() {
        let seed = [0xABu8; 32];
        assert_eq!(decode_recovery_key(&encode_recovery_key(&seed)).unwrap(), seed);
    }
}
