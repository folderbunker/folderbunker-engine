//! Hybrid (classic + post-quantum) key wrapping.
//!
//! A recipient has two public keys: X25519 and ML-KEM-1024. To wrap a
//! secret for them we do both key exchanges and combine the two shared
//! secrets with HKDF. An attacker must break BOTH algorithms to unwrap.

use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey};
use libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::util::{b64, hkdf, open, random, seal, to_array, unb64};
use crate::{Error, Result};

const INFO_WRAP: &[u8] = b"FolderBunker v1 hybrid wrap";
const INFO_SEED_X: &[u8] = b"FolderBunker v1 seed x25519";
const INFO_SEED_K: &[u8] = b"FolderBunker v1 seed ml-kem-1024";

/// A person's (or the recovery key's) private keys. Wiped from memory on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    seed: [u8; 32],
    #[zeroize(skip)]
    x_secret: XSecret,
    #[zeroize(skip)]
    k_secret: MlKem1024PrivateKey,
    #[zeroize(skip)]
    public: PublicIdentity,
}

/// The shareable half of an identity: what a FolderBunker ID points to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// X25519 public key, base64 (32 bytes).
    pub x25519: String,
    /// ML-KEM-1024 encapsulation key, base64 (1568 bytes).
    pub mlkem1024: String,
}

/// A secret wrapped for one recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridWrap {
    /// Sender's one-time X25519 public key, base64 (32 bytes).
    pub eph_x25519: String,
    /// ML-KEM-1024 ciphertext, base64 (1568 bytes).
    pub mlkem_ct: String,
    /// AES-256-GCM: nonce(12) || ciphertext || tag(16), base64.
    pub sealed: String,
}

impl Identity {
    /// New random identity.
    pub fn generate() -> Self {
        Self::from_seed(random::<32>())
    }

    /// Deterministic identity from a 32-byte seed. Both key pairs are derived
    /// from the seed with HKDF, so only the seed needs to be stored (or, for the
    /// recovery key, written down).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let x_bytes: [u8; 32] = hkdf(&seed, INFO_SEED_X);
        let k_seed: [u8; KEY_GENERATION_SEED_SIZE] = hkdf(&seed, INFO_SEED_K);
        let x_secret = XSecret::from(x_bytes);
        let kp = mlkem1024::generate_key_pair(k_seed);
        let public = PublicIdentity {
            x25519: b64(XPublic::from(&x_secret).as_bytes()),
            mlkem1024: b64(kp.pk()),
        };
        let (k_secret, _) = kp.into_parts();
        Identity { seed, x_secret, k_secret, public }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    /// Recover a secret that was wrapped for this identity.
    pub fn unwrap(&self, w: &HybridWrap, aad: &[u8]) -> Result<Vec<u8>> {
        let eph: [u8; 32] = to_array(&unb64(&w.eph_x25519)?)?;
        let ct_bytes: [u8; 1568] = to_array(&unb64(&w.mlkem_ct)?)?;
        let ss_x = self.x_secret.diffie_hellman(&XPublic::from(eph));
        let ct = MlKem1024Ciphertext::from(ct_bytes);
        let ss_k = mlkem1024::decapsulate(&self.k_secret, &ct);
        let kek = combine(ss_x.as_bytes(), &ss_k, &eph, &ct_bytes, &self.public)?;
        open(&kek, &unb64(&w.sealed)?, aad, Error::BadCredentials)
    }
}

impl PublicIdentity {
    /// Wrap `secret` so that only the holder of this identity can read it.
    pub fn wrap(&self, secret: &[u8], aad: &[u8]) -> Result<HybridWrap> {
        let their_x: [u8; 32] = to_array(&unb64(&self.x25519)?)?;
        let their_k: [u8; 1568] = to_array(&unb64(&self.mlkem1024)?)?;
        let pk = MlKem1024PublicKey::from(their_k);
        if !mlkem1024::validate_public_key(&pk) {
            return Err(Error::Invalid("bad ML-KEM public key".into()));
        }
        let eph_secret = XSecret::from(random::<32>());
        let eph_public = XPublic::from(&eph_secret);
        let ss_x = eph_secret.diffie_hellman(&XPublic::from(their_x));
        let (ct, ss_k) = mlkem1024::encapsulate(&pk, random::<32>());
        let kek = combine(ss_x.as_bytes(), &ss_k, eph_public.as_bytes(), ct.as_slice(), self)?;
        Ok(HybridWrap {
            eph_x25519: b64(eph_public.as_bytes()),
            mlkem_ct: b64(ct.as_slice()),
            sealed: b64(&seal(&kek, secret, aad)),
        })
    }

    /// Short fingerprint people can compare to confirm a FolderBunker ID.
    pub fn fingerprint(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(unb64(&self.x25519)?);
        h.update(unb64(&self.mlkem1024)?);
        Ok(crate::util::b64url(&h.finalize()[..15]))
    }
}

/// KEK = HKDF-SHA256(ikm = ss_x25519 || ss_mlkem,
///                   info = label || eph_x25519 || mlkem_ct || recipient_x25519 || recipient_mlkem)
fn combine(
    ss_x: &[u8; 32],
    ss_k: &[u8; 32],
    eph_x: &[u8; 32],
    ct: &[u8],
    recipient: &PublicIdentity,
) -> Result<[u8; 32]> {
    if ss_x.iter().all(|b| *b == 0) {
        return Err(Error::Invalid("weak X25519 key".into()));
    }
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_x);
    ikm[32..].copy_from_slice(ss_k);
    let mut info = INFO_WRAP.to_vec();
    info.extend_from_slice(eph_x);
    info.extend_from_slice(ct);
    info.extend_from_slice(&unb64(&recipient.x25519)?);
    info.extend_from_slice(&unb64(&recipient.mlkem1024)?);
    let kek = hkdf::<32>(&ikm, &info);
    ikm.zeroize();
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_roundtrip() {
        let alice = Identity::generate();
        let w = alice.public().wrap(b"vault key!", b"ctx").unwrap();
        assert_eq!(alice.unwrap(&w, b"ctx").unwrap(), b"vault key!");
        assert!(alice.unwrap(&w, b"other").is_err());
        let bob = Identity::generate();
        assert!(bob.unwrap(&w, b"ctx").is_err());
    }

    #[test]
    fn seed_is_deterministic() {
        let s = [7u8; 32];
        assert_eq!(Identity::from_seed(s).public(), Identity::from_seed(s).public());
    }
}
