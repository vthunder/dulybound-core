//! Sealing to a reader's key (docs/relay.md, "Sealing"): ML-KEM-768,
//! HKDF-SHA-256 and ChaCha20-Poly1305.

use base64::prelude::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const INFO: &[u8] = b"dulybound-relay/v1/seal";
const KEY_LEN: usize = 1184;
const KCT_LEN: usize = 1088;
/// How long `sealed` is as text: the encapsulation, and 32 bytes with their
/// tag, base64url.
pub const SEALED_LEN: usize = ((KCT_LEN + 32 + 16) * 4).div_ceil(3);
/// A secret key's length: the FIPS 203 seed.
pub const SEED_LEN: usize = 64;

/// A key others seal to. As text: `mlkem768:` and its bytes, base64url.
#[derive(Clone)]
pub struct SealingKey {
    ek: EncapsulationKey,
    raw: Vec<u8>,
}

/// A message's key, sealed to one of its reader's keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wrapped {
    /// The id of the key it is sealed to.
    pub key: String,
    /// The encapsulation, then the encrypted message key; base64url.
    pub sealed: String,
}

fn kek(shared: &[u8], kct: &[u8], ek: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[kct, ek].concat()), shared).expand(INFO, &mut key).expect("32 bytes is a length HKDF gives");
    key
}

/// Encrypts under a key that is used once, so with a fixed nonce.
pub(crate) fn encrypt(key: &[u8; 32], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(&(*key).into()).encrypt(&Nonce::default(), Payload { msg, aad }).expect("a message this short encrypts")
}

pub(crate) fn decrypt(key: &[u8; 32], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(&(*key).into()).decrypt(&Nonce::default(), Payload { msg, aad }).ok()
}

impl SealingKey {
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let raw = BASE64_URL_SAFE_NO_PAD.decode(text.strip_prefix("mlkem768:")?).ok().filter(|r| r.len() == KEY_LEN)?;
        let ek = EncapsulationKey::new(&raw.as_slice().try_into().ok()?).ok()?;
        Some(Self { ek, raw })
    }

    /// `sha256:` and the hex of its bytes' hash.
    #[must_use]
    pub fn id(&self) -> String {
        record_core::signed::content_hash(&self.raw)
    }

    pub(crate) fn wrap(&self, content: &[u8; 32], aad: &[u8]) -> Wrapped {
        let (kct, shared) = self.ek.encapsulate_deterministic(&rand::random::<[u8; 32]>().into());
        let mut sealed = kct.as_slice().to_vec();
        sealed.extend(encrypt(&kek(shared.as_slice(), kct.as_slice(), &self.raw), aad, content));
        Wrapped { key: self.id(), sealed: BASE64_URL_SAFE_NO_PAD.encode(sealed) }
    }
}

impl std::fmt::Display for SealingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mlkem768:{}", BASE64_URL_SAFE_NO_PAD.encode(&self.raw))
    }
}

/// A reader's own key.
pub struct SecretKey {
    dk: DecapsulationKey,
    seed: [u8; SEED_LEN],
    public: SealingKey,
}

impl SecretKey {
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = [0u8; SEED_LEN];
        seed[..32].copy_from_slice(&rand::random::<[u8; 32]>());
        seed[32..].copy_from_slice(&rand::random::<[u8; 32]>());
        Self::from_seed(seed)
    }

    #[must_use]
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        let dk = DecapsulationKey::from_seed(seed.into());
        let ek = dk.encapsulation_key().clone();
        let raw = ek.to_bytes().as_slice().to_vec();
        Self { dk, seed, public: SealingKey { ek, raw } }
    }

    /// What to keep to have the key again.
    #[must_use]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    #[must_use]
    pub fn public(&self) -> SealingKey {
        self.public.clone()
    }

    #[must_use]
    pub fn id(&self) -> String {
        self.public.id()
    }

    pub(crate) fn unwrap(&self, w: &Wrapped, aad: &[u8]) -> Option<[u8; 32]> {
        let bytes = BASE64_URL_SAFE_NO_PAD.decode(&w.sealed).ok()?;
        let (kct, rest) = bytes.split_at_checked(KCT_LEN)?;
        let array: Ciphertext = kct.try_into().ok()?;
        // Decapsulation never fails: from an altered encapsulation comes an
        // unrelated key, and the decryption below refuses.
        let shared = self.dk.decapsulate(&array);
        decrypt(&kek(shared.as_slice(), kct, &self.public.raw), aad, rest)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_sealed_is_always_as_long() {
        assert_eq!(SecretKey::generate().public().wrap(&[1; 32], b"any").sealed.len(), SEALED_LEN);
    }

    #[test]
    fn a_key_comes_back_from_its_seed_and_from_its_text() {
        let key = SecretKey::from_seed([7; SEED_LEN]);
        assert_eq!(SecretKey::from_seed(*key.seed()).id(), key.id());
        let text = key.public().to_string();
        assert_eq!(SealingKey::parse(&text).unwrap().id(), key.id());
        assert!(SealingKey::parse(&text[..text.len() - 4]).is_none());
        assert!(SealingKey::parse(&text.replace("mlkem768", "x25519")).is_none());
    }
}
