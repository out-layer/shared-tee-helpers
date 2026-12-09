//! The agent seal: how the owner's signature travels from the owner's page to
//! the agent.
//!
//! That signature is the agent's seed ([`crate::keys::agent_key_seed`]), so it
//! is sealed to a one-time key of the agent with X-Wing (ML-KEM-768 and
//! X25519), and whoever records the sealed bytes opens nothing with a quantum
//! computer.
//!
//! ```text
//! sealed = 0x04 ‖ xwing_ciphertext(1120) ‖ AES-256-GCM(signature(64) ‖ owner_key(32)) ‖ tag(16)
//! key    = HKDF-SHA256(ikm = X-Wing shared secret, no salt,
//!                      info = "outlayer-custody-agent-seal-v1:" ‖ wallet id)
//! nonce  = 12 zero bytes: a key seals one message
//! aad    = 0x04 ‖ "outlayer:wallet-contract:agent-key:" ‖ wallet id
//! ```
//!
//! X-Wing is draft-connolly-cfrg-xwing-kem-06. Randomness comes from the
//! caller.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use hkdf::Hkdf;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;
use x_wing::{
    kem::{Decapsulator, KeyExport, TryDecapsulate},
    Ciphertext, DecapsulationKeyRejectNonContrib, EncapsulationKey, CIPHERTEXT_SIZE,
    ENCAPSULATION_KEY_SIZE,
};

/// The first byte of a sealed agent key. Not the byte of any other sealed
/// message, so none opens as another.
pub const FORMAT: u8 = 0x04;

/// Length of the agent's one-time public key.
pub const RECIPIENT_KEY_LEN: usize = ENCAPSULATION_KEY_SIZE;

const OPENED_LEN: usize = 64 + 32;

/// Length of a sealed agent key.
pub const SEALED_LEN: usize = 1 + CIPHERTEXT_SIZE + OPENED_LEN + 16;

const KDF_INFO: &str = "outlayer-custody-agent-seal-v1:";

/// What a sealed agent key holds. The signature is the agent's seed, so it
/// is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerSignature {
    /// The owner's NEP-413 signature over the agent key's message.
    pub signature: [u8; 64],
    /// The Ed25519 public key that made it.
    pub public_key: [u8; 32],
}

impl std::fmt::Debug for OwnerSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OwnerSignature(by {})", hex::encode(self.public_key))
    }
}

/// The agent's one-time public key, from its 32-byte secret.
pub fn recipient_key(secret: &[u8; 32]) -> [u8; RECIPIENT_KEY_LEN] {
    DecapsulationKeyRejectNonContrib::from(*secret).encapsulation_key().to_bytes().into()
}

/// What a setup link carries for the agent's one-time key: its SHA3-256. The
/// page seals only to a key with this hash.
pub fn recipient_key_hash(recipient: &[u8; RECIPIENT_KEY_LEN]) -> [u8; 32] {
    Sha3_256::digest(recipient).into()
}

fn aad(wallet_id: &str) -> Vec<u8> {
    [&[FORMAT][..], format!("outlayer:wallet-contract:agent-key:{wallet_id}").as_bytes()].concat()
}

/// The key of one seal: of this shared secret and this wallet, so the same
/// shared secret under another wallet's name is another key.
fn cipher(shared: &[u8], wallet_id: &str) -> Aes256Gcm {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, shared)
        .expand(format!("{KDF_INFO}{wallet_id}").as_bytes(), key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Aes256Gcm::new((&*key).into())
}

/// Seal `opened` to `recipient` for the wallet `wallet_id`, with 64 fresh
/// random bytes. `None` when `recipient` is not an X-Wing public key.
pub fn seal(
    recipient: &[u8; RECIPIENT_KEY_LEN],
    wallet_id: &str,
    opened: &OwnerSignature,
    randomness: &[u8; 64],
) -> Option<[u8; SEALED_LEN]> {
    let recipient = EncapsulationKey::try_from(recipient.as_slice()).ok()?;
    let (ciphertext, shared) = recipient.encapsulate_deterministic(&(*randomness).into());
    let plaintext = Zeroizing::new([opened.signature.as_slice(), &opened.public_key].concat());
    let sealed = cipher(&shared, wallet_id)
        .encrypt(&[0; 12].into(), Payload { msg: &plaintext, aad: &aad(wallet_id) })
        .ok()?;
    [&[FORMAT][..], &ciphertext, &sealed].concat().try_into().ok()
}

/// Open what [`seal`] made for the one-time key of `secret` and the wallet
/// `wallet_id`. `None` for anything else: another length or first byte,
/// another key, another wallet, a changed byte.
pub fn open(secret: &[u8; 32], wallet_id: &str, sealed: &[u8]) -> Option<OwnerSignature> {
    if sealed.len() != SEALED_LEN || sealed[0] != FORMAT {
        return None;
    }
    let (ciphertext, body) = sealed[1..].split_at(CIPHERTEXT_SIZE);
    let ciphertext = Ciphertext::try_from(ciphertext).ok()?;
    let shared = DecapsulationKeyRejectNonContrib::from(*secret).try_decapsulate(&ciphertext).ok()?;
    let opened = Zeroizing::new(
        cipher(&shared, wallet_id).decrypt(&[0; 12].into(), Payload { msg: body, aad: &aad(wallet_id) }).ok()?,
    );
    Some(OwnerSignature { signature: opened[..64].try_into().ok()?, public_key: opened[64..].try_into().ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [0x5e; 32];
    fn opened() -> OwnerSignature {
        OwnerSignature { signature: [0x51; 64], public_key: [0x0a; 32] }
    }

    fn sealed() -> [u8; SEALED_LEN] {
        seal(&recipient_key(&SECRET), "wallet-1", &opened(), &[0x77; 64]).unwrap()
    }

    #[test]
    fn what_is_sealed_opens_for_its_key_and_wallet_only() {
        let sealed = sealed();
        assert_eq!(sealed.len(), 1233);
        assert_eq!(sealed[0], FORMAT);
        assert_eq!(open(&SECRET, "wallet-1", &sealed), Some(opened()));

        assert_eq!(open(&[0x5f; 32], "wallet-1", &sealed), None, "another key");
        assert_eq!(open(&SECRET, "wallet-2", &sealed), None, "another wallet");
        assert_eq!(open(&SECRET, "wallet-1", &sealed[..SEALED_LEN - 1]), None, "truncated");
        assert_eq!(open(&SECRET, "wallet-1", &[sealed.as_slice(), &[0]].concat()), None, "longer");
        for first in [0x01, 0x02, 0x03] {
            let mut other = sealed;
            other[0] = first;
            assert_eq!(open(&SECRET, "wallet-1", &other), None, "format {first}");
        }
        for at in [1, 1 + CIPHERTEXT_SIZE - 1, 1 + CIPHERTEXT_SIZE, SEALED_LEN - 1] {
            let mut changed = sealed;
            changed[at] ^= 1;
            assert_eq!(open(&SECRET, "wallet-1", &changed), None, "byte {at}");
        }
    }

    #[test]
    fn fresh_randomness_is_another_seal() {
        let other = seal(&recipient_key(&SECRET), "wallet-1", &opened(), &[0x78; 64]).unwrap();
        assert_ne!(other, sealed());
        assert_eq!(open(&SECRET, "wallet-1", &other), Some(opened()));
    }

    #[test]
    fn the_signature_is_not_printed() {
        let printed = format!("{:?}", opened());
        assert!(!printed.contains(&hex::encode([0x51; 4])), "{printed}");
        assert!(printed.contains(&hex::encode([0x0a; 32])));
    }

    #[test]
    fn a_key_that_is_not_an_x_wing_key_seals_nothing() {
        assert_eq!(seal(&[0xff; RECIPIENT_KEY_LEN], "wallet-1", &opened(), &[0x77; 64]), None);
    }

    #[test]
    fn the_link_names_the_key_by_its_hash() {
        let key = recipient_key(&SECRET);
        assert_eq!(key.len(), 1216);
        assert_ne!(recipient_key_hash(&key), recipient_key_hash(&recipient_key(&[0x5f; 32])));
    }
}
