//! The owner's NEP-413 signature the agent's key comes from: its bytes, and
//! whether a signature is the owner's.

use borsh::BorshSerialize;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::keys::{agent_key_message, AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT};

/// NEP-413's tag: `2^31 + 413`.
const TAG: u32 = 2_147_484_061;

/// The 32 bytes a NEP-413 signature is over: the SHA-256 of the tag and the
/// Borsh of the message, the nonce, the recipient and no callback URL.
pub fn signed_hash(message: &str, nonce: &[u8; 32], recipient: &str) -> [u8; 32] {
    Sha256::digest(signed_bytes(message, nonce, recipient)).into()
}

/// The bytes that are hashed: the tag, then the Borsh of the message, the
/// nonce, the recipient and no callback URL.
pub fn signed_bytes(message: &str, nonce: &[u8; 32], recipient: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    (TAG, message, nonce, recipient, None::<&str>)
        .serialize(&mut bytes)
        .expect("borsh: writing to a Vec does not fail");
    bytes
}

/// Whether `signature` is `owner_key`'s over the agent key's message of
/// `owner` and `wallet_id`. That `owner_key` is a full-access key of `owner`
/// is the caller's to read from the chain.
pub fn is_agent_key_signature(
    owner_key: &[u8; 32],
    signature: &[u8; 64],
    owner: &str,
    wallet_id: &str,
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(owner_key) else {
        return false;
    };
    let hash = signed_hash(&agent_key_message(owner, wallet_id), &AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT);
    key.verify_strict(&hash, &Signature::from_bytes(signature)).is_ok()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    #[test]
    fn the_owners_signature_is_recognised_for_its_owner_and_wallet() {
        let owner = SigningKey::from_bytes(&[0x0a; 32]);
        let key = owner.verifying_key().to_bytes();
        let hash = signed_hash(&agent_key_message("alice.near", "w1"), &AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT);
        let signature = owner.sign(&hash).to_bytes();

        assert!(is_agent_key_signature(&key, &signature, "alice.near", "w1"));
        assert!(!is_agent_key_signature(&key, &signature, "bob.near", "w1"));
        assert!(!is_agent_key_signature(&key, &signature, "alice.near", "w2"));
        let other = SigningKey::from_bytes(&[0x0b; 32]).verifying_key().to_bytes();
        assert!(!is_agent_key_signature(&other, &signature, "alice.near", "w1"));
    }

    /// The tag, then Borsh: a length before each string, the nonce bare, a
    /// zero byte for the absent callback URL.
    #[test]
    fn the_bytes_are_nep_413s() {
        let mut bytes = TAG.to_le_bytes().to_vec();
        bytes.extend(2u32.to_le_bytes());
        bytes.extend(b"hi");
        bytes.extend([7u8; 32]);
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(b"r");
        bytes.push(0);
        assert_eq!(signed_hash("hi", &[7; 32], "r"), <[u8; 32]>::from(Sha256::digest(bytes)));
    }
}
