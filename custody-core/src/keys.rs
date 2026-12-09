//! The two keys of a wallet contract's pair, and where each comes from.
//!
//! Both are ML-DSA-65 keys made from a 32-byte seed (FIPS 204's `ξ`).
//!
//! The TEE's seed is a function of the owner's master and the wallet's id, by
//! the keystore's one derivation: `HMAC-SHA256(owner master, derivation
//! string)`. The enclave derives it when it signs; an owner who has left with
//! their master derives the same key with this function.

use hmac::{Hmac, Mac};
use ml_dsa::{signature::Keypair, MlDsa65, SigningKey};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// A key of a wallet contract's pair.
pub type Key = SigningKey<MlDsa65>;

/// Length of an encoded ML-DSA-65 public key.
pub const PUBLIC_KEY_LEN: usize = 1952;

/// Length of an encoded ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = 3309;

/// The key of the seed `seed`.
pub fn key(seed: &[u8; 32]) -> Key {
    Key::from_seed(&(*seed).into())
}

/// The public key of `key`, as it travels in a half.
pub fn public_key(key: &Key) -> [u8; PUBLIC_KEY_LEN] {
    key.verifying_key().encode().into()
}

const KEY_HASH_DOMAIN: &[u8] = b"near:ml-dsa-65-pubkey-hash:v1";

/// The hash of a public key: what a wallet contract's state holds for it.
/// `SHA3-256("near:ml-dsa-65-pubkey-hash:v1" ‖ key)`, the handle NEAR stores
/// for an ML-DSA-65 access key (NEP-645).
pub fn key_hash(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
    Sha3_256::new_with_prefix(KEY_HASH_DOMAIN).chain_update(public_key).finalize().into()
}

/// The root of the derivation string. No other key of the keystore is derived
/// from a string that starts with it.
pub const TEE_KEY_LABEL_ROOT: &str = "wallet-contract:";

/// The derivation string of the TEE's key for the wallet `wallet_id`. A
/// wallet's id holds no `:` (the keystore's routes refuse one that does), so
/// the string names one wallet and one algorithm.
pub fn tee_key_seed(wallet_id: &str) -> String {
    format!("{TEE_KEY_LABEL_ROOT}ml-dsa-65:{wallet_id}")
}

/// The TEE's key for the wallet `wallet_id` under `owner_master`.
pub fn tee_key(owner_master: &[u8; 32], wallet_id: &str) -> Key {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(owner_master)
        .expect("HMAC takes a key of any size");
    mac.update(tee_key_seed(wallet_id).as_bytes());
    key(&Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes())))
}

/// The agent's key comes from one signature of the owner's own key: a
/// NEP-413 signature over [`agent_key_message`] for the recipient
/// [`AGENT_KEY_RECIPIENT`] with the nonce [`AGENT_KEY_NONCE`]. The owner's
/// key is an Ed25519 key, whose signatures are deterministic, so the owner's
/// wallet makes the same signature again whenever it is asked, and the same
/// key follows: the agent's key needs no backup, and an owner who has left
/// holds it together with the TEE's.
///
/// Whoever is given that signature holds the agent's key. The message says so,
/// and names the one site that asks for it.
pub const AGENT_KEY_RECIPIENT: &str = "outlayer-agent-key";

/// The fixed NEP-413 nonce of the signature the agent's key comes from: the
/// same request has to give the same signature.
pub const AGENT_KEY_NONCE: [u8; 32] = *b"outlayer/agent-key/v2/nonce\0\0\0\0\0";

const AGENT_KEY_DOMAIN: &[u8] = b"outlayer/agent-key/v2";

/// The message the owner signs for the agent's key of the wallet `wallet_id`.
pub fn agent_key_message(owner: &str, wallet_id: &str) -> String {
    format!(
        "This signature is the key of your OutLayer agent. Sign it only on app.outlayer.ai, \
         when you set up or recover an agent.\nOwner: {owner}\nWallet: {wallet_id}"
    )
}

/// The seed of the agent's key, from the owner's signature over
/// [`agent_key_message`]. It is all an agent keeps.
pub fn agent_key_seed(signature: &[u8; 64], owner: &str, wallet_id: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(AGENT_KEY_DOMAIN)
        .expect("HMAC takes a key of any size");
    mac.update(signature);
    mac.update(agent_key_message(owner, wallet_id).as_bytes());
    mac.finalize().into_bytes().into()
}

/// The agent's key from the owner's signature over [`agent_key_message`].
pub fn agent_key(signature: &[u8; 64], owner: &str, wallet_id: &str) -> Key {
    key(&agent_key_seed(signature, owner, wallet_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A change here moves the TEE's key of every wallet contract, and the
    /// contract's state holds the hash of the old one.
    #[test]
    fn the_derivation_is_pinned() {
        let key = tee_key(&[9; 32], "a1b2c3");
        assert_eq!(tee_key_seed("a1b2c3"), "wallet-contract:ml-dsa-65:a1b2c3");
        assert!(tee_key_seed("a1b2c3").starts_with(TEE_KEY_LABEL_ROOT));
        assert_eq!(
            hex::encode(key_hash(&public_key(&key))),
            "47303a818c0024e0e6d4eb8de7e61a57370c1f3ddf6ae1d6616f9f566492299e"
        );
    }

    /// The key hash is the handle NEAR computes: the pair of seeds
    /// `00..1f` and `20..3f` in the contract's `vectors/proofs.json`.
    #[test]
    fn the_key_hash_is_the_contracts() {
        let seed = |first: u8| core::array::from_fn(|i| first + i as u8);
        assert_eq!(
            hex::encode([key_hash(&public_key(&key(&seed(0)))), key_hash(&public_key(&key(&seed(32))))].concat()),
            "17e4f20f81dd8a0b47c13e64ac6f3dbfc87c9068f8b7826d77fab694dfc87bdaadeb618231d7a7a29ddfdc986382a008d46932ab2bbd0a3f9eb68ff2ccfeaa97"
        );
    }

    #[test]
    fn another_master_or_another_wallet_is_another_key() {
        let hash = |master: &[u8; 32], wallet: &str| key_hash(&public_key(&tee_key(master, wallet)));
        let key = hash(&[9; 32], "a1b2c3");
        assert_ne!(key, hash(&[8; 32], "a1b2c3"));
        assert_ne!(key, hash(&[9; 32], "a1b2c4"));
    }

    #[test]
    fn the_agent_key_follows_from_the_signature_the_owner_and_the_wallet() {
        let seed = agent_key_seed(&[7; 64], "alice.near", "a1b2c3");
        assert_eq!(seed, agent_key_seed(&[7; 64], "alice.near", "a1b2c3"));
        assert_ne!(seed, agent_key_seed(&[8; 64], "alice.near", "a1b2c3"));
        assert_ne!(seed, agent_key_seed(&[7; 64], "bob.near", "a1b2c3"));
        assert_ne!(seed, agent_key_seed(&[7; 64], "alice.near", "a1b2c4"));
        assert_eq!(public_key(&agent_key(&[7; 64], "alice.near", "a1b2c3")), public_key(&key(&seed)));
        assert_eq!(AGENT_KEY_NONCE.len(), 32);
        assert!(agent_key_message("alice.near", "a1b2c3").ends_with("Owner: alice.near\nWallet: a1b2c3"));
    }
}
