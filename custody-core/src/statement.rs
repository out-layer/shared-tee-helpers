//! What a keystore states about a wallet contract's TEE key.
//!
//! The coordinator carries the TEE key's hash from the keystore to the
//! owner's page and to the agent; a coordinator that put its own there would
//! hold the enclave's half of every wallet contract set up meanwhile. So the
//! hash comes with this statement, signed by the keystore's registration
//! key, and whoever uses the hash checks the signature and asks the DAO
//! (`is_keystore_approved`) whether that key is a keystore's.
//!
//! The registration key signs NEAR transactions too. The statement is text
//! far longer than 32 bytes, so it is never a transaction hash or a NEP-413
//! hash that key could be asked to sign elsewhere.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::standard::{KeyRoot, WalletStandard};

/// The first line of a statement.
pub const TAG: &str = "OUTLAYER_WALLET_CONTRACT_TEE_KEY/V2";

/// That `tee_hash` is the hash of the TEE's key of the wallet `wallet_id` in
/// the owner scope `scope`, for a wallet contract of `standard`, derived
/// under `root`, said by a keystore of the DAO `dao`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement<'a> {
    pub dao: &'a str,
    /// `owner:<account>:<generation>`.
    pub scope: &'a str,
    pub wallet_id: &'a str,
    pub standard: WalletStandard,
    pub root: KeyRoot,
    pub tee_hash: [u8; 32],
}

impl Statement<'_> {
    /// The text that is signed: one field per line, joined by `\n`, with no
    /// newline at the end. `None` when a field holds a line break, which
    /// would let it pass for another field, or the wallet's id holds a `:`,
    /// which no wallet's id does.
    pub fn text(&self) -> Option<String> {
        if [self.dao, self.scope, self.wallet_id].iter().any(|field| field.contains(['\n', '\r']))
            || self.wallet_id.contains(':')
        {
            return None;
        }
        Some(
            [
                TAG.to_string(),
                format!("dao:{}", self.dao),
                format!("scope:{}", self.scope),
                format!("wallet:{}", self.wallet_id),
                format!("standard:{}", self.standard),
                format!("root:{}", self.root),
                format!("tee_hash:{}", hex::encode(self.tee_hash)),
            ]
            .join("\n"),
        )
    }

    /// Whether `signature` is `keystore_key`'s over this statement. That the
    /// key is an approved keystore's is the caller's to ask the DAO.
    pub fn verify(&self, keystore_key: &[u8; 32], signature: &[u8; 64]) -> bool {
        let (Some(text), Ok(key)) = (self.text(), VerifyingKey::from_bytes(keystore_key)) else {
            return false;
        };
        key.verify_strict(text.as_bytes(), &Signature::from_bytes(signature)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn statement() -> Statement<'static> {
        Statement {
            dao: "dao.outlayer.near",
            scope: "owner:alice.near:1",
            wallet_id: "7c9e6679-7425-40de-944b-e07fc1f90ae7",
            standard: WalletStandard::TwoKeyMlDsa65,
            root: KeyRoot::CkdBls12381Epoch0,
            tee_hash: [0xe2; 32],
        }
    }

    #[test]
    fn the_text_is_pinned() {
        assert_eq!(
            statement().text().unwrap(),
            format!(
                "OUTLAYER_WALLET_CONTRACT_TEE_KEY/V2\ndao:dao.outlayer.near\nscope:owner:alice.near:1\n\
                 wallet:7c9e6679-7425-40de-944b-e07fc1f90ae7\nstandard:wallet-two-key-ml-dsa-65\n\
                 root:ckd-bls12-381:0\ntee_hash:{}",
                "e2".repeat(32)
            )
        );
    }

    #[test]
    fn a_statement_verifies_for_its_fields_and_its_signer_only() {
        let keystore = SigningKey::from_bytes(&[0x33; 32]);
        let key = keystore.verifying_key().to_bytes();
        let signature = keystore.sign(statement().text().unwrap().as_bytes()).to_bytes();
        assert!(statement().verify(&key, &signature));

        for changed in [
            Statement { dao: "dao.outlayer.testnet", ..statement() },
            Statement { scope: "owner:alice.near:2", ..statement() },
            Statement { wallet_id: "7c9e6679-7425-40de-944b-e07fc1f90ae8", ..statement() },
            Statement { tee_hash: [0xe3; 32], ..statement() },
        ] {
            assert!(!changed.verify(&key, &signature), "{changed:?}");
        }
        let other = SigningKey::from_bytes(&[0x34; 32]).verifying_key().to_bytes();
        assert!(!statement().verify(&other, &signature));
    }

    /// A field cannot carry a line of its own.
    #[test]
    fn a_line_break_in_a_field_is_no_statement() {
        let forged = Statement { wallet_id: "w\nroot:other", ..statement() };
        assert_eq!(forged.text(), None);
        assert_eq!(Statement { wallet_id: "ml-dsa-65:w", ..statement() }.text(), None);
        assert_eq!(Statement { scope: "owner:a.near:0\r", ..statement() }.text(), None);
        assert!(!forged.verify(&[0; 32], &[0; 64]));
    }
}
