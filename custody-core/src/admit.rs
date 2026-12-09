//! Whether an account is a wallet contract the TEE signs for.
//!
//! One rule, checked on what the chain says about the account at the moment
//! of the request. Everything else about the account (its own access keys,
//! its balance) is the owner's and is not looked at.

use std::fmt;

use crate::{halves::KeyHashPair, standard::WalletStandard};

/// What the chain says about an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The hash of the account's code: its own, or its global contract's.
    pub code_hash: [u8; 32],
    /// `w_public_key()`.
    pub public_key: String,
    /// `w_extensions()`.
    pub extensions: Vec<String>,
    /// `w_is_signature_allowed()`.
    pub signature_allowed: bool,
}

/// An account that passed [`admit`], with the pair of keys in its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    pub pair: KeyHashPair,
    pub standard: WalletStandard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The account does not run the approved build, or the build is of no
    /// standard this code knows.
    CodeHash,
    /// The contract has an extension: an account with full control of it.
    Extension(String),
    /// The contract does not accept signatures.
    SignatureDisabled,
    /// `w_public_key()` is not a pair of key hashes.
    PublicKey,
    /// The pair's TEE key is not this wallet's.
    TeeKey,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CodeHash => f.write_str(
                "the account does not run an approved build of the wallet contract",
            ),
            Self::Extension(account) => write!(
                f,
                "the wallet contract has an extension, `{account}`, which has full control of it"
            ),
            Self::SignatureDisabled => f.write_str("the wallet contract does not accept signatures"),
            Self::PublicKey => f.write_str("the wallet contract's public key is not a pair of key hashes"),
            Self::TeeKey => f.write_str(
                "the wallet contract was not set up for this wallet: its TEE key is another wallet's",
            ),
        }
    }
}

/// Admit an account as the wallet contract of the wallet whose TEE key
/// hashes to `tee`: it runs one of the `approved` builds (the keystore DAO's
/// list), a build of a known standard, has no extension, accepts signatures, and holds a pair whose
/// TEE hash is `tee`.
///
/// The second line behind the request's shape (`message`): the TEE signs
/// nothing that adds an extension, and a wallet contract that has one anyway
/// is not served, since the extension can move its funds past both
/// signatures. Every one of these checks stays.
pub fn admit(approved: &[[u8; 32]], tee: &[u8; 32], observed: &Observed) -> Result<Admitted, Fault> {
    if !approved.contains(&observed.code_hash) {
        return Err(Fault::CodeHash);
    }
    let standard = WalletStandard::of_build(&observed.code_hash).ok_or(Fault::CodeHash)?;
    if let Some(extension) = observed.extensions.first() {
        return Err(Fault::Extension(extension.clone()));
    }
    if !observed.signature_allowed {
        return Err(Fault::SignatureDisabled);
    }
    let pair = KeyHashPair::parse(&observed.public_key).ok_or(Fault::PublicKey)?;
    if &pair.tee != tee {
        return Err(Fault::TeeKey);
    }
    Ok(Admitted { pair, standard })
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::keys::{key, public_key};

    fn code_hash() -> [u8; 32] {
        *WalletStandard::TwoKeyMlDsa65.builds().next().unwrap()
    }

    fn pair() -> KeyHashPair {
        KeyHashPair::of(&public_key(&key(&[1; 32])), &public_key(&key(&[2; 32])))
    }

    fn observed() -> Observed {
        Observed {
            code_hash: code_hash(),
            public_key: pair().to_string(),
            extensions: Vec::new(),
            signature_allowed: true,
        }
    }

    fn admitted(observed: &Observed) -> Result<Admitted, Fault> {
        admit(&[code_hash()], &pair().tee, observed)
    }

    #[test]
    fn the_one_admitted_case() {
        assert_eq!(admitted(&observed()), Ok(Admitted { pair: pair(), standard: WalletStandard::TwoKeyMlDsa65 }));
    }

    #[test]
    fn each_fault() {
        let swapped = KeyHashPair { agent: pair().tee, tee: pair().agent };
        let cases = [
            (Observed { code_hash: [0; 32], ..observed() }, Fault::CodeHash),
            (
                Observed { extensions: vec!["owner.near".to_string()], ..observed() },
                Fault::Extension("owner.near".to_string()),
            ),
            (Observed { signature_allowed: false, ..observed() }, Fault::SignatureDisabled),
            (Observed { public_key: String::new(), ..observed() }, Fault::PublicKey),
            (Observed { public_key: pair().to_string().to_uppercase(), ..observed() }, Fault::PublicKey),
            (
                Observed { public_key: hex::encode([pair().tee, pair().tee].concat()), ..observed() },
                Fault::PublicKey,
            ),
            (Observed { public_key: swapped.to_string(), ..observed() }, Fault::TeeKey),
        ];
        for (observed, fault) in cases {
            assert_eq!(admitted(&observed), Err(fault), "{observed:?}");
        }

        // the same account, asked about as another wallet's
        let other = crate::keys::key_hash(&public_key(&key(&[3; 32])));
        assert_eq!(admit(&[code_hash()], &other, &observed()), Err(Fault::TeeKey));

        // a known build the DAO does not list
        assert_eq!(admit(&[], &pair().tee, &observed()), Err(Fault::CodeHash));
        assert_eq!(admit(&[[0xc1; 32]], &pair().tee, &observed()), Err(Fault::CodeHash));

        // an approved build this code has no standard for
        let unknown = Observed { code_hash: [0xc0; 32], ..observed() };
        assert_eq!(admit(&[[0xc0; 32]], &pair().tee, &unknown), Err(Fault::CodeHash));
    }

    /// An account that fails more than one check is refused all the same.
    #[test]
    fn faults_do_not_cancel() {
        let observed = Observed {
            code_hash: [0; 32],
            public_key: String::new(),
            extensions: vec!["owner.near".to_string()],
            signature_allowed: false,
        };
        assert!(admitted(&observed).is_err());
    }
}
