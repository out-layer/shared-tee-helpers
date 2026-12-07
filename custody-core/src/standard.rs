//! What a wallet contract is made of besides its pair: the signing standard
//! its build implements, and the root its TEE key comes from.
//!
//! Both are closed sets. A value outside them is refused; nothing here is
//! inferred from a length or tried in turn.

use std::fmt;

/// The signing standard of a wallet contract: how many keys, which algorithm,
/// what each signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletStandard {
    /// Two ML-DSA-65 keys, the agent's and the TEE's, a signature of each
    /// (`wallet-two-key-ml-dsa-65`).
    TwoKeyMlDsa65,
}

/// The builds this crate knows, by the hash of their code, and the standard
/// each implements. A build is served when it is here AND on the keystore
/// DAO's list: this table says what the bytes of a build mean, the DAO says
/// that it may be used.
const BUILDS: &[([u8; 32], WalletStandard)] = &[(
    // 7kAGM1qsPXaU2dL7vaUxwM3K4UhHmsq68HPtpbuUvga9
    [
        0x64, 0x34, 0x92, 0x63, 0x8a, 0xb7, 0xa0, 0xff, 0x33, 0x6f, 0x28, 0xde, 0xc2, 0xe9, 0xcf,
        0xb0, 0x30, 0x70, 0x10, 0x43, 0x65, 0xf7, 0xf6, 0x64, 0x6f, 0xfe, 0x32, 0xd3, 0x73, 0x0a,
        0x10, 0x76,
    ],
    WalletStandard::TwoKeyMlDsa65,
)];

impl WalletStandard {
    /// The name in the contract's metadata.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TwoKeyMlDsa65 => "wallet-two-key-ml-dsa-65",
        }
    }

    /// The standard of the build whose code hashes to `code_hash`.
    pub fn of_build(code_hash: &[u8; 32]) -> Option<Self> {
        BUILDS.iter().find(|(hash, _)| hash == code_hash).map(|(_, standard)| *standard)
    }

    /// The known builds of this standard.
    pub fn builds(self) -> impl Iterator<Item = &'static [u8; 32]> {
        BUILDS.iter().filter(move |(_, standard)| *standard == self).map(|(hash, _)| hash)
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::TwoKeyMlDsa65].into_iter().find(|standard| standard.name() == name)
    }
}

impl fmt::Display for WalletStandard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Where a master comes from: a source and an epoch. Every key of an owner's
/// wallet, the TEE key of its wallet contract included, comes from the
/// owner's master, so a root belongs to an owner's generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRoot {
    /// NEAR MPC's CKD on its BLS12-381 domain, the default master asked with
    /// the empty derivation path.
    CkdBls12381Epoch0,
}

impl KeyRoot {
    /// The roots a new wallet contract may be created under.
    pub const FOR_NEW_WALLETS: &'static [Self] = &[Self::CkdBls12381Epoch0];

    pub const fn name(self) -> &'static str {
        match self {
            Self::CkdBls12381Epoch0 => "ckd-bls12-381:0",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::CkdBls12381Epoch0].into_iter().find(|root| root.name() == name)
    }
}

impl fmt::Display for KeyRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_names_its_standard_and_an_unknown_one_names_none() {
        for hash in WalletStandard::TwoKeyMlDsa65.builds() {
            assert_eq!(WalletStandard::of_build(hash), Some(WalletStandard::TwoKeyMlDsa65));
        }
        assert!(WalletStandard::TwoKeyMlDsa65.builds().next().is_some());
        assert_eq!(WalletStandard::of_build(&[0; 32]), None);
    }

    #[test]
    fn names_have_one_spelling() {
        let standard = WalletStandard::TwoKeyMlDsa65;
        assert_eq!(WalletStandard::parse(standard.name()), Some(standard));
        assert_eq!(standard.to_string(), "wallet-two-key-ml-dsa-65");
        for refused in ["wallet-two-key", "Wallet-Two-Key-Ml-Dsa-65", "wallet-two-key-ml-dsa-65 ", ""] {
            assert_eq!(WalletStandard::parse(refused), None, "{refused:?}");
        }

        let root = KeyRoot::CkdBls12381Epoch0;
        assert_eq!(KeyRoot::parse(root.name()), Some(root));
        assert_eq!(root.to_string(), "ckd-bls12-381:0");
        for refused in ["ckd-bls12-381", "ckd-bls12-381:1", "CKD-BLS12-381:0", ""] {
            assert_eq!(KeyRoot::parse(refused), None, "{refused:?}");
        }
        assert_eq!(KeyRoot::FOR_NEW_WALLETS, [root]);
    }
}
