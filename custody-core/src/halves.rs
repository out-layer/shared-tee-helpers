//! The two signatures of a move, and the pair they are checked against.
//!
//! A half is a public key and its ML-DSA-65 signature over a role prefix and
//! the request's hash. The wallet contract's state holds the hash of each
//! key, not the key, so a half proves nothing until its key is held to the
//! hash read from the chain: every function here that verifies takes the
//! hash. No function here signs a bare hash: a half is made over a
//! [`RequestMessage`], so the one who signs has the message.
//!
//! The two roles sign through two functions. The agent's half
//! ([`sign_agent_half`]) is over a message the agent holds. The TEE's half
//! ([`sign_tee_half`]) is over a [`Built`] and nothing else: a [`Built`]
//! comes only from [`build`](crate::moves::build), so no public function of
//! this crate puts the TEE's prefix and a key under a message [`build`] did
//! not make. What [`build`] checks is what the TEE's half is known to be
//! over: one promise to another account, never to the wallet contract
//! itself, with account ids, method and gas within their rules, and a
//! transfer of an amount that is not zero. That the request is for the
//! operation a policy judged is not in the type: it is the code of the one
//! who calls [`build`] and then signs.

use std::fmt;

use ml_dsa::{signature::Verifier, MlDsa65, Signature, VerifyingKey};

use crate::{
    keys::{key_hash, public_key, Key, PUBLIC_KEY_LEN, SIGNATURE_LEN},
    message::RequestMessage,
    moves::Built,
    text, AGENT_PREFIX, TEE_PREFIX,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Agent,
    Tee,
}

impl Role {
    const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Agent => AGENT_PREFIX,
            Self::Tee => TEE_PREFIX,
        }
    }
}

/// The 32 bytes FIPS 204 calls `rnd` that make a signature deterministic.
/// Vectors are made with it; a signature that guards funds takes fresh random
/// bytes from its caller.
pub const DETERMINISTIC: [u8; 32] = [0; 32];

/// Sign `message`: pure ML-DSA-65 with an empty context, `rnd` as FIPS 204's
/// per-signature randomness.
pub(crate) fn sign(key: &Key, message: &[u8], rnd: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
    // M' of the pure variant: a zero byte, the context's length (none), the message
    key.expanded_key().sign_internal(&[&[0, 0], message], &(*rnd).into()).encode().into()
}

/// Whether `signature` is `public_key`'s over `message`.
pub(crate) fn verify(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let Some(signature) = Signature::<MlDsa65>::decode(signature.into()) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(public_key.into()).verify(message, &signature).is_ok()
}

fn signed_bytes(role: Role, hash: &[u8; 32]) -> Vec<u8> {
    [role.prefix(), hash].concat()
}

/// One role's part of a proof: its public key and its signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Half {
    pub public_key: [u8; PUBLIC_KEY_LEN],
    pub signature: [u8; SIGNATURE_LEN],
}

impl fmt::Debug for Half {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Half(key {})", hex::encode(key_hash(&self.public_key)))
    }
}

impl Half {
    /// As JSON: `{"public_key":"…","signature":"…"}`, standard base64 with
    /// padding, no whitespace.
    pub fn to_json(&self) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        format!(
            r#"{{"public_key":"{}","signature":"{}"}}"#,
            STANDARD.encode(self.public_key),
            STANDARD.encode(self.signature)
        )
    }

    /// From [`to_json`](Self::to_json)'s text and no other.
    pub fn from_json(text: &str) -> Option<Self> {
        let (half, rest) = Self::off_the_front(text)?;
        rest.is_empty().then_some(half)
    }

    fn off_the_front(text: &str) -> Option<(Self, &str)> {
        let text = text.strip_prefix(r#"{"public_key":""#)?;
        let (public_key, text) = text.split_at_checked(PUBLIC_KEY_LEN.div_ceil(3) * 4)?;
        let text = text.strip_prefix(r#"","signature":""#)?;
        let (signature, text) = text.split_at_checked(SIGNATURE_LEN.div_ceil(3) * 4)?;
        let text = text.strip_prefix(r#""}"#)?;
        Some((Self { public_key: text::base64(public_key)?, signature: text::base64(signature)? }, text))
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    use super::Half;
    use crate::text;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields, rename = "Half")]
    struct Text {
        public_key: String,
        signature: String,
    }

    impl Serialize for Half {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use base64::{engine::general_purpose::STANDARD, Engine};
            Text { public_key: STANDARD.encode(self.public_key), signature: STANDARD.encode(self.signature) }
                .serialize(s)
        }
    }

    impl<'de> Deserialize<'de> for Half {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let text = Text::deserialize(d)?;
            Ok(Self {
                public_key: text::base64(&text.public_key)
                    .ok_or_else(|| D::Error::custom("public_key is not 1952 bytes in padded base64"))?,
                signature: text::base64(&text.signature)
                    .ok_or_else(|| D::Error::custom("signature is not 3309 bytes in padded base64"))?,
            })
        }
    }
}

/// The half of `role` over `msg`, with `rnd` as the signature's randomness.
fn half(role: Role, key: &Key, msg: &RequestMessage, rnd: &[u8; 32]) -> Half {
    Half { public_key: public_key(key), signature: sign(key, &signed_bytes(role, &msg.hash()), rnd) }
}

/// The TEE's half over a request [`build`](crate::moves::build) made, with
/// `rnd` as the signature's randomness.
///
/// ```
/// use outlayer_custody::{
///     halves::{sign_tee_half, DETERMINISTIC},
///     keys::key,
///     moves::{build, Chain, Context, Move},
/// };
///
/// let built = build(
///     &Move::NearTransfer { to: "bob.near".to_string(), amount: 1 },
///     &Context {
///         chain: Chain::Mainnet,
///         wallet_contract: "trader.alice.near".to_string(),
///         intents_contract: "intents.near".to_string(),
///         nonce: 0,
///         created_at_ns: 1_800_000_000_000_000_000,
///     },
/// )
/// .unwrap();
/// sign_tee_half(&key(&[2; 32]), &built, &DETERMINISTIC);
/// ```
///
/// It takes a [`Built`] and no message: a [`RequestMessage`] is not one.
///
/// ```compile_fail
/// use outlayer_custody::{
///     halves::{sign_tee_half, DETERMINISTIC},
///     keys::key,
///     message::RequestMessage,
/// };
///
/// fn tee_half_over(msg: &RequestMessage) {
///     sign_tee_half(&key(&[2; 32]), msg, &DETERMINISTIC);
/// }
/// ```
///
/// A [`Built`] is not written around a message outside the module that
/// builds it:
///
/// ```compile_fail
/// use outlayer_custody::{message::RequestMessage, moves::Built};
///
/// fn wrap(msg: RequestMessage) -> Built {
///     Built(msg)
/// }
/// ```
///
/// and it is not read from bytes:
///
/// ```compile_fail
/// use outlayer_custody::moves::Built;
///
/// fn read(text: &str) -> Built {
///     serde_json::from_str(text).unwrap()
/// }
/// ```
pub fn sign_tee_half(key: &Key, built: &Built, rnd: &[u8; 32]) -> Half {
    half(Role::Tee, key, built.message(), rnd)
}

/// The agent's half over `msg`, with `rnd` as the signature's randomness.
pub fn sign_agent_half(key: &Key, msg: &RequestMessage, rnd: &[u8; 32]) -> Half {
    half(Role::Agent, key, msg, rnd)
}

fn verify_half_over_hash(role: Role, key_hash_on_chain: &[u8; 32], hash: &[u8; 32], half: &Half) -> bool {
    &key_hash(&half.public_key) == key_hash_on_chain
        && verify(&half.public_key, &signed_bytes(role, hash), &half.signature)
}

/// Whether `half` is the half of `role` over `msg` by the key whose hash the
/// wallet contract holds for that role, `key_hash_on_chain`.
pub fn verify_half(role: Role, key_hash_on_chain: &[u8; 32], msg: &RequestMessage, half: &Half) -> bool {
    verify_half_over_hash(role, key_hash_on_chain, &msg.hash(), half)
}

/// Length of a proof as text.
pub const PROOF_LEN: usize = 14113;

/// The proof the contract takes, in its one text form:
/// `{"agent":<half>,"tee":<half>}`.
pub fn proof(agent: &Half, tee: &Half) -> String {
    format!(r#"{{"agent":{},"tee":{}}}"#, agent.to_json(), tee.to_json())
}

/// The halves of a proof, from [`proof`]'s text and no other.
pub fn parse_proof(text: &str) -> Option<(Half, Half)> {
    let text = text.strip_prefix(r#"{"agent":"#)?;
    let (agent, text) = Half::off_the_front(text)?;
    let text = text.strip_prefix(r#","tee":"#)?;
    let (tee, text) = Half::off_the_front(text)?;
    (text == "}").then_some((agent, tee))
}

/// The pair in a wallet contract's state: the hash of the agent's public key
/// and the hash of the TEE's ([`key_hash`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHashPair {
    pub agent: [u8; 32],
    pub tee: [u8; 32],
}

impl KeyHashPair {
    /// The pair of two keys.
    pub fn of(agent: &[u8; PUBLIC_KEY_LEN], tee: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self { agent: key_hash(agent), tee: key_hash(tee) }
    }

    /// From the contract's text form, `hash(agent) ‖ hash(tee)` as 128
    /// characters of lowercase hex, as `w_public_key()` returns it and
    /// `w_init` takes it. `None` for any other text and for two equal hashes.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text::hex::<64>(text)?;
        let pair = Self { agent: bytes[..32].try_into().ok()?, tee: bytes[32..].try_into().ok()? };
        pair.is_valid().then_some(pair)
    }

    fn is_valid(&self) -> bool {
        self.agent != self.tee
    }

    fn verify_over_hash(&self, hash: &[u8; 32], proof: &str) -> bool {
        let Some((agent, tee)) = parse_proof(proof) else {
            return false;
        };
        self.is_valid()
            && verify_half_over_hash(Role::Agent, &self.agent, hash, &agent)
            && verify_half_over_hash(Role::Tee, &self.tee, hash, &tee)
    }

    /// Whether the contract holding this pair accepts `proof` for `msg`.
    pub fn verify(&self, msg: &RequestMessage, proof: &str) -> bool {
        self.verify_over_hash(&msg.hash(), proof)
    }
}

impl fmt::Display for KeyHashPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", hex::encode(self.agent), hex::encode(self.tee))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        keys::key,
        moves::{build, Chain, Context, Move},
    };

    const VECTORS: &str = include_str!("../vectors/proofs.json");

    fn a_message() -> RequestMessage {
        use crate::message::{Action, Promise};
        RequestMessage {
            chain_id: "mainnet".to_string(),
            signer_id: "trader.alice.near".to_string(),
            nonce: 0,
            created_at_ns: 1_800_000_000_000_000_000,
            promise: Promise { receiver_id: "bob.near".to_string(), action: Action::Transfer { amount: 1 } },
        }
    }

    /// [`a_message`], as `build` makes it.
    fn a_built() -> Built {
        let built = build(
            &Move::NearTransfer { to: "bob.near".to_string(), amount: 1 },
            &Context {
                chain: Chain::Mainnet,
                wallet_contract: "trader.alice.near".to_string(),
                intents_contract: "intents.near".to_string(),
                nonce: 0,
                created_at_ns: 1_800_000_000_000_000_000,
            },
        )
        .unwrap();
        assert_eq!(built.message(), &a_message());
        built
    }

    #[derive(Deserialize)]
    struct Vectors {
        agent_prefix: String,
        tee_prefix: String,
        proof_len: usize,
        seeds: BTreeMap<String, String>,
        hash: String,
        other_hash: String,
        public_key: String,
        built: Vec<ProofVector>,
        texts: Vec<Text>,
    }

    #[derive(Deserialize)]
    struct ProofVector {
        name: String,
        agent: Spec,
        tee: Spec,
        proof_sha256: String,
        valid: bool,
    }

    #[derive(Deserialize)]
    struct Spec {
        key: String,
        prefix: String,
        hash: String,
        zeros: bool,
    }

    #[derive(Deserialize)]
    struct Text {
        name: String,
        proof: String,
        valid: bool,
    }

    /// The file is byte-identical to the one in the contract's repository
    /// (`contracts/wallet/signatures/two-key-ml-dsa-65/vectors/proofs.json`),
    /// where a test holds the same hash.
    #[test]
    fn the_vectors_are_the_contracts() {
        assert_eq!(
            hex::encode(Sha256::digest(VECTORS)),
            "a5af09105a31b444a08556fbc7e18a8cf6526de8ae371d20dbfa79f06878bb52"
        );
    }

    /// This crate builds every proof of the file to the same text, and
    /// accepts and refuses as the file states.
    #[test]
    fn vectors_are_built_and_verify_as_stated() {
        let v: Vectors = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(v.agent_prefix.as_bytes(), AGENT_PREFIX);
        assert_eq!(v.tee_prefix.as_bytes(), TEE_PREFIX);
        assert_eq!(v.proof_len, PROOF_LEN);

        let key_of = |name: &str| key(&text::hex(&v.seeds[name]).unwrap());
        let hash_of = |name: &str| -> [u8; 32] {
            text::hex(match name {
                "hash" => &v.hash,
                "other_hash" => &v.other_hash,
                other => panic!("hash {other}"),
            })
            .unwrap()
        };
        let half = |spec: &Spec| {
            let prefix: &[u8] = match spec.prefix.as_str() {
                "agent" => AGENT_PREFIX,
                "tee" => TEE_PREFIX,
                "none" => b"",
                other => panic!("prefix {other}"),
            };
            let key = key_of(&spec.key);
            Half {
                public_key: public_key(&key),
                signature: if spec.zeros {
                    [0; SIGNATURE_LEN]
                } else {
                    sign(&key, &[prefix, &hash_of(&spec.hash)].concat(), &DETERMINISTIC)
                },
            }
        };

        let pair = KeyHashPair::parse(&v.public_key).unwrap();
        assert_eq!(pair, KeyHashPair::of(&public_key(&key_of("agent")), &public_key(&key_of("tee"))));
        let hash = hash_of("hash");

        assert!(v.built.iter().any(|case| case.valid));
        for case in &v.built {
            let text = proof(&half(&case.agent), &half(&case.tee));
            assert_eq!(text.len(), PROOF_LEN, "{}", case.name);
            assert_eq!(hex::encode(Sha256::digest(&text)), case.proof_sha256, "{}", case.name);
            assert_eq!(pair.verify_over_hash(&hash, &text), case.valid, "{}", case.name);
        }
        for case in &v.texts {
            assert_eq!(pair.verify_over_hash(&hash, &case.proof), case.valid, "{}", case.name);
            assert_eq!(parse_proof(&case.proof).is_some(), case.valid, "{}", case.name);
        }
    }

    #[test]
    fn a_half_is_held_to_the_hash_on_chain() {
        let (agent, stranger) = (key(&[1; 32]), key(&[2; 32]));
        let msg = a_message();
        let half = sign_agent_half(&agent, &msg, &DETERMINISTIC);
        let on_chain = key_hash(&public_key(&agent));

        assert!(verify_half(Role::Agent, &on_chain, &msg, &half));
        // the other role's prefix
        assert!(!verify_half(Role::Tee, &on_chain, &msg, &half));
        // a half that verifies under the key it carries, which is not the one on chain
        let strangers = sign_agent_half(&stranger, &msg, &DETERMINISTIC);
        assert!(verify(&strangers.public_key, &signed_bytes(Role::Agent, &msg.hash()), &strangers.signature));
        assert!(!verify_half(Role::Agent, &on_chain, &msg, &strangers));
        // the right key with another's signature
        let mixed = Half { public_key: half.public_key, signature: strangers.signature };
        assert!(!verify_half(Role::Agent, &on_chain, &msg, &mixed));
    }

    /// Random bytes change the signature and not whether it verifies.
    #[test]
    fn a_hedged_half_verifies() {
        let agent = key(&[1; 32]);
        let msg = a_message();
        let on_chain = key_hash(&public_key(&agent));
        let (a, b) = (
            sign_agent_half(&agent, &msg, &DETERMINISTIC),
            sign_agent_half(&agent, &msg, &[7; 32]),
        );
        assert_ne!(a.signature, b.signature);
        assert!(verify_half(Role::Agent, &on_chain, &msg, &a));
        assert!(verify_half(Role::Agent, &on_chain, &msg, &b));
    }

    #[test]
    fn a_half_and_a_proof_have_one_text() {
        let (agent, tee) = (key(&[1; 32]), key(&[2; 32]));
        let built = a_built();
        let (a, e) = (
            sign_agent_half(&agent, built.message(), &DETERMINISTIC),
            sign_tee_half(&tee, &built, &DETERMINISTIC),
        );

        let text = a.to_json();
        assert_eq!(Half::from_json(&text), Some(a.clone()));
        for refused in [format!(" {text}"), format!("{text} "), text.replacen(':', ": ", 1), text.replacen("=\"", "\"", 1), String::new()] {
            assert_eq!(Half::from_json(&refused), None);
        }

        let text = proof(&a, &e);
        assert_eq!(text.len(), PROOF_LEN);
        assert_eq!(parse_proof(&text), Some((a.clone(), e.clone())));
        assert_eq!(parse_proof(&format!("{text}\n")), None);
        assert_eq!(parse_proof(&format!(r#"{{"tee":{},"agent":{}}}"#, e.to_json(), a.to_json())), None);

        #[cfg(feature = "serde")]
        {
            assert_eq!(serde_json::to_string(&a).unwrap(), a.to_json());
            assert_eq!(serde_json::from_str::<Half>(&a.to_json()).unwrap(), a);
            let unpadded = a.to_json().replacen("=\"", "\"", 1);
            assert!(serde_json::from_str::<Half>(&unpadded).is_err());
            let extra = a.to_json().replacen('{', r#"{"x":1,"#, 1);
            assert!(serde_json::from_str::<Half>(&extra).is_err());
        }
    }

    /// A pair of equal hashes verifies nothing, however it was made: one key
    /// signing under both prefixes is one key, not two.
    #[test]
    fn a_pair_of_equal_hashes_accepts_nothing() {
        let one = key(&[1; 32]);
        let built = a_built();
        let msg = built.message();
        let hash = key_hash(&public_key(&one));
        let both = proof(
            &sign_agent_half(&one, msg, &DETERMINISTIC),
            &sign_tee_half(&one, &built, &DETERMINISTIC),
        );
        assert!(verify_half(Role::Agent, &hash, msg, &parse_proof(&both).unwrap().0));
        assert!(verify_half(Role::Tee, &hash, msg, &parse_proof(&both).unwrap().1));
        assert!(!KeyHashPair { agent: hash, tee: hash }.verify(msg, &both));
    }

    #[test]
    fn the_pair_round_trips_through_its_text() {
        let pair = KeyHashPair::of(&public_key(&key(&[1; 32])), &public_key(&key(&[2; 32])));
        let text = pair.to_string();
        assert_eq!(KeyHashPair::parse(&text), Some(pair));
        for refused in [
            text.to_uppercase(),
            format!("0x{text}"),
            format!("{text}00"),
            text[..126].to_string(),
            format!("{},{}", &text[..64], &text[64..]),
            format!("{0}{0}", &text[..64]),
            String::new(),
        ] {
            assert_eq!(KeyHashPair::parse(&refused), None, "{refused}");
        }
    }
}
