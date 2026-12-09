//! TEE Auth - shared challenge-response authentication for TEE workers
//!
//! Used by coordinator and keystore-worker to verify that a worker
//! possesses a private key registered on the register-contract via TDX attestation.
//!
//! Flow:
//! 1. Server generates random challenge via `generate_challenge()`
//! 2. Worker signs challenge with TEE private key
//! 3. Server verifies signature via `verify_signature()`
//! 4. Server checks the key is a function-call key on the register contract via `check_access_key_on_contract()`

use near_crypto::{KeyType, PublicKey, Signature};
use rand::RngCore;
use std::str::FromStr;

pub mod access_limits;
pub mod binding;
pub mod code_hash;
pub mod contract_vote;
pub mod custody_op;
pub use custody_core;
pub mod hos;
pub mod secrets_ref;
pub mod signer_key;
/// NEAR's shape for an account id, for every door that takes one — not only
/// a `secrets_ref`.
pub use secrets_ref::account_id_is_well_formed;
/// Golden vectors transcribed from the HoS wallet's own test suite — test-only,
/// because their whole job is to fail when our mirror of that contract drifts.
#[cfg(test)]
mod hos_contract_vectors;
pub mod wallet_policy;
pub mod wallet_request_decode;

/// Which signature schemes the server is willing to accept for TEE session auth.
///
/// The worker announces its scheme in the `public_key`/`signature` strings (NEAR canonical
/// form, e.g. `ml-dsa-65:...`). The server decides — via this allowlist, driven by an env var —
/// whether that scheme is acceptable. There is deliberately NO auto-detect fallback to the old
/// hex-ed25519 wire format: every worker is redeployed with the NEAR-canonical form, so a legacy
/// path would only be a latent regression surface.
#[derive(Debug, Clone, Copy)]
pub struct AllowedKeyTypes {
    pub ed25519: bool,
    pub ml_dsa_65: bool,
}

impl AllowedKeyTypes {
    /// Parse from a comma-separated env value, e.g. `"ed25519,ml-dsa-65"`.
    /// Unknown tokens are ignored; unset/empty yields an all-deny set (caller must opt in).
    pub fn from_csv(s: &str) -> Self {
        let mut a = AllowedKeyTypes { ed25519: false, ml_dsa_65: false };
        for tok in s.split(',') {
            match tok.trim().to_ascii_lowercase().as_str() {
                "ed25519" => a.ed25519 = true,
                "ml-dsa-65" | "ml_dsa_65" | "mldsa65" | "ml-dsa" => a.ml_dsa_65 = true,
                "" => {}
                _ => {}
            }
        }
        a
    }

    fn allows(&self, kt: KeyType) -> bool {
        match kt {
            KeyType::ED25519 => self.ed25519,
            KeyType::MLDSA65 => self.ml_dsa_65,
            _ => false,
        }
    }
}

/// Whether `chain` is an EVM (secp256k1) network.
///
/// Single source of truth shared by the keystore (address derivation + signing)
/// and the coordinator (request gating) so the two can't drift on which chains
/// are EVM. Accepts canonical long names and 1Click-style short aliases; all of
/// these resolve to ONE derived secp256k1 address. `hyperevm` is Hyperliquid's
/// EVM (chain id 999) — the custody wallet signs there like on any other EVM
/// network; it is not a 1Click withdraw chain. `hood` is Robinhood Chain, an
/// Arbitrum L2; `hood` is the word 1Click's catalog uses for it, and the only
/// one we accept — there is no long form to alias.
///
/// **A new chain gets one name, and an alias needs a reason.** Every alias here
/// is a spelling something upstream actually emits — 1Click's `blockchain`
/// field, or the long name of a chain whose 1Click id is an abbreviation. A
/// synonym nobody emits is a string to keep in sync in two services and five
/// repositories, typed nowhere, for a request no client makes.
pub fn is_evm_chain(chain: &str) -> bool {
    matches!(
        chain,
        "ethereum" | "eth" | "polygon" | "pol" | "matic" | "base" | "arbitrum" | "arb"
            | "optimism" | "op" | "bsc" | "avalanche" | "avax" | "hyperevm"
            | "hood"
    )
}

/// Whether `path` is a well-formed wallet sub-key path: `[a-z0-9][a-z0-9._-]{0,63}`.
///
/// Single source of truth shared by the coordinator (refuses a malformed path
/// before the keystore round trip) and the keystore (refuses it again before
/// it becomes part of a seed) so the two cannot drift on what a path may
/// contain. The empty string is NOT a valid path — callers treat absent/empty
/// as "the wallet's own key" before asking. `:` is excluded because it is the
/// segment separator of every keystore seed: a path that could carry it could
/// spell a deeper level. The shape is validated, never normalised — two
/// spellings that derive one key, or one that derives a different key than the
/// caller wrote, would both be silent.
pub fn is_valid_sub_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `chain` is Solana (ed25519, seed `wallet:{id}:solana`).
///
/// Same single-source-of-truth role as [`is_evm_chain`]: shared by the
/// keystore (signing) and the coordinator (request gating). Accepts the
/// canonical name and the 1Click-style short alias; both resolve to the ONE
/// derived ed25519 key on the canonical `solana` seed suffix.
pub fn is_solana_chain(chain: &str) -> bool {
    matches!(chain, "solana" | "sol")
}

/// Whether `s` has the shape of a NEAR **implicit account**: 64 lowercase hex.
///
/// Single source of truth for the same reason as [`is_evm_chain`], and with a
/// sharper edge: this shape is what decides whether a secret is an AGENT's.
///
/// The keystore fires its agent-secret rule on it — a secret whose profile
/// looks like an account may be read only by that account, and only if that
/// account stored it — and the coordinator uses it to decide whether to address
/// a secret at all. If the two ever disagreed, the coordinator would ask for a
/// secret under a name the keystore does not police, or refuse to ask for one
/// the keystore would have guarded. Both are silent failures.
///
/// **Lowercase only**, because that is the only form an implicit account takes:
/// the chain rejects any other spelling, so accepting one here would create a
/// second name for something that has exactly one.
pub fn is_implicit_account(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Length of a TEE session challenge in bytes.
pub const CHALLENGE_LEN: usize = 32;

/// Prefix of the message a worker signs to open a TEE session.
///
/// The worker's TEE key also signs its NEAR transactions, and a NEAR transaction signature is a
/// signature over a 32-byte sha256. A bare 32-byte challenge is therefore indistinguishable from
/// a transaction hash: whoever hands the worker a challenge — the server, or whatever terminates
/// TLS in front of it — could hand it a transaction hash and get back a valid transaction signed
/// by the attested key. A message that starts with this prefix is never a transaction hash.
pub const TEE_SESSION_DOMAIN: &[u8] = b"outlayer-tee-session-v1:";

/// Generate a random 32-byte challenge as hex string (64 chars).
pub fn generate_challenge() -> String {
    let mut bytes = [0u8; CHALLENGE_LEN];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// The message a worker signs for a challenge: [`TEE_SESSION_DOMAIN`], then the challenge bytes.
pub fn session_message(challenge_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(TEE_SESSION_DOMAIN.len() + challenge_bytes.len());
    message.extend_from_slice(TEE_SESSION_DOMAIN);
    message.extend_from_slice(challenge_bytes);
    message
}

/// Decode a hex challenge, refusing anything but exactly [`CHALLENGE_LEN`] bytes.
fn decode_challenge(challenge: &str) -> Result<Vec<u8>, TeeAuthError> {
    let bytes = hex::decode(challenge)
        .map_err(|e| TeeAuthError::InvalidChallenge(format!("hex decode error: {}", e)))?;
    if bytes.len() != CHALLENGE_LEN {
        return Err(TeeAuthError::InvalidChallenge(format!(
            "{} bytes, expected {}",
            bytes.len(),
            CHALLENGE_LEN
        )));
    }
    Ok(bytes)
}

/// Sign a server's TEE session challenge: the worker's only way to sign one.
///
/// Signs [`session_message`] of the challenge, never the challenge itself (see
/// [`TEE_SESSION_DOMAIN`]), and refuses a challenge that is not hex of exactly
/// [`CHALLENGE_LEN`] bytes.
pub fn sign_session_challenge(
    secret_key: &near_crypto::SecretKey,
    challenge: &str,
) -> Result<Signature, TeeAuthError> {
    let challenge_bytes = decode_challenge(challenge)?;
    Ok(secret_key.sign(&session_message(&challenge_bytes)))
}

/// Verify a challenge signature in NEAR canonical form, gated by an allowlist.
///
/// Handles ed25519 and ml-dsa-65 (FIPS-204) uniformly via near-crypto. The key type is taken
/// from the `public_key`/`signature` strings themselves (their scheme prefix), then checked
/// against `allowed` — so the server, not the worker, decides which schemes are acceptable.
///
/// The signature is accepted over [`session_message`] of the challenge, or over the bare
/// challenge from a worker that signs it bare. Accepting the bare form exposes nothing on the
/// server: the challenge is fresh and random, so no signature made elsewhere matches it. The
/// danger of a bare signature is on the signer's side, which [`sign_session_challenge`] closes.
///
/// # Arguments
/// * `public_key` - NEAR canonical form, e.g. `ed25519:<base58>` or `ml-dsa-65:<base58>`
/// * `challenge` - hex-encoded challenge string (as returned by `generate_challenge`)
/// * `signature` - NEAR canonical form, e.g. `ed25519:<base58>` or `ml-dsa-65:<base58>`
/// * `allowed` - which schemes this server accepts (from env; see [`AllowedKeyTypes`])
pub fn verify_signature(
    public_key: &str,
    challenge: &str,
    signature: &str,
    allowed: AllowedKeyTypes,
) -> Result<(), TeeAuthError> {
    let pk = PublicKey::from_str(public_key)
        .map_err(|e| TeeAuthError::InvalidPublicKey(format!("parse error: {}", e)))?;

    // Server-side policy: reject a scheme this deployment has not opted into, BEFORE spending
    // cycles on verification.
    if !allowed.allows(pk.key_type()) {
        return Err(TeeAuthError::KeyTypeNotAllowed(format!("{}", pk.key_type())));
    }

    // An ed25519 key of small order has no secret key, and near-crypto's cofactorless check
    // accepts signatures for it that need none: never a session's key, whatever account holds it.
    if let PublicKey::ED25519(k) = &pk {
        if ed25519_dalek::VerifyingKey::from_bytes(&k.0).map(|v| v.is_weak()).unwrap_or(false) {
            return Err(TeeAuthError::InvalidPublicKey("an ed25519 key of small order".into()));
        }
    }

    let sig = Signature::from_str(signature)
        .map_err(|e| TeeAuthError::InvalidSignature(format!("parse error: {}", e)))?;

    let challenge_bytes = decode_challenge(challenge)?;

    if verify_strict(&sig, &session_message(&challenge_bytes), &pk) || verify_strict(&sig, &challenge_bytes, &pk) {
        Ok(())
    } else {
        Err(TeeAuthError::SignatureVerificationFailed)
    }
}

/// `sig` over `data` by `pk`, with ed25519 checked strictly (`verify_strict`: no key of small
/// order, no non-canonical R or s) — near-crypto's own ed25519 check is cofactorless and takes
/// both. ML-DSA-65 and secp256k1 go through near-crypto.
pub fn verify_strict(sig: &Signature, data: &[u8], pk: &PublicKey) -> bool {
    match (sig, pk) {
        (Signature::ED25519(sig), PublicKey::ED25519(pk)) => ed25519_dalek::VerifyingKey::from_bytes(&pk.0)
            .map(|vk| vk.verify_strict(data, sig).is_ok())
            .unwrap_or(false),
        (Signature::ED25519(_), _) | (_, PublicKey::ED25519(_)) => false,
        _ => sig.verify(data, pk),
    }
}

/// Check if a public key exists as an access key on a NEAR account via RPC.
///
/// Uses `view_access_key` RPC query to check if the key is registered
/// on the register-contract account (proving it was TEE-attested).
///
/// # Arguments
/// * `client` - reqwest HTTP client
/// * `rpc_url` - NEAR RPC URL (e.g., "https://rpc.mainnet.fastnear.com")
/// * `account_id` - operator account where register-contract is deployed (e.g., "worker.outlayer.near")
/// * `public_key` - "ed25519:..." format
pub async fn check_access_key_on_contract(
    client: &reqwest::Client,
    rpc_url: &str,
    account_id: &str,
    public_key: &str,
) -> Result<bool, TeeAuthError> {
    // NEAR RPC wants the canonical `<scheme>:<base58>` form. Any key already carrying a scheme
    // prefix (ed25519:, secp256k1:, ml-dsa-65:) is passed through untouched; a bare 64-char hex
    // string is treated as a legacy raw ed25519 key.
    let near_key = if public_key.contains(':') {
        public_key.to_string()
    } else {
        let bytes = hex::decode(public_key)
            .map_err(|e| TeeAuthError::InvalidPublicKey(format!("hex decode: {}", e)))?;
        format!("ed25519:{}", bs58::encode(&bytes).into_string())
    };

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "tee-auth",
        "method": "query",
        "params": {
            "request_type": "view_access_key",
            "finality": "optimistic",
            "account_id": account_id,
            "public_key": near_key
        }
    });

    let response = client
        .post(rpc_url)
        .json(&body)
        .send()
        .await
        .map_err(|e| TeeAuthError::NearRpcError(format!("request failed: {}", e.without_url())))?;

    let json: serde_json::Value = response
        .json()
        .await
        .map_err(|e| TeeAuthError::NearRpcError(format!("response parse failed: {}", e.without_url())))?;

    access_key_answer(&json)
}

/// What a `view_access_key` answer says. `Ok(false)` only when the RPC says the key is not on the
/// account (`UNKNOWN_ACCESS_KEY`, or the "does not exist" of older RPC versions) or names a key
/// that admits no session; every other answer — a rate limit, an outage, a body without a
/// result — is an error, so a caller that ends sessions on `Ok(false)` never ends them on an RPC
/// that did not answer.
fn access_key_answer(json: &serde_json::Value) -> Result<bool, TeeAuthError> {
    // The key's own absence, never the account's: an UNKNOWN_ACCOUNT ("account … does not
    // exist") is a wrong operator account, not a key taken off it.
    let says_missing = |text: &str| {
        text.contains("access key") && (text.contains("does not exist") || text.contains("doesn't exist"))
    };
    if let Some(error) = json.get("error") {
        let unknown_key = error
            .get("cause")
            .and_then(|c| c.get("name"))
            .and_then(|n| n.as_str())
            == Some("UNKNOWN_ACCESS_KEY");
        if unknown_key || says_missing(error.get("data").and_then(|d| d.as_str()).unwrap_or("")) {
            return Ok(false);
        }
        return Err(TeeAuthError::NearRpcError(format!("RPC error: {}", error)));
    }
    match json.get("result") {
        Some(result) if result.get("permission").is_some() => Ok(admits_session(result)),
        Some(result) => match result.get("error").and_then(|e| e.as_str()) {
            Some(text) if says_missing(text) => Ok(false),
            _ => Err(TeeAuthError::NearRpcError("RPC answer names no access key".into())),
        },
        None => Err(TeeAuthError::NearRpcError("RPC answer has neither a result nor an error".into())),
    }
}

/// A `view_access_key` result that admits a session: a function-call key only. The keys a
/// register contract adds for an attested TEE are function-call keys; a full-access key on the
/// account is the operator's, never a TEE's.
fn admits_session(result: &serde_json::Value) -> bool {
    result.get("permission").and_then(|p| p.get("FunctionCall")).is_some()
}

/// Check if a public key exists on a NEAR account, with retry for finality lag.
///
/// Creates its own HTTP client to avoid reqwest version conflicts between crates.
/// Retries up to 3 times with 3s delay when key is not found (may not be visible yet).
///
/// # Arguments
/// * `rpc_url` - NEAR RPC URL (e.g., "https://rpc.mainnet.fastnear.com")
/// * `account_id` - operator account (e.g., "worker.outlayer.near")
/// * `public_key` - "ed25519:..." format
pub async fn check_access_key_with_retry(
    rpc_url: &str,
    account_id: &str,
    public_key: &str,
) -> Result<bool, TeeAuthError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| TeeAuthError::NearRpcError(format!("HTTP client error: {}", e)))?;

    const MAX_RETRIES: u32 = 3;
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

    for attempt in 1..=MAX_RETRIES {
        match check_access_key_on_contract(&client, rpc_url, account_id, public_key).await {
            Ok(true) => return Ok(true),
            Ok(false) if attempt < MAX_RETRIES => {
                tracing::info!(
                    attempt = attempt,
                    public_key = %public_key,
                    account_id = %account_id,
                    "Key not yet visible on-chain, retrying in {}s...",
                    RETRY_DELAY.as_secs()
                );
                tokio::time::sleep(RETRY_DELAY).await;
            }
            Ok(false) => return Ok(false),
            Err(e) if attempt < MAX_RETRIES => {
                tracing::warn!(
                    attempt = attempt,
                    error = %e,
                    "NEAR RPC check failed, retrying..."
                );
                tokio::time::sleep(RETRY_DELAY).await;
            }
            Err(e) => return Err(e),
        }
    }

    Ok(false)
}

#[derive(Debug, thiserror::Error)]
pub enum TeeAuthError {
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid challenge: {0}")]
    InvalidChallenge(String),
    #[error("signature verification failed")]
    SignatureVerificationFailed,
    #[error("key type not allowed by this server: {0}")]
    KeyTypeNotAllowed(String),
    #[error("NEAR RPC error: {0}")]
    NearRpcError(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_crypto::SecretKey;

    const BOTH: AllowedKeyTypes = AllowedKeyTypes { ed25519: true, ml_dsa_65: true };

    /// The shape that decides whether a secret belongs to an agent.
    ///
    /// Both halves are load-bearing and in opposite directions. Too WIDE and an
    /// ordinary profile starts being treated as an account, so a human's secret
    /// falls under a rule written for agents. Too NARROW and a real agent's
    /// secret slips past the rule entirely — which is the half that leaks a
    /// connector credential.
    #[test]
    fn an_implicit_account_is_exactly_sixty_four_lowercase_hex() {
        const AGENT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

        assert!(is_implicit_account(AGENT));
        assert!(is_implicit_account(&"0".repeat(64)));
        assert!(is_implicit_account(&"f".repeat(64)));

        assert!(!is_implicit_account(&AGENT[..63]), "one short");
        assert!(!is_implicit_account(&format!("{AGENT}a")), "one long");
        assert!(
            !is_implicit_account(&AGENT.to_uppercase()),
            "the chain rejects this spelling, so accepting it would create a second \
             name for one account"
        );
        assert!(!is_implicit_account(&format!("{}g", &AGENT[..63])), "not hex");
        assert!(!is_implicit_account("alice.near"));
        assert!(!is_implicit_account(""));
    }

    fn sign_ok(sk: &SecretKey) {
        let challenge = generate_challenge();
        let sig = sign_session_challenge(sk, &challenge).unwrap();
        verify_signature(&sk.public_key().to_string(), &challenge, &sig.to_string(), BOTH).unwrap();
    }

    #[test]
    fn only_an_explicit_not_found_reads_as_no_key() {
        use serde_json::json;
        let fc = json!({"result": {"nonce": 1, "permission": {"FunctionCall": {"allowance": null, "receiver_id": "o.near", "method_names": []}}}});
        assert!(access_key_answer(&fc).unwrap());
        assert!(!access_key_answer(&json!({"result": {"nonce": 1, "permission": "FullAccess"}})).unwrap());
        assert!(!access_key_answer(&json!({"error": {"cause": {"name": "UNKNOWN_ACCESS_KEY"}}})).unwrap());
        assert!(!access_key_answer(&json!({"error": {"data": "access key ed25519:x does not exist while viewing"}})).unwrap());
        assert!(!access_key_answer(&json!({"result": {"error": "access key ed25519:x does not exist while viewing"}})).unwrap());
        // A rate limit, an outage, a body that names nothing: errors, never "no key".
        for answer in [
            json!({"error": {"code": 429, "message": "Too Many Requests"}}),
            json!({"error": {"cause": {"name": "TIMEOUT_ERROR"}}}),
            json!({"message": "service unavailable"}),
            json!({"result": {"error": "the node is syncing"}}),
            json!({"error": {"cause": {"name": "UNKNOWN_ACCOUNT"}, "data": "account worker.x does not exist while viewing"}}),
            json!({}),
        ] {
            assert!(access_key_answer(&answer).is_err(), "{answer}");
        }
    }

    #[test]
    fn only_a_function_call_key_admits_a_session() {
        let fc = serde_json::json!({"nonce": 1, "permission": {"FunctionCall": {"allowance": null, "receiver_id": "outlayer.near", "method_names": []}}});
        assert!(admits_session(&fc));
        assert!(!admits_session(&serde_json::json!({"nonce": 1, "permission": "FullAccess"})));
        assert!(!admits_session(&serde_json::json!({"nonce": 1})));
    }

    #[test]
    fn verify_strict_takes_honest_signatures_of_every_scheme() {
        for kt in [KeyType::ED25519, KeyType::MLDSA65] {
            let sk = SecretKey::from_random(kt);
            let sig = sk.sign(b"m");
            assert!(verify_strict(&sig, b"m", &sk.public_key()), "{kt:?}");
            assert!(!verify_strict(&sig, b"n", &sk.public_key()), "{kt:?}");
        }
        let ed = SecretKey::from_random(KeyType::ED25519);
        let ml = SecretKey::from_random(KeyType::MLDSA65);
        assert!(!verify_strict(&ed.sign(b"m"), b"m", &ml.public_key()));
        assert!(!verify_strict(&ml.sign(b"m"), b"m", &ed.public_key()));
    }

    #[test]
    fn a_key_of_small_order_is_refused_before_any_signature_is_checked() {
        let challenge = generate_challenge();
        let sig = format!("ed25519:{}", bs58::encode([0u8; 64]).into_string());
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut order8 = [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
            0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
            0xfc, 0x05,
        ];
        order8[31] |= 0x80;
        for b in [[0u8; 32], one, order8] {
            let pk = format!("ed25519:{}", bs58::encode(b).into_string());
            match verify_signature(&pk, &challenge, &sig, BOTH) {
                Err(TeeAuthError::InvalidPublicKey(m)) => assert!(m.contains("small order"), "{m}"),
                other => panic!("{b:02x?}: {other:?}"),
            }
        }
        // A real key is not refused for its key: an unrelated signature fails verification.
        let real = SecretKey::from_random(KeyType::ED25519).public_key().to_string();
        assert!(matches!(
            verify_signature(&real, &challenge, &sig, BOTH),
            Err(TeeAuthError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn a_session_signature_is_over_the_prefixed_challenge_never_the_bare_one() {
        for kt in [KeyType::ED25519, KeyType::MLDSA65] {
            let sk = SecretKey::from_random(kt);
            let challenge = generate_challenge();
            let bytes = hex::decode(&challenge).unwrap();
            let sig = sign_session_challenge(&sk, &challenge).unwrap();
            assert!(sig.verify(&session_message(&bytes), &sk.public_key()));
            assert!(!sig.verify(&bytes, &sk.public_key()), "{kt:?}: the bare challenge must not verify");
        }
    }

    #[test]
    fn a_challenge_of_any_other_length_is_not_signed() {
        let sk = SecretKey::from_random(KeyType::ED25519);
        for bad in ["", "00", &"00".repeat(31), &"00".repeat(33), &"00".repeat(64), "zz"] {
            let err = sign_session_challenge(&sk, bad).unwrap_err();
            assert!(matches!(err, TeeAuthError::InvalidChallenge(_)), "{bad:?}: got {err:?}");
        }
    }

    #[test]
    fn a_bare_challenge_signature_is_still_accepted() {
        let sk = SecretKey::from_random(KeyType::ED25519);
        let challenge = generate_challenge();
        let sig = sk.sign(&hex::decode(&challenge).unwrap());
        verify_signature(&sk.public_key().to_string(), &challenge, &sig.to_string(), BOTH).unwrap();
    }

    #[test]
    fn a_challenge_of_another_length_is_not_verified() {
        let sk = SecretKey::from_random(KeyType::ED25519);
        let challenge = "00".repeat(33);
        let sig = sk.sign(&hex::decode(&challenge).unwrap());
        let err = verify_signature(&sk.public_key().to_string(), &challenge, &sig.to_string(), BOTH)
            .unwrap_err();
        assert!(matches!(err, TeeAuthError::InvalidChallenge(_)), "got {err:?}");
    }

    #[test]
    fn test_verify_ed25519() {
        sign_ok(&SecretKey::from_random(KeyType::ED25519));
    }

    #[test]
    fn test_verify_ml_dsa_65() {
        sign_ok(&SecretKey::from_random(KeyType::MLDSA65));
    }

    #[test]
    fn test_key_type_not_allowed() {
        // ml-dsa signature is valid, but this server only accepts ed25519.
        let sk = SecretKey::from_random(KeyType::MLDSA65);
        let challenge = generate_challenge();
        let sig = sk.sign(&hex::decode(&challenge).unwrap());
        let only_ed = AllowedKeyTypes { ed25519: true, ml_dsa_65: false };
        let err = verify_signature(&sk.public_key().to_string(), &challenge, &sig.to_string(), only_ed)
            .unwrap_err();
        assert!(matches!(err, TeeAuthError::KeyTypeNotAllowed(_)), "got {err:?}");
    }

    #[test]
    fn test_verify_wrong_signature() {
        let sk = SecretKey::from_random(KeyType::ED25519);
        let other = SecretKey::from_random(KeyType::ED25519);
        let challenge = generate_challenge();
        let sig = other.sign(&hex::decode(&challenge).unwrap()); // signed by the wrong key
        let err = verify_signature(&sk.public_key().to_string(), &challenge, &sig.to_string(), BOTH)
            .unwrap_err();
        assert!(matches!(err, TeeAuthError::SignatureVerificationFailed), "got {err:?}");
    }

    #[test]
    fn test_from_csv() {
        let a = AllowedKeyTypes::from_csv("ed25519, ml-dsa-65");
        assert!(a.ed25519 && a.ml_dsa_65);
        let b = AllowedKeyTypes::from_csv("ed25519");
        assert!(b.ed25519 && !b.ml_dsa_65);
        let c = AllowedKeyTypes::from_csv("");
        assert!(!c.ed25519 && !c.ml_dsa_65);
    }

    #[test]
    fn a_sub_path_has_exactly_one_shape() {
        for ok in ["connector.hl.trading", "0", "a", "a.b_c-d", &"a".repeat(64)] {
            assert!(is_valid_sub_path(ok), "{ok:?} must be accepted");
        }
        for bad in [
            "",
            ".leading-dot",
            "-leading-dash",
            "_leading-underscore",
            "Upper",
            "with:colon",
            "with space",
            "with/slash",
            "unicode-ё",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_sub_path(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn test_is_evm_chain() {
        for c in [
            "ethereum", "eth", "polygon", "pol", "matic", "base", "arbitrum", "arb", "optimism",
            "op", "bsc", "avalanche", "avax", "hyperevm", "hood",
        ] {
            assert!(is_evm_chain(c), "{c} should be EVM");
        }
        for c in ["near", "solana", "sol", "bitcoin", "btc", "robinhood", ""] {
            assert!(!is_evm_chain(c), "{c} must not be EVM");
        }
    }

    #[test]
    fn test_challenge_generation() {
        let c1 = generate_challenge();
        let c2 = generate_challenge();
        assert_eq!(c1.len(), 64); // 32 bytes = 64 hex chars
        assert_ne!(c1, c2); // Should be random
    }

}
