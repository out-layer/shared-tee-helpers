//! The vectors other implementations check themselves against
//! (`vectors/messages.json`, `vectors/agent_request.json`): made by this
//! crate, held in the repository, and compared here on every run. Set
//! `UPDATE_VECTORS=1` to write them after a deliberate change.

use outlayer_custody::{
    agent_request::{AgentRequest, OPERATION_METHOD, OPERATION_PATH},
    deterministic::{deterministic_account, state_bytes, state_init_bytes},
    halves::{proof, sign_agent_half, sign_tee_half, KeyHashPair, DETERMINISTIC},
    keys::{
        agent_key, agent_key_message, agent_key_seed, key, key_hash, public_key, tee_key, tee_key_seed,
        AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT,
    },
    message::RequestMessage,
    moves::{build, Chain, Context, Move},
    nep413,
    seal::{self, OwnerSignature},
    standard::{KeyRoot, WalletStandard},
    statement::Statement,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const AGENT_SEED: [u8; 32] = [0xa1; 32];
const TEE_SEED: [u8; 32] = [0xe2; 32];

/// Every signature of these files is deterministic (FIPS 204 with `rnd` of 32
/// zero bytes), so a digest names it. A hedged signature verifies as well and
/// gives another digest.
const SIGNING: &str = "ML-DSA-65 (FIPS 204), pure, empty context, deterministic (rnd = 32 zero bytes); a key is ML-DSA.KeyGen_internal of its 32-byte seed";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(bytes)
}

fn sha256(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn pair_of(agent: &outlayer_custody::keys::Key, tee: &outlayer_custody::keys::Key) -> KeyHashPair {
    KeyHashPair::of(&public_key(agent), &public_key(tee))
}

fn held(name: &str, made: &Value) {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = format!("{}\n", serde_json::to_string_pretty(made).unwrap());
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(on_disk, text, "{name} is not what this crate makes; run with UPDATE_VECTORS=1 if the change is meant");
}

fn ctx(nonce: u32) -> Context {
    Context {
        chain: Chain::Mainnet,
        wallet_contract: "trader.alice.near".to_string(),
        intents_contract: "intents.near".to_string(),
        nonce,
        created_at_ns: 1_800_000_000_123_456_789,
    }
}

fn moves() -> Vec<(&'static str, Move)> {
    vec![
        ("a transfer of NEAR", Move::NearTransfer { to: "bob.near".to_string(), amount: 1_000_000_000_000_000_000_000_000 }),
        (
            "a call",
            Move::Call {
                to: "app.near".to_string(),
                method: "do_it".to_string(),
                args: br#"{"x":1}"#.to_vec(),
                gas: 30_000_000_000_000,
                deposit: 1,
            },
        ),
        (
            "a call with empty arguments and the largest numbers",
            Move::Call { to: "f".repeat(64), method: "m".to_string(), args: Vec::new(), gas: 250_000_000_000_000, deposit: u128::MAX },
        ),
        (
            "a transfer inside NEAR Intents",
            Move::IntentsTransfer { to: "0".repeat(64), token_id: "nep141:wrap.near".to_string(), amount: 5_000 },
        ),
        (
            "a withdrawal from NEAR Intents to NEAR",
            Move::IntentsWithdraw { token: "usdt.tether-token.near".to_string(), to: "bob.near".to_string(), amount: 7 },
        ),
    ]
}

#[test]
fn messages() {
    let (agent, tee) = (key(&AGENT_SEED), key(&TEE_SEED));
    let pair = pair_of(&agent, &tee);

    let cases: Vec<Value> = moves()
        .into_iter()
        .enumerate()
        .map(|(i, (name, mv))| {
            let built = build(&mv, &ctx(i as u32)).unwrap();
            let msg: &RequestMessage = built.message();
            let (a, e) = (
                sign_agent_half(&agent, msg, &DETERMINISTIC),
                sign_tee_half(&tee, &built, &DETERMINISTIC),
            );
            let both = proof(&a, &e);
            assert!(pair.verify(msg, &both));
            json!({
                "name": name,
                "message": msg,
                "borsh": hex::encode(msg.to_borsh()),
                "hash": hex::encode(msg.hash()),
                "contract_json": msg.to_json(),
                "agent_signature_sha256": sha256(a.signature),
                "tee_signature_sha256": sha256(e.signature),
                "proof_sha256": sha256(both),
            })
        })
        .collect();
    held(
        "messages.json",
        &json!({
            "signing": SIGNING,
            "digests": "a *_signature_sha256 is SHA-256 of the 3309 raw bytes; proof_sha256 is SHA-256 of the proof's text, `{\"agent\":{\"public_key\":…,\"signature\":…},\"tee\":{…}}` in padded base64 with no whitespace",
            "agent_seed": hex::encode(AGENT_SEED),
            "tee_seed": hex::encode(TEE_SEED),
            "agent_public_key_sha256": sha256(public_key(&agent)),
            "tee_public_key_sha256": sha256(public_key(&tee)),
            "public_key": pair.to_string(),
            "cases": cases,
        }),
    );
}

#[test]
fn agent_requests() {
    let agent = key(&AGENT_SEED);
    let requests = [
        AgentRequest {
            wallet_contract: "trader.alice.near",
            method: OPERATION_METHOD,
            path: OPERATION_PATH,
            body: br#"{"id":"pay-1","op":{"kind":"transfer","to":"bob.near","amount":"5"}}"#,
            timestamp: 1_800_000_000,
            nonce: [7; 16],
        },
        AgentRequest {
            wallet_contract: "trader.alice.near",
            method: "GET",
            path: "/wallet/contract/v1/operations/pay-1",
            body: b"",
            timestamp: 1_800_000_001,
            nonce: [0; 16],
        },
    ];
    let cases: Vec<Value> = requests
        .iter()
        .map(|request| {
            json!({
                "wallet_contract": request.wallet_contract,
                "method": request.method,
                "path": request.path,
                "body": String::from_utf8(request.body.to_vec()).unwrap(),
                "timestamp": request.timestamp,
                "nonce": hex::encode(request.nonce),
                "signed_bytes": hex::encode(request.signed_bytes()),
                "signature_sha256": sha256(request.sign(&agent, &DETERMINISTIC)),
                "signature": b64(request.sign(&agent, &DETERMINISTIC)),
            })
        })
        .collect();
    held(
        "agent_request.json",
        &json!({
            "signing": SIGNING,
            "agent_seed": hex::encode(AGENT_SEED),
            "digests": "signature_sha256 = SHA-256(the 3309 raw bytes); signature is the same bytes in base64, as the header carries them",
            "agent_public_key": b64(public_key(&agent)),
            "agent_public_key_sha256": sha256(public_key(&agent)),
            "agent_key_hash": hex::encode(key_hash(&public_key(&agent))),
            "cases": cases,
        }),
    );
}

#[test]
fn keys() {
    let (owner, wallet_id) = ("alice.near", "7c9e6679-7425-40de-944b-e07fc1f90ae7");
    let owner_master = [0x4d; 32];
    let signature = [0x51; 64];
    let tee_seed: [u8; 32] = {
        use hmac::Mac;
        let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(&owner_master).unwrap();
        mac.update(tee_key_seed(wallet_id).as_bytes());
        mac.finalize().into_bytes().into()
    };
    assert_eq!(public_key(&key(&tee_seed)), public_key(&tee_key(&owner_master, wallet_id)));
    held(
        "keys.json",
        &json!({
            "keys": "a key is ML-DSA.KeyGen_internal (FIPS 204) of its 32-byte seed; key_hash = SHA3-256(\"near:ml-dsa-65-pubkey-hash:v1\" ‖ public key); public_key_sha256 = SHA-256(public key)",
            "owner": owner,
            "wallet_id": wallet_id,
            "tee": {
                "owner_master": hex::encode(owner_master),
                "derivation": tee_key_seed(wallet_id),
                "seed_rule": "seed = HMAC-SHA256(key = owner_master, derivation)",
                "seed": hex::encode(tee_seed),
                "public_key_sha256": sha256(public_key(&tee_key(&owner_master, wallet_id))),
                "key_hash": hex::encode(key_hash(&public_key(&tee_key(&owner_master, wallet_id)))),
            },
            "agent": {
                "nep413_recipient": AGENT_KEY_RECIPIENT,
                "nep413_nonce": hex::encode(AGENT_KEY_NONCE),
                "nep413_message": agent_key_message(owner, wallet_id),
                "derivation": "seed = HMAC-SHA256(key = \"outlayer/agent-key/v2\", signature ‖ nep413_message)",
                "signature": hex::encode(signature),
                "seed": hex::encode(agent_key_seed(&signature, owner, wallet_id)),
                "public_key_sha256": sha256(public_key(&agent_key(&signature, owner, wallet_id))),
                "key_hash": hex::encode(key_hash(&public_key(&agent_key(&signature, owner, wallet_id)))),
            },
        }),
    );
}

/// The address of a wallet contract. The last case is an account that exists
/// on testnet under another build, with 64 arbitrary bytes for its pair: its
/// address is the chain's own answer to the formula.
#[test]
fn deterministic() {
    let build = *WalletStandard::TwoKeyMlDsa65.builds().next().unwrap();
    let live_build: [u8; 32] =
        outlayer_custody::text::hex("4b5158b0d1e911e86575ec7aa3cd07d5df23b5aa5572544aa981b5e154eb6771").unwrap();
    let live_pair = KeyHashPair::parse(
        "d273e6b7915c344c123f9cbfb9df0c9cfe73d7b9f65345d9d424efe9121816af\
         6fcdec602f0f9488d7c871b982b89df49dafe32f1689fad8bac2b3fbc380102e",
    )
    .unwrap();
    assert_eq!(deterministic_account(&live_build, &live_pair), "0scaf38f4da73c18308919d2f94e5445cd4131e2a5");

    let (owner, wallet_id) = ("alice.near", "7c9e6679-7425-40de-944b-e07fc1f90ae7");
    let cases: Vec<Value> = [
        ("the pair of messages.json", build, pair_of(&key(&AGENT_SEED), &key(&TEE_SEED))),
        (
            "the pair of keys.json",
            build,
            pair_of(&agent_key(&[0x51; 64], owner, wallet_id), &tee_key(&[0x4d; 32], wallet_id)),
        ),
        ("the live testnet account 0scaf38f4da73c18308919d2f94e5445cd4131e2a5", live_build, live_pair),
    ]
    .into_iter()
    .map(|(name, code_hash, pair)| {
        json!({
            "name": name,
            "code_hash_hex": hex::encode(code_hash),
            "pair": pair.to_string(),
            "state": hex::encode(state_bytes(&pair)),
            "state_init": hex::encode(state_init_bytes(&code_hash, &pair)),
            "account_id": deterministic_account(&code_hash, &pair),
        })
    })
    .collect();
    held("deterministic.json", &json!({ "cases": cases }));
}

/// The agent seal: what the owner's page makes and the agent opens.
#[test]
fn seal() {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let (owner, wallet_id) = ("alice.near", "7c9e6679-7425-40de-944b-e07fc1f90ae7");
    let owner_key = SigningKey::from_bytes(&[0x0a; 32]);
    let hash = nep413::signed_hash(&agent_key_message(owner, wallet_id), &AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT);
    let opened = OwnerSignature {
        signature: owner_key.sign(&hash).to_bytes(),
        public_key: owner_key.verifying_key().to_bytes(),
    };
    assert!(nep413::is_agent_key_signature(&opened.public_key, &opened.signature, owner, wallet_id));

    let (secret, randomness) = ([0x5e; 32], [0x77; 64]);
    let recipient = seal::recipient_key(&secret);
    let sealed = seal::seal(&recipient, wallet_id, &opened, &randomness).unwrap();
    assert_eq!(seal::open(&secret, wallet_id, &sealed), Some(opened.clone()));

    held(
        "seal.json",
        &json!({
            "construction": "X-Wing (draft-connolly-cfrg-xwing-kem-06), the first 32 bytes of encapsulation_randomness to ML-KEM and the last 32 to X25519; key = HKDF-SHA256(shared secret, no salt, info = \"outlayer-custody-agent-seal-v1:\" ‖ wallet_id); AES-256-GCM with a nonce of 12 zero bytes over owner_signature ‖ owner_public_key; aad = 0x04 ‖ \"outlayer:wallet-contract:agent-key:\" ‖ wallet_id; sealed = 0x04 ‖ X-Wing ciphertext (1120) ‖ AES-GCM output (96 + 16)",
            "recipient_key_hash_rule": "SHA3-256(recipient_public_key): what a setup link carries as `to`",
            "nep413": { "recipient": AGENT_KEY_RECIPIENT, "nonce": hex::encode(AGENT_KEY_NONCE), "message": agent_key_message(owner, wallet_id) },
            "owner": owner,
            "wallet_id": wallet_id,
            "recipient_secret": hex::encode(secret),
            "recipient_public_key": STANDARD.encode(recipient),
            "recipient_key_hash": hex::encode(seal::recipient_key_hash(&recipient)),
            "encapsulation_randomness": hex::encode(randomness),
            "owner_public_key": hex::encode(opened.public_key),
            "owner_signature": hex::encode(opened.signature),
            "nep413_hash": hex::encode(hash),
            "sealed": STANDARD.encode(sealed),
            "agent_seed": hex::encode(agent_key_seed(&opened.signature, owner, wallet_id)),
        }),
    );
}

/// The keystore's statement of a TEE key's hash.
#[test]
fn statement() {
    let keystore = SigningKey::from_bytes(&[0x33; 32]);
    let wallet_id = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
    let statement = Statement {
        dao: "dao.outlayer.near",
        scope: "owner:alice.near:1",
        wallet_id,
        standard: WalletStandard::TwoKeyMlDsa65,
        root: KeyRoot::CkdBls12381Epoch0,
        tee_hash: key_hash(&public_key(&tee_key(&[0x4d; 32], wallet_id))),
    };
    let text = statement.text().unwrap();
    let signature = keystore.sign(text.as_bytes()).to_bytes();
    assert!(statement.verify(&keystore.verifying_key().to_bytes(), &signature));

    held(
        "statement.json",
        &json!({
            "dao": statement.dao,
            "scope": statement.scope,
            "wallet_id": statement.wallet_id,
            "standard": statement.standard.name(),
            "root": statement.root.name(),
            "tee_hash": hex::encode(statement.tee_hash),
            "text": text,
            "keystore_public_key": hex::encode(keystore.verifying_key().to_bytes()),
            "signature": hex::encode(signature),
        }),
    );
}

/// The owner's NEP-413 signature the agent's key comes from, made with a
/// test-only owner key (RFC 8032 section 7.1, TEST 3): what a NEP-413
/// verifier and the derivation of the agent's key are checked against.
#[test]
fn nep413_agent_key() {
    let (owner, wallet_id) = ("alice.near", "7c9e6679-7425-40de-944b-e07fc1f90ae7");
    let seed: [u8; 32] = outlayer_custody::text::hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7").unwrap();
    let owner_key = SigningKey::from_bytes(&seed);
    let message = agent_key_message(owner, wallet_id);
    let payload = nep413::signed_bytes(&message, &AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT);
    let hash = nep413::signed_hash(&message, &AGENT_KEY_NONCE, AGENT_KEY_RECIPIENT);
    let signature = owner_key.sign(&hash).to_bytes();
    let owner_public_key = owner_key.verifying_key().to_bytes();
    assert!(nep413::is_agent_key_signature(&owner_public_key, &signature, owner, wallet_id));
    let agent = agent_key(&signature, owner, wallet_id);

    held(
        "nep413_agent_key_vector.json",
        &json!({
            "comment": "TEST-ONLY owner key (RFC 8032 section 7.1, TEST 3)",
            "owner": owner,
            "wallet_id": wallet_id,
            "owner_secret_seed": hex::encode(seed),
            "owner_public_key": format!("ed25519:{}", bs58::encode(owner_public_key).into_string()),
            "owner_public_key_hex": hex::encode(owner_public_key),
            "message": message,
            "recipient": AGENT_KEY_RECIPIENT,
            "nonce_hex": hex::encode(AGENT_KEY_NONCE),
            "nonce_base64": b64(AGENT_KEY_NONCE),
            "signed_payload_hex": hex::encode(payload),
            "signed_hash_hex": hex::encode(hash),
            "signature_hex": hex::encode(signature),
            "signature_base64": b64(signature),
            "agent_seed_rule": "seed = HMAC-SHA256(key = \"outlayer/agent-key/v2\", signature ‖ message); the agent's key is ML-DSA.KeyGen_internal of it",
            "agent_seed": hex::encode(agent_key_seed(&signature, owner, wallet_id)),
            "agent_public_key_sha256": sha256(public_key(&agent)),
            "agent_key_hash": hex::encode(key_hash(&public_key(&agent))),
        }),
    );
}
