//! This crate's bytes against the contract's own code: the same message
//! hashes the same on both sides, and the contract's verifier accepts the
//! proof made here and nothing less.
//!
//! The agent's half of that proof is made by the crate's `sign_agent_half`.
//! The TEE's half is signed by hand in this file (`tee_half_by_hand`), over
//! messages from the generator here, transfers and calls, some of which
//! `build` would also make, so the contract's verifier is checked on them.
//! The crate's own `sign_tee_half` is held to its bytes by the vectors
//! (`tests/vectors.rs`).

use std::time::Duration;

use outlayer_custody::{
    halves::{proof, sign_agent_half, verify_half, Half, KeyHashPair, Role, DETERMINISTIC},
    keys::{key, public_key, Key},
    message::{Action, Promise, RequestMessage},
    TEE_PREFIX, TIMEOUT_SECS,
};
use defuse_wallet::{
    actions::FunctionCall, AccountId, Gas, NearPromise, NearToken, Request, SignatureSchema,
    Timestamp,
};
use defuse_wallet_two_key_ml_dsa_65::{TwoKeyPublicKey, WalletTwoKeyMlDsa65, PROOF_LEN};

/// The contract's message for the same request.
fn upstream(msg: &RequestMessage) -> defuse_wallet::RequestMessage {
    let promise = NearPromise::new(msg.promise.receiver_id.parse::<AccountId>().unwrap());
    let promise = match &msg.promise.action {
        Action::FunctionCall { function_name, args, deposit, gas } => {
            promise.function_call(FunctionCall {
                function_name: function_name.clone(),
                args: args.clone(),
                deposit: NearToken::from_yoctonear(*deposit),
                gas: Gas::from_gas(*gas),
                gas_weight: 0,
            })
        }
        Action::Transfer { amount } => promise.transfer(NearToken::from_yoctonear(*amount)),
    };
    defuse_wallet::RequestMessage {
        pay_for_gas: false,
        chain_id: msg.chain_id.clone(),
        signer_id: msg.signer_id.parse().unwrap(),
        nonce: msg.nonce,
        created_at: Timestamp::from_nanos(msg.created_at_ns.into()).unwrap(),
        timeout: Duration::from_secs(TIMEOUT_SECS.into()),
        request: Request::new().external([promise]),
    }
}

/// A deterministic stream of numbers, so the messages differ and a failure
/// repeats.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }

    fn account(&mut self) -> String {
        match self.next() % 3 {
            0 => format!("a{}.near", self.next() % 1_000_000),
            1 => format!("sub-{}.owner_{}.testnet", self.next() % 100, self.next() % 100),
            _ => format!("{:064x}", u128::from(self.next()) * u128::from(self.next())),
        }
    }

    fn message(&mut self) -> RequestMessage {
        let action = if self.next().is_multiple_of(3) {
            Action::Transfer { amount: u128::from(self.next()) * u128::from(self.next()) }
        } else {
            Action::FunctionCall {
                function_name: format!("method_{}", self.next() % 50),
                args: (0..self.next() % 300).map(|_| self.next() as u8).collect(),
                deposit: u128::from(self.next() % 3) * u128::from(self.next()),
                gas: self.next() % 300_000_000_000_000,
            }
        };
        RequestMessage {
            chain_id: ["mainnet", "testnet"][(self.next() % 2) as usize].to_string(),
            signer_id: self.account(),
            nonce: self.next() as u32,
            created_at_ns: self.next() * 1_000,
            promise: Promise { receiver_id: self.account(), action },
        }
    }
}

fn messages() -> Vec<RequestMessage> {
    let mut numbers = Numbers(7);
    let mut messages: Vec<_> = (0..500).map(|_| numbers.message()).collect();
    // the edges of each field
    messages.push(RequestMessage {
        chain_id: String::new(),
        signer_id: "aa".to_string(),
        nonce: 0,
        created_at_ns: 0,
        promise: Promise { receiver_id: "bb".to_string(), action: Action::Transfer { amount: 0 } },
    });
    messages.push(RequestMessage {
        chain_id: "mainnet".to_string(),
        signer_id: "f".repeat(64),
        nonce: u32::MAX,
        created_at_ns: i64::MAX as u64,
        promise: Promise {
            receiver_id: "e".repeat(64),
            action: Action::FunctionCall {
                function_name: String::new(),
                args: Vec::new(),
                deposit: u128::MAX,
                gas: u64::MAX,
            },
        },
    });
    messages
}

/// A half under the TEE's prefix over any message, signed with the key's own
/// methods. The crate makes a TEE half over a `Built` only, and the
/// generator's messages are not held to `build`'s rules: some `build` would
/// also make, others it would not.
fn tee_half_by_hand(key: &Key, msg: &RequestMessage, rnd: &[u8; 32]) -> Half {
    let signed = [TEE_PREFIX, &msg.hash()].concat();
    Half {
        public_key: public_key(key),
        // M' of the pure variant: a zero byte, the context's length (none), the message
        signature: key.expanded_key().sign_internal(&[&[0, 0], &signed], &(*rnd).into()).encode().into(),
    }
}

#[test]
fn a_message_encodes_and_hashes_as_the_contracts() {
    for msg in messages() {
        let theirs = upstream(&msg);
        assert_eq!(msg.to_borsh(), borsh::to_vec(&theirs).unwrap(), "{msg:?}");
        assert_eq!(msg.hash(), theirs.hash(), "{msg:?}");
    }
}

#[test]
fn the_contract_accepts_the_proof_made_here_and_no_part_of_it() {
    let (agent, tee) = (key(&[3; 32]), key(&[4; 32]));
    let pair = KeyHashPair::of(&public_key(&agent), &public_key(&tee));
    let theirs_pair: TwoKeyPublicKey = pair.to_string().parse().expect("the contract reads the pair");
    assert_eq!(pair.to_string(), theirs_pair.to_string());
    assert_eq!(outlayer_custody::halves::PROOF_LEN, PROOF_LEN);

    for msg in messages().into_iter().take(50) {
        let theirs = upstream(&msg);
        // random bytes that differ from message to message, as a signer's do
        let rnd = msg.hash();
        let a = sign_agent_half(&agent, &msg, &rnd);
        let e = tee_half_by_hand(&tee, &msg, &rnd);
        let accepts = |proof: &str| WalletTwoKeyMlDsa65::verify_request_msg(&theirs_pair, &theirs, proof);

        let both = proof(&a, &e);
        assert!(accepts(&both));
        assert!(pair.verify(&msg, &both));
        assert!(verify_half(Role::Agent, &pair.agent, &msg, &a));
        assert!(verify_half(Role::Tee, &pair.tee, &msg, &e));

        for refused in [
            proof(&e, &a),
            proof(&a, &a),
            proof(&e, &e),
            a.to_json(),
            e.to_json(),
            // each key under the other's role
            proof(
                &tee_half_by_hand(&agent, &msg, &DETERMINISTIC),
                &sign_agent_half(&tee, &msg, &DETERMINISTIC),
            ),
            // the proof in another text
            format!("{both} "),
            both.replacen(':', ": ", 1),
        ] {
            assert!(!accepts(&refused));
            assert!(!pair.verify(&msg, &refused));
        }
        assert!(!verify_half(Role::Tee, &pair.agent, &msg, &a));
        assert!(!verify_half(Role::Agent, &pair.tee, &msg, &e));

        // a proof of one message is not a proof of another
        let mut other = msg.clone();
        other.nonce = other.nonce.wrapping_add(1);
        assert!(!pair.verify(&other, &both));
        assert!(!WalletTwoKeyMlDsa65::verify_request_msg(&theirs_pair, &upstream(&other), &both));
    }
}

/// The JSON a relayer sends is the same message to the contract: its own
/// deserializer reads back the value that was signed.
#[test]
fn the_json_form_is_read_by_the_contract_as_the_same_message() {
    #[derive(serde::Deserialize)]
    struct Args {
        msg: defuse_wallet::RequestMessage,
        proof: String,
    }

    let mut messages = messages();
    messages.push(RequestMessage {
        chain_id: "main\"net\\\n".to_string(),
        signer_id: "trader.alice.near".to_string(),
        nonce: 1,
        created_at_ns: 1_800_000_000_123_456_789,
        promise: Promise {
            receiver_id: "app.near".to_string(),
            action: Action::FunctionCall {
                function_name: "quote\"back\\slash\ttab".to_string(),
                args: vec![0, 1, 2, 255],
                deposit: 0,
                gas: 1,
            },
        },
    });

    for msg in messages {
        let theirs = upstream(&msg);
        let read: defuse_wallet::RequestMessage = serde_json::from_str(&msg.to_json())
            .unwrap_or_else(|e| panic!("{e}: {}", msg.to_json()));
        assert_eq!(read, theirs);
        assert_eq!(read.hash(), msg.hash());

        let args: Args = serde_json::from_slice(&msg.execute_signed_args("ab\"cd")).unwrap();
        assert_eq!(args.msg, theirs);
        assert_eq!(args.proof, "ab\"cd");
    }
}
