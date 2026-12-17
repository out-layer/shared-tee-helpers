//! Unified wallet-policy engine shared by the keystore-worker and the coordinator.
//!
//! This is the single source of truth for:
//! 1. The canonical signable operation (`Op`) and its hash (`request_hash`).
//! 2. The bind mode that tells the keystore HOW it is allowed to produce the
//!    artifact it signs (`BindMode`).
//! 3. Policy evaluation (`evaluate`) — one engine, with the STATEFUL clauses
//!    enabled only when the caller supplies `Usage`.
//!
//! Trust split (see development plan §2.4):
//! - The keystore calls `evaluate(policy, op, None, now)` → only the STATELESS
//!   subset is enforced (frozen, transaction_types, allowed_tokens, addresses,
//!   per_transaction, time, capabilities, the multisig trigger). Stateful
//!   clauses are SKIPPED — that is strictly more permissive, so the keystore
//!   never false-denies an op the coordinator would have allowed.
//! - The coordinator calls `evaluate(policy, op, Some(usage), now)` → FULL
//!   enforcement, supplying per-token daily/hourly/monthly spend + tx count
//!   read from its DB.
//!
//! The multisig TRIGGER (RequiresApproval) is stateless by construction (type /
//! per-tx amount / capability / time) so the keystore can decide independently
//! whether approver signatures are required.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Canonical operation
// ---------------------------------------------------------------------------

/// A canonical signable operation. `request_hash = sha256(canonical_json(op))`.
///
/// What kind of place a limit order pays out to — 1Click's `recipientType`, in this
/// API's spelling.
///
/// An enumeration and not a string, on purpose: the policy treats one of these
/// differently from the others, and a string compared for equality lets every OTHER
/// spelling of it through. Here a value that is not one of these does not parse, so
/// an op carrying it never reaches the engine — and a variant added later does not
/// compile until every `match` on it says what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipientType {
    /// A NEAR account credited inside NEAR Intents.
    Intents,
    /// The same, on the confidential shard.
    ConfidentialIntents,
    /// An address on the output asset's own chain.
    DestinationChain,
}

impl RecipientType {
    /// This API's spelling, the one the canonical op carries.
    pub fn as_str(self) -> &'static str {
        match self {
            RecipientType::Intents => "intents",
            RecipientType::ConfidentialIntents => "confidential_intents",
            RecipientType::DestinationChain => "destination_chain",
        }
    }
}

/// wNEAR's asset id inside `intents.near`: what an [`Op::IntentsStorageDeposit`] spends.
pub const INTENTS_WNEAR_TOKEN: &str = "nep141:wrap.near";

// ===========================================================================
// SECURITY — CALLS TO THE INTENTS CONTRACT ARE FENCED. DO NOT REMOVE OR NARROW.
// ===========================================================================
//
// `intents.near` authenticates a direct call by its PREDECESSOR: a transaction
// from the wallet's own NEAR account is the wallet as far as the contract is
// concerned (`ensure_auth_predecessor_id`, on unless the account turned it off).
// Every such method takes 1 yoctoNEAR, so per-token limits keyed `native` see
// nothing. Through a plain `Op::Call` an agent could:
//
//   * `add_public_key` — attach a key of its own to the wallet's intents
//     account and sign intents with it outside the TEE, forever. Nothing in a
//     policy, a freeze or a lock reaches a key already added; this is the one
//     that makes the fence necessary.
//   * `ft_withdraw` / `mt_transfer` / … — move any intents balance anywhere,
//     past the types, the address list and the limits that gate the same move
//     through `/intents/withdraw` and `/intents/transfer`.
//
// A proxy contract does not get round it: the contract checks
// `env::predecessor_account_id()`, which for a call made by the proxy is the
// proxy. Three doors make an account we sign for the predecessor of a call to
// the intents contract, and each is closed here by default:
//
//   1. `Op::Call` whose receiver is the intents contract — `intents_call`.
//   2. `w_execute_extension` (Agent Connect) whose nested promise is aimed at
//      the intents contract: the BOUND account (the user's own, with its own
//      intents account) is then the predecessor — `intents_call` too
//      (`extension_reaches_intents`).
//   3. `Op::Raw { chain: "near" }`: a signature by the NEAR key over any 32
//      bytes is a signature over any NEAR transaction, this one included. Only
//      with `near` listed in `capabilities.raw_sign.chains`; an absent list
//      means every chain BUT near (`raw_sign_names_near`).
//
// Each is default-DENY with or without a policy: the keystore's stand-in for
// an absent policy opens neither `intents_call` nor raw signing on near, and
// an owner who wants one writes it, knowing it hands the account over. Every intents
// operation the product offers has its own endpoint; none goes through `call`.
//
// The one exemption is [`GATE_ONLY_INTENTS_METHODS`]: ops the coordinator only
// EVALUATES to ask the policy about a deposit (never signed — the keystore
// refuses to sign them). Anything added there must be a method the intents
// contract does not have.
//
// When changing `Op::Call`, `Op::Raw`, the extension decoder, the intents
// contract, its account names, or what the stand-in policy opens: re-read this
// block and the keystore's `policy_to_judge_by`, and keep
// `intents_contract_calls_are_fenced`, `extension_calls_to_intents_are_fenced`
// and `raw_signing_on_near_needs_near_listed` passing.
// ===========================================================================

/// The NEAR Intents contract accounts an [`Op::Call`] may reach only with
/// `capabilities.intents_call`. See the SECURITY block above. `intents.far` is the
/// confidential shard's verifier, the second name `sign_message` never signs for.
pub const INTENTS_CONTRACTS: &[&str] = &["intents.near", "intents.far"];

/// The keystore DAO contract accounts. A call to one, from the wallet's own account or
/// nested in a `w_execute_extension` on an account the wallet is bound to, is refused
/// outright and no policy opens it.
///
/// The DAO contract is where an owner starts and claims the exit of their wallets
/// (`initiate_exit`, `claim_escrow_key`): it knows the caller only as the predecessor. A
/// wallet bound to its owner's account through Agent Connect would be that predecessor, so
/// the agent holding the wallet's key could leave with the owner's master. Nothing a wallet
/// does needs this contract.
pub const KEYSTORE_DAO_CONTRACTS: &[&str] = &["dao.outlayer.near", "dao.outlayer.testnet"];

/// Whether `account` is a keystore DAO contract (compared as [`is_intents_contract`] does).
pub fn is_keystore_dao_contract(account: &str) -> bool {
    let a = account.trim().to_ascii_lowercase();
    KEYSTORE_DAO_CONTRACTS.iter().any(|c| *c == a)
}

/// Methods named in `Op::Call`s to the intents contract that exist only to be
/// evaluated by the policy, never signed. None of them is a method of the contract.
pub const GATE_ONLY_INTENTS_METHODS: &[&str] = &["cross_chain_deposit"];

/// Whether `account` is the intents contract (account ids compared as written,
/// trimmed and lower-cased: a NEAR account id has one spelling).
pub fn is_intents_contract(account: &str) -> bool {
    let a = account.trim().to_ascii_lowercase();
    INTENTS_CONTRACTS.iter().any(|c| *c == a)
}

/// Whether an `Op::Call` to `to` calling `method` is fenced by `intents_call`.
pub fn is_fenced_intents_call(to: &str, method: &str) -> bool {
    is_intents_contract(to) && !GATE_ONLY_INTENTS_METHODS.contains(&method)
}

/// Why a call that may pay into OutLayer is refused under a cap on execution deposits.
pub const EXECUTION_DEPOSIT_CALL_REFUSED: &str =
    "this wallet's policy caps deposits into OutLayer (rules.execution_deposits), so a contract \
     call that pays into the OutLayer contract is refused. Top up one of this wallet's own payment \
     keys with POST /wallet/v1/payment-key/top-up, or create one with POST \
     /wallet/v1/create-payment-key; both are held to that cap. A deposit to the contract balance \
     (deposit_balance, for attached_usd) or to another account's key is not made under the cap: \
     the owner removes rules.execution_deposits from the policy to allow it";

/// The OutLayer contract accounts: where a payment key's balance is kept.
pub const OUTLAYER_CONTRACTS: &[&str] = &["outlayer.near", "outlayer.testnet"];

/// Whether `account` is the OutLayer contract (compared as [`is_intents_contract`] does).
pub fn is_outlayer_contract(account: &str) -> bool {
    let a = account.trim().to_ascii_lowercase();
    OUTLAYER_CONTRACTS.iter().any(|c| *c == a)
}

/// Methods that hand value to the account their `receiver_id` names: with
/// arguments that cannot be read, where the value goes cannot be told.
const RECEIVER_METHODS: &[&str] =
    &["ft_transfer_call", "ft_withdraw", "mt_transfer_call", "mt_batch_transfer_call", "mt_withdraw"];

/// Whether an `Op::Call` may move money into the OutLayer contract: a
/// `top_up_payment_key*` method of the contract itself, or a call whose arguments
/// name the contract as the receiver — a JSON object's `receiver_id`
/// (`ft_transfer_call` on any token, `ft_withdraw` / `mt_transfer_call` on the
/// intents contract), or any top-level string of a JSON array, the positional form
/// a near-sdk contract reads as the same arguments. A method of
/// [`RECEIVER_METHODS`] whose arguments are not a JSON object is one too: where
/// its value goes cannot be read. Refused while the policy sets
/// `rules.execution_deposits` (see the fence in `evaluate_section`).
pub fn is_execution_deposit_call(to: &str, method: &str, args_base64: &str) -> bool {
    use base64::Engine;
    if is_outlayer_contract(to) && method.starts_with("top_up_payment_key") {
        return true;
    }
    let args = base64::engine::general_purpose::STANDARD
        .decode(args_base64)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    match args {
        Some(serde_json::Value::Object(args)) => args
            .get("receiver_id")
            .and_then(|r| r.as_str())
            .is_some_and(is_outlayer_contract),
        Some(serde_json::Value::Array(items)) => {
            RECEIVER_METHODS.contains(&method)
                || items.iter().any(|item| item.as_str().is_some_and(is_outlayer_contract))
        }
        _ => RECEIVER_METHODS.contains(&method),
    }
}

// ===========================================================================
// SECURITY — WHAT A TRUSTED ARTIFACT MAY SAY. DO NOT WIDEN.
// ===========================================================================
//
// A Trusted op (swap, cross-chain withdraw, limit order, payment check,
// confidential) is signed over a NEP-413 message the keystore did not build:
// the coordinator builds it, or relays it from 1Click's `generate-intent`. The
// intents contract executes whatever intents that message carries, and its
// `Intent` enum includes `add_public_key`, `remove_public_key`,
// `set_auth_by_predecessor_id` and `auth_call` — one of those signed once hands
// the account over for good (see the block at `INTENTS_CONTRACTS`).
//
// Every Trusted flow moves value one way: ONE `transfer` of ONE token, from
// this wallet, to a deposit address. So the keystore signs a Trusted artifact
// only when its message is exactly that ([`parse_trusted_transfer`]) and the
// transfer fits the op the policy and the approvers judged
// ([`trusted_transfer_fits_op`]): the wallet as signer, the op's token, no more
// than the op's amount. The op's token has two names, the public balance's and
// the confidential shard's (`imt:<Private Treasury>:<token>`,
// [`confidential_token`]), and the transfer carries the name of the balance
// the op spends ([`spent_from`]): the confidential balance leaves only under an
// op the `confidential` capability judged. The receiver is the one thing left to the caller: the
// deposit address exists only after the quote. The coordinator holds the
// receiver and the exact amount to 1Click's quote on top of this.
//
// Two callers, one definition — change the shape HERE, and both follow:
//   * keystore-worker/src/api.rs `trusted_artifact_refusal`, called by
//     `sign_trusted` before every Trusted signature (shape + signer + token +
//     amount no more than the op's);
//   * outlayer-coordinator src/wallet/limit_order_handlers.rs `FundingIntent::parse`
//     (limit orders) and src/wallet/confidential/handlers.rs `held_to_the_quote`
//     (confidential operations): shape + the quote's deposit address and exact
//     amount, before the keystore is asked.
// ===========================================================================

/// The fields a Trusted transfer intent may carry, and no other. A transfer on
/// the intents contract takes a receiver and tokens, and may carry a memo
/// (refused unless null). A field this list does not name — a notification
/// call, say — is an effect nobody here has read.
pub const TRUSTED_TRANSFER_FIELDS: &[&str] = &["intent", "receiver_id", "tokens", "memo"];

/// The one transfer a Trusted artifact's NEP-413 message carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedTransfer {
    pub signer_id: String,
    pub receiver_id: String,
    pub token: String,
    pub amount: String,
    /// The message's deadline as written (RFC 3339), when it has one.
    pub deadline: Option<String>,
}

/// Read a Trusted artifact's message: JSON naming a `signer_id` and carrying
/// exactly one intent, a `transfer` with no field beyond
/// [`TRUSTED_TRANSFER_FIELDS`], no memo, and exactly one token with a string
/// amount. Anything else is refused in words.
pub fn parse_trusted_transfer(message: &str) -> Result<TrustedTransfer, String> {
    refuse_duplicate_keys(message)?;
    let v: serde_json::Value =
        serde_json::from_str(message).map_err(|e| format!("message is not JSON: {e}"))?;
    let signer_id = v
        .get("signer_id")
        .and_then(|s| s.as_str())
        .ok_or("message names no signer_id")?
        .to_string();
    let intents = v
        .get("intents")
        .and_then(|i| i.as_array())
        .ok_or("message carries no intents")?;
    let [intent] = intents.as_slice() else {
        return Err(format!("message carries {} intents, not one", intents.len()));
    };
    let kind = intent.get("intent").and_then(|k| k.as_str()).unwrap_or_default();
    if kind != "transfer" {
        return Err(format!("intent is {kind:?}, not a transfer"));
    }
    if intent.get("memo").is_some_and(|m| !m.is_null()) {
        return Err("transfer carries a memo".to_string());
    }
    if let Some(unknown) = intent
        .as_object()
        .and_then(|o| o.keys().find(|k| !TRUSTED_TRANSFER_FIELDS.contains(&k.as_str())))
    {
        return Err(format!("transfer carries a field nobody here reads: {unknown}"));
    }
    let receiver_id = intent
        .get("receiver_id")
        .and_then(|r| r.as_str())
        .ok_or("transfer names no receiver_id")?
        .to_string();
    let tokens = intent
        .get("tokens")
        .and_then(|t| t.as_object())
        .ok_or("transfer carries no tokens")?;
    let mut tokens = tokens.iter();
    let (Some((token, amount)), None) = (tokens.next(), tokens.next()) else {
        return Err("transfer carries more or fewer than one token".to_string());
    };
    let amount = amount.as_str().ok_or("transfer amount is not a string")?.to_string();
    let deadline = v.get("deadline").and_then(|d| d.as_str()).map(str::to_string);
    Ok(TrustedTransfer { signer_id, receiver_id, token: token.clone(), amount, deadline })
}

/// SECURITY: a message with the same key twice, at any depth, is refused. Read
/// into a `serde_json::Value`, the LAST copy wins; the contract reads its own
/// structs, and `DefusePayload` takes `intents` through `#[serde(flatten)]`,
/// where which copy counts is not something this code should depend on. Two
/// readers that could disagree about which `intents` the message carries would
/// let one sign what the other executes.
fn refuse_duplicate_keys(message: &str) -> Result<(), String> {
    use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

    struct Walk;
    impl<'de> DeserializeSeed<'de> for Walk {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(Walk)
        }
    }
    impl<'de> Visitor<'de> for Walk {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> { Ok(()) }
        fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> { Ok(()) }
        fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> { Ok(()) }
        fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> { Ok(()) }
        fn visit_str<E: Error>(self, _: &str) -> Result<(), E> { Ok(()) }
        fn visit_unit<E: Error>(self) -> Result<(), E> { Ok(()) }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(Walk)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key.clone()) {
                    return Err(A::Error::custom(format!("the key {key:?} appears twice")));
                }
                map.next_value_seed(Walk)?;
            }
            Ok(())
        }
    }

    let mut de = serde_json::Deserializer::from_str(message);
    Walk.deserialize(&mut de).map_err(|e| format!("message is not JSON with one copy of each key: {e}"))?;
    de.end().map_err(|e| format!("message is not JSON: {e}"))
}

/// A token as the intents contract names it: native NEAR moves there as wNEAR.
fn as_intents_token(token: &str) -> &str {
    match token.trim() {
        "native" | "near" | "" => INTENTS_WNEAR_TOKEN,
        t => t,
    }
}

/// The Private Treasury account of NEAR Intents' confidential chain (FAR). A
/// confidential balance is held there as an IMT token whose id prefixes the public
/// asset id with this account — `imt:<treasury>:nep141:<token>` — backed 1:1 by
/// the tokens the Treasury locks on NEAR; a transfer out of the confidential
/// balance names the asset so. Defuse documents the account
/// (`PRIVATE_TREASURY_ACCOUNT_ID`) as a production constant shared by every
/// participant, the same for every token.
pub const PRIVATE_TREASURY_ACCOUNT_ID: &str = "51e8f94d77b5e90dc9852ca6113771e11e8382ce69473a75e313e41665de7cbe";

/// `token` as the confidential shard names it: what a transfer out of the
/// confidential balance moves when an op is authorised in `token`.
pub fn confidential_token(token: &str) -> String {
    format!("imt:{PRIVATE_TREASURY_ACCOUNT_ID}:{}", as_intents_token(token))
}

/// The balance a Trusted op may spend, and so the name its token may carry in the
/// transfer: the public balance's, or the confidential one's ([`confidential_token`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpentFrom {
    Public,
    Confidential,
    /// Either balance: an order paying out to the confidential balance may be
    /// funded from the public one or from the confidential one.
    Either,
}

/// Which balance `op` may spend. The confidential balance is spent only under an
/// op the `confidential` capability judged: a confidential flow other than the
/// shield (whose `flow` is `deposit`; the names are the coordinator's
/// `ConfidentialOpKind::flow_name`), or a limit order paying out to the
/// confidential balance. A flow not named here spends the public balance only.
fn spent_from(op: &Op) -> SpentFrom {
    match op {
        Op::Confidential { flow, .. } => match flow.as_str() {
            "unshield" | "withdraw" | "transfer" | "swap" => SpentFrom::Confidential,
            _ => SpentFrom::Public,
        },
        Op::LimitOrder { to_type: RecipientType::ConfidentialIntents, .. } => SpentFrom::Either,
        _ => SpentFrom::Public,
    }
}

/// Whether a Trusted transfer is within the op it is signed under: `signer` (the
/// wallet's own account) sends it, in the op's token, no more than the op's amount.
///
/// The op's token is named as the balance the op spends holds it ([`spent_from`]):
/// the public balance as itself, the confidential balance as its IMT token
/// ([`confidential_token`]). So the confidential balance leaves only under an op
/// the `confidential` capability judged, never under a swap, a cross-chain
/// withdraw, a payment check or a shield. The coordinator holds the transfer to
/// the one exact name on top (`held_to_the_quote`, `fund_from_confidential`).
pub fn trusted_transfer_fits_op(t: &TrustedTransfer, op: &Op, signer: &str) -> Result<(), String> {
    if bind_mode(op) != BindMode::Trusted {
        return Err(format!("a {} op is not signed over an artifact", op.primary_type()));
    }
    if t.signer_id != signer {
        return Err(format!("the transfer's signer is {}, not this wallet", t.signer_id));
    }
    let public = as_intents_token(&t.token) == as_intents_token(op.token());
    let confidential = t.token == confidential_token(op.token());
    let (fits, balance) = match spent_from(op) {
        SpentFrom::Public => (public, "the public balance"),
        SpentFrom::Confidential => (confidential, "the confidential balance"),
        SpentFrom::Either => (public || confidential, "either balance"),
    };
    if !fits {
        return Err(format!(
            "the transfer moves {}, the {} was authorised in {} from {}",
            t.token,
            op.primary_type(),
            op.token(),
            balance
        ));
    }
    let moved: u128 = t.amount.parse().map_err(|_| format!("transfer amount '{}' is not an integer", t.amount))?;
    let authorised: u128 = op
        .amount()
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| format!("the {} op carries no amount to hold the transfer to", op.primary_type()))?;
    if moved > authorised {
        return Err(format!("the transfer moves {moved}, the op authorised {authorised}"));
    }
    Ok(())
}

/// The most an [`Op::IntentsStorageDeposit`] may pay, in yoctoNEAR: 0.00125 NEAR, the
/// minimum of a NEP-141 built on `near-contract-standards` and what `/storage-deposit`
/// attaches. A token asking more is refused; it is registered through `call` instead.
pub const INTENTS_STORAGE_DEPOSIT_MAX: u128 = 1_250_000_000_000_000_000_000;

/// The amount of an [`Op::IntentsStorageDeposit`] parsed and held to
/// `0 < amount <= INTENTS_STORAGE_DEPOSIT_MAX`, or the refusal in words. The keystore,
/// which signs, and the coordinator, which answers first, both call it.
pub fn intents_storage_deposit_amount(amount: &str) -> Result<u128, String> {
    let value: u128 = amount
        .parse()
        .map_err(|_| format!("storage deposit amount '{amount}' is not an integer"))?;
    if value == 0 {
        return Err("a storage deposit of 0 pays nothing".to_string());
    }
    if value > INTENTS_STORAGE_DEPOSIT_MAX {
        return Err(format!(
            "the storage deposit is {value} yoctoNEAR, above the {INTENTS_STORAGE_DEPOSIT_MAX} this pays from \
             intents; register through a call instead"
        ));
    }
    Ok(value)
}

/// Field-naming convention (single source of truth): `to` (never `receiver_id`),
/// `amount` as a yocto/raw-unit decimal STRING (never a JSON number).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Op {
    /// Native NEAR transfer. Built: keystore constructs the NEAR tx from these fields.
    Transfer {
        to: String,
        amount: String,
    },

    /// Function call. Built: keystore constructs the NEAR tx. `args_base64` is the
    /// EXACT argument bytes (base64) so they cannot be renormalized by any JSON layer.
    Call {
        to: String,
        method: String,
        args_base64: String,
        gas: String,
        deposit: String,
    },

    /// Delete account. Built.
    Delete { beneficiary: String },

    /// Intents withdrawal. Built: keystore constructs the NEP-413 intent message
    /// (fresh deadline) from these fields.
    Withdraw {
        to: String,
        amount: String,
        token: String,
    },

    /// Internal Intents transfer: move a token balance from the wallet's intents
    /// balance to ANOTHER account's intents balance, staying inside `intents.near`
    /// (the defuse `transfer` intent), gasless via the solver relay. Built: the
    /// keystore constructs the NEP-413 `transfer` intent message (fresh deadline)
    /// from these fields, so the recipient CANNOT be substituted by the coordinator
    /// (strictly stronger than the Trusted swap path). This is a fund-moving op to an
    /// arbitrary recipient, so `to` is carried in `destination()` and it is gated by
    /// the `to` whitelist + per-token amount limit (exactly like `Withdraw`). Distinct
    /// from `Transfer` (native NEAR on-chain) and `Withdraw` (exits intents to a plain
    /// on-chain account): it has its OWN `intents_transfer` type so a `transfer`/
    /// `withdraw` policy does not implicitly permit it. (Verified against the defuse
    /// `Intent` enum in `near/intents`.)
    IntentsTransfer {
        to: String,
        amount: String,
        token: String,
    },

    /// Register `account_id` on the NEP-141 contract `contract_id`, paid with `amount`
    /// yoctoNEAR of the wallet's wNEAR inside `intents.near` (the defuse
    /// `storage_deposit` intent), gasless via the solver relay. Built: the keystore
    /// constructs the intent from these fields.
    ///
    /// The contract unwraps the wNEAR and calls `storage_deposit` on `contract_id` in a
    /// detached promise, and never refunds the wNEAR: a deposit refused by the token
    /// contract, an excess above its minimum, or a deposit for an account already
    /// registered all go back to `intents.near`, not to the wallet. So `amount` is the
    /// contract's `storage_balance_bounds().min` exactly and `account_id` must be
    /// unregistered; the keystore reads both before it signs.
    ///
    /// The amount is also capped at [`INTENTS_STORAGE_DEPOSIT_MAX`]: `contract_id` is the
    /// caller's choice, and its `min` is whatever that contract answers — a contract of
    /// the agent's own could name the whole balance and keep it.
    ///
    /// Gated by its own `intents_storage_deposit` type only (not `call`: it spends the
    /// intents balance), `contract_id` as the destination (where the NEAR goes), the
    /// wNEAR as the token for limits and velocity.
    IntentsStorageDeposit {
        contract_id: String,
        account_id: String,
        amount: String,
    },

    /// Money the wallet sends to one of its OWN payment keys on the OutLayer contract,
    /// to pay for execution. Built: the keystore constructs the transaction — the
    /// method, the stablecoin contract, the swap account and the beneficiary come from
    /// its own configuration, and it signs only when `contract_id` is the OutLayer
    /// contract it is configured with. `token` is `native` (NEAR, swapped to the
    /// stablecoin on chain) or `nep141:<stablecoin>`.
    ///
    /// Held to `rules.execution_deposits`, never to `limits`; its type aliases are
    /// `execution_deposit` and `call`, so a `transaction_types` list naming either
    /// permits it. `contract_id` is its destination: an address whitelist has to list
    /// the OutLayer contract for a deposit to pass, and a blacklist naming it refuses one.
    /// While the policy sets `rules.execution_deposits`, the same money moved through a
    /// plain `call` is refused ([`is_execution_deposit_call`]).
    ExecutionDeposit {
        contract_id: String,
        token: String,
        amount: String,
        nonce: u32,
    },

    /// Raw payload signing (e.g. an Ethereum tx). Hash-pinned: the op carries the
    /// payload hash; the keystore signs the supplied bytes iff sha256(bytes)==payload_hash.
    /// Internals are NOT inspected — gated entirely by the `raw_sign` capability.
    Raw {
        chain: String,
        payload_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },

    /// Off-chain auth message (NEP-413 challenge). Hash-pinned. `recipient` MUST be a
    /// non-fund-moving domain (enforced by the keystore — domain separation).
    SignMessage {
        message_hash: String,
        recipient: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
    },

    /// Intents swap. Trusted: the 1Click quote artifact does not exist at approval
    /// time; the keystore checks capability + policy + multisig on these op fields,
    /// then signs the supplied artifact, trusting the generator.
    Swap {
        token_in: String,
        amount_in: String,
        token_out: String,
        min_out: String,
    },

    /// Confidential-intents flow. Trusted (artifact generated after approval by the
    /// external generate-intent endpoint).
    Confidential {
        flow: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        amount: String,
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chain: Option<String>,
        /// SWAP flow only: output asset + minimum received, so a multisig-approved confidential
        /// swap binds the output terms like Op::Swap. None (omitted from the canonical op) for
        /// non-swap flows. The off-chain deposit address stays coordinator-supplied (same routing
        /// tradeoff as Op::Swap).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_out: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_amount_out: Option<String>,
    },

    /// Cross-chain withdrawal via 1Click (swap + bridge). Trusted: the 1Click deposit
    /// address (and thus the transfer-to-deposit artifact) only exists after the quote,
    /// so it can't be Built from the op. The mode is fixed by the KIND (always Trusted) —
    /// NOT by artifact-presence — so a same-chain `Withdraw` can never be flipped to
    /// Trusted by supplying an artifact (that would bypass the Built op↔tx binding).
    /// Policy gates exactly like `Withdraw` (`to` whitelist + amount limit + the
    /// `withdraw`/`intents_withdraw` types), at BOTH the pre-flight check and the sign.
    CrossChainWithdraw {
        to: String,
        amount: String,
        token: String,
        chain: String,
    },

    /// A limit order rested on 1Click: the wallet's intents balance funds an order that
    /// waits at the owner's price and pays out to `to` — days later, with NO further
    /// signature from us. That is what makes it its own kind rather than a flavour of
    /// `Swap`: the money leaves on a schedule nobody signs for, so the decision taken HERE
    /// is the only one there will ever be. A freeze that lands afterwards does not unwind
    /// it; only a cancel does, and a cancel is asynchronous.
    ///
    /// Gated exactly like [`Op::CrossChainWithdraw`] — the `to` whitelist + the per-token
    /// amount limit + a default-DENY `limit_order` capability — because at a price through
    /// the market it IS that: an immediate exit to an arbitrary address. A capability that
    /// gated the resting but not the destination would let a wallet forbidden to withdraw
    /// send its balance anywhere by naming a bad price.
    ///
    /// `token_out` / `min_amount_out` carry the price — computed by the coordinator from the
    /// request BEFORE the order exists, since the policy and the approvers need it first. An
    /// approved order therefore binds its terms the way [`Op::Swap`] does: at most this
    /// input, for no less than that output; the upstream's own figures are then held to them
    /// and the order is left unfunded if they are worse. Trusted: the order's deposit address
    /// exists only after the order is created, so it cannot be Built from the op.
    ///
    /// `to_type` says what kind of place `to` is ([`RecipientType`]) and is part of the terms: `bob.near` inside intents and
    /// `bob.near` on a chain are different destinations, and approvers sign over which.
    /// `confidential_intents` moves the output onto the confidential shard, so it ALSO
    /// needs the `confidential` capability: an owner who never permitted confidential
    /// operations has not permitted a limit order to be the way in.
    LimitOrder {
        to: String,
        to_type: RecipientType,
        amount: String,
        token: String,
        token_out: String,
        min_amount_out: String,
    },

    /// Payment check (claimable-link escrow): the wallet's intents balance is moved to a
    /// keystore-derived ephemeral account that the link's holder later claims. This is a
    /// WHITELIST-BYPASS fund primitive — funds reach an arbitrary recipient via the link —
    /// so a `to` whitelist under-gates it (the ephemeral escrow defeats it). Therefore it
    /// carries NO destination and is gated by a default-DENY `payment_check` CAPABILITY
    /// (opt-in, like raw_sign/confidential) plus the per-token amount limit. Trusted: the
    /// coordinator builds the transfer-to-ephemeral artifact.
    PaymentCheck {
        amount: String,
        token: String,
    },

    /// OutLayer coordinator authentication (Bearer-near / register / api-key). The
    /// keystore CONSTRUCTS a domain-separated `<prefix>:<seed>:<ts>[:<vault>]` string
    /// with a fresh timestamp and signs it RAW ed25519 (NOT NEP-413). It is non-fund
    /// (never a 32-byte tx hash), so it is always allowed — no capability or multisig —
    /// on a wallet that is not frozen. `purpose` selects the prefix: `bearer`→`auth`,
    /// `register`→`register`, `api-key`→`api-key`. `vault_id` is valid for `bearer` and
    /// `api-key`. `key_hash` — the sha256 of the key being registered, 64 lower-case hex —
    /// is required for `api-key` and refused for the others: the signature names the key
    /// it authorizes.
    ///
    /// `purpose: "jwt"` is the confidential shard's session proof: a NEP-413 signature
    /// over a challenge the keystore builds with an EMPTY `intents` array. It alone
    /// passes a freeze ([`survives_a_freeze`]).
    Auth {
        purpose: String,
        seed: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_hash: Option<String>,
    },

    /// A new policy for a wallet whose current policy is locked (`approval.locked`).
    /// What the current policy's approvers vote on: the wallet, the sha256 of the
    /// NEW policy's canonical plaintext ([`policy_canonical_hash`]), the version
    /// the contract will store it under (the current one plus one), the new
    /// policy's own `locked` flag, whether the write also lifts the contract's
    /// freeze (`unfreeze`), and the NEAR account that will send
    /// `store_wallet_policy`. The keystore recomputes every field from the blob,
    /// the chain and the request, so approvers approve exactly what lands in the
    /// contract.
    ///
    /// `unfreeze` is how a locked wallet's freeze is lifted: the contract does
    /// not lift it for the owner's account alone, and a write that keeps the
    /// lock lifts it only when its quorum voted for that.
    ///
    /// `replaces_updated_at` is the `updated_at` (nanoseconds, decimal) of the
    /// entry the change replaces, as the chain holds it: the votes are on that
    /// state of the wallet. Any write or freeze changes it, so votes cast before
    /// one never count after it — a vote for a version ahead of the next one
    /// included, whatever its `valid_until`.
    ///
    /// Not an artifact: nothing is signed FROM it. The keystore's `sign-policy`
    /// verifies the votes over its `request_hash` and then signs the contract's
    /// own `store_wallet_policy:v3:…` message; `wallet/sign` refuses it outright.
    PolicyUpdate {
        wallet_pubkey: String,
        policy_hash: String,
        version: u64,
        locked: bool,
        unfreeze: bool,
        replaces_updated_at: String,
        caller: String,
    },
}

/// `sha256` of a policy's canonical JSON — every object's keys sorted, compact
/// encoding — as the approvers of a locked policy sign it inside
/// [`Op::PolicyUpdate`].
///
/// Taken from a `serde_json::Value`, not from bytes: the keystore parses the
/// plaintext it decrypted, the coordinator receives the keystore's
/// re-serialisation of that same parse, and `serde_json`'s serialisation of a
/// `Value` is idempotent, so both sides hash the same thing. The whole document
/// counts — `version`, `frozen`, `null` fields, everything `encrypt-policy` put
/// in the blob — never a client's copy of it.
pub fn policy_canonical_hash(policy: &serde_json::Value) -> [u8; 32] {
    let canonical = canonicalize_value(policy);
    let text = serde_json::to_string(&canonical).expect("Value serialization is infallible");
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

/// [`policy_canonical_hash`] as lowercase hex — the form `Op::PolicyUpdate`
/// carries.
pub fn policy_canonical_hash_hex(policy: &serde_json::Value) -> String {
    hex::encode(policy_canonical_hash(policy))
}

/// Whether raw signing on the NEAR key is open: `raw_sign.allowed` with a
/// `chains` list that names `near` ([`raw_sign_names_near`]).
///
/// The NEAR raw key IS the wallet's transaction key, and a raw signature over
/// 32 caller-chosen bytes is a signature over any transaction hash — and over
/// the hash of the contract's own `store_wallet_policy` message. A policy that
/// is locked and leaves this open is not locked.
fn raw_signing_on_near_is_open(policy: &Policy) -> bool {
    let Some(cap) = policy.capabilities.as_ref().and_then(|c| c.raw_sign.as_ref()) else {
        return false;
    };
    if !cap.allowed.unwrap_or(false) {
        return false;
    }
    raw_sign_names_near(cap)
}

/// SECURITY: raw signing on the NEAR key is opened only by NAMING `near` in
/// `raw_sign.chains`; an absent list opens every other chain. The NEAR key signs
/// the wallet's transactions, so a raw signature by it over 32 caller-chosen
/// bytes is any transaction — a call to the intents contract included. See the
/// block at [`INTENTS_CONTRACTS`].
pub fn raw_sign_names_near(cap: &Capability) -> bool {
    cap.chains
        .as_ref()
        .is_some_and(|chains| chains.iter().any(|c| c.trim().eq_ignore_ascii_case("near")))
}

/// Whether a policy that asks to be locked can ever be unlocked, and holds.
///
/// `approval.locked: true` makes every later policy write wait for the
/// approvers' quorum, so the quorum has to be reachable: a threshold of at
/// least one, at least that many DISTINCT approvers with an `id` (the votes
/// are counted per account, so a repeated entry is one voter). And it has to
/// hold: raw signing on the NEAR key would sign the contract's message
/// without any vote ([`raw_signing_on_near_is_open`]), so a locked policy may
/// not leave it open. A policy that is not locked passes whatever its approval
/// block says. Checked wherever a policy is written — the coordinator's
/// `encrypt-policy` and the keystore's `sign-policy` — so a lock that nobody
/// could lift, or anybody could step around, is never stored.
pub fn lock_is_satisfiable(policy: &Policy) -> Result<(), String> {
    let Some(approval) = policy.approval.as_ref() else {
        return Ok(());
    };
    if !approval.locked.unwrap_or(false) {
        return Ok(());
    }
    if raw_signing_on_near_is_open(policy) {
        return Err(
            "approval.locked cannot hold with raw signing open on near: a raw signature by the \
             NEAR key is a signature over the contract's policy message, so the lock would be \
             stepped around without a vote. Disable capabilities.raw_sign or list its chains \
             without near"
                .to_string(),
        );
    }
    quorum_is_reachable(approval, "approval.locked", "this lock could never be lifted")
}

/// Whether a locked policy keeps its controller out of its approvers.
///
/// A lock guards the wallet against its controller's own key: the policy, its
/// unlock and the controller's exit then need the approvers' quorum. The
/// controller's key also makes the agent's key again, so it can start any
/// operation the policy allows. A vote by that key would let it approve its own
/// operations above the threshold, lift the lock and approve its own exit, so a
/// locked policy that names the controller among its approvers is refused. Which
/// keys an approver's account holds is the owner's to choose. A policy that is
/// not locked passes: there the controller decides alone anyway.
/// Checked where the controller is known — the coordinator's and the keystore's
/// `sign-policy`, with the account that will store the policy.
pub fn lock_excludes_controller(policy: &Policy, controller: &str) -> Result<(), String> {
    let Some(approval) = policy.approval.as_ref() else {
        return Ok(());
    };
    if !approval.locked.unwrap_or(false) {
        return Ok(());
    }
    let controller = controller.trim();
    let named = approval
        .approvers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|a| a.id.as_deref().map(str::trim))
        .any(|id| id == controller);
    if named {
        return Err(format!(
            "approval.locked cannot hold with {controller} among its approvers: the lock guards \
             against the key of {controller}, the account that stores this policy, and that key \
             would approve its own operations, lift the lock and approve its own exit. Name \
             approvers other than {controller}"
        ));
    }
    Ok(())
}

/// Whether the approval block names a quorum somebody can meet: a threshold of
/// at least one, and at least that many DISTINCT approvers with an `id` (votes
/// are counted per account, so a repeated entry is one voter). `rule` is the
/// policy field that needs it and `unmet` what follows when it cannot be met,
/// for the refusal.
fn quorum_is_reachable(approval: &Approval, rule: &str, unmet: &str) -> Result<(), String> {
    let threshold = approval
        .threshold
        .as_ref()
        .ok_or_else(|| format!("{rule} needs approval.threshold: there is no quorum without a threshold"))?
        .required();
    if threshold < 1 {
        return Err(format!("{rule} needs approval.threshold of at least 1, got {threshold}"));
    }
    let named = approval
        .approvers
        .as_ref()
        .map(|v| {
            v.iter()
                .filter_map(|a| a.id.as_deref().map(str::trim).filter(|id| !id.is_empty()))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        })
        .unwrap_or(0);
    if named == 0 {
        return Err(format!(
            "{rule} needs approval.approvers with an id each: {unmet}"
        ));
    }
    if (threshold as usize) > named {
        return Err(format!(
            "{rule} needs a reachable quorum: threshold {threshold} but only {named} distinct \
             approver(s) with an id — {unmet}"
        ));
    }
    Ok(())
}

/// Whether a policy may be stored: the lock and the approval rules a write is
/// refused for. Called wherever a policy is written — the coordinator's
/// `encrypt-policy` and `sign-policy`, and the keystore's `sign-policy`. A
/// limit that is not a whole number is not refused here: it refuses every
/// operation it applies to when evaluated ([`unreadable_limit`]).
///
/// * a lock somebody can lift and nobody can step around
///   ([`lock_is_satisfiable`]);
/// * `approval.auto_up_to`: every entry of every window a whole number of the
///   token's smallest unit, and no `*` — evaluated, such an entry only ever
///   waits, so it is refused here where the owner can still see it;
/// * `rules.addresses.unlisted`: `refuse` or `ask`, and `ask` only under a
///   whitelist with a quorum to ask;
/// * `rules.recipients` ([`RecipientRule`]): one entry per address, each
///   exempt, the address one the address filter lets through.
pub fn policy_is_storable(policy: &Policy) -> Result<(), String> {
    lock_is_satisfiable(policy)?;

    if let Some(up_to) = policy.approval.as_ref().and_then(|a| a.auto_up_to.as_ref()) {
        for (window, entries) in up_to.windows() {
            for (token, max) in entries.into_iter().flatten() {
                if token == "*" {
                    return Err(format!(
                        "approval.auto_up_to.{window} has no '*': one number is different money in \
                         different tokens. Name each token"
                    ));
                }
                if !max.bytes().all(|b| b.is_ascii_digit()) || max.parse::<u128>().is_err() {
                    return Err(format!(
                        "approval.auto_up_to.{window} for {token} is not a whole number in the token's \
                         smallest unit (yoctoNEAR for native — 0.2 NEAR is '200000000000000000000000')"
                    ));
                }
            }
        }
    }

    if let Some(addresses) = policy.rules.as_ref().and_then(|r| r.addresses.as_ref()) {
        match addresses.unlisted.as_deref() {
            None | Some("refuse") => {}
            Some("ask") => {
                if addresses.mode.as_deref().unwrap_or("whitelist") != "whitelist" {
                    return Err(
                        "addresses.unlisted 'ask' is a rule of a whitelist: set addresses.mode to \
                         whitelist, or drop it"
                            .to_string(),
                    );
                }
                let approval = policy.approval.as_ref().ok_or_else(|| {
                    "addresses.unlisted 'ask' needs an approval block: there is nobody to ask".to_string()
                })?;
                quorum_is_reachable(approval, "addresses.unlisted 'ask'", "a new address could never be approved")?;
            }
            Some(other) => {
                return Err(format!("addresses.unlisted '{other}' is not one of refuse, ask"));
            }
        }
    }

    let rules = policy.rules.as_ref();
    let mut seen = BTreeSet::new();
    for rule in rules.and_then(|r| r.recipients.as_ref()).into_iter().flatten() {
        let who = rule.address.as_str();
        if who.is_empty() {
            return Err("rules.recipients has an entry with no address".to_string());
        }
        if !seen.insert(recipient_key(who)) {
            return Err(format!("rules.recipients names {who} twice: one entry per address"));
        }
        if !rule.exempt {
            return Err(format!("rules.recipients entry for {who} is not exempt, which is all an entry says: drop it"));
        }
        if let Some(addresses) = rules.and_then(|r| r.addresses.as_ref()) {
            let listed = addresses.list.iter().any(|a| same_address(a, who));
            match addresses.mode.as_deref().unwrap_or("whitelist") {
                "whitelist" if !listed => {
                    return Err(format!(
                        "rules.recipients names {who}, which the whitelist does not list: a rule does not \
                         list an address — add it to addresses.list"
                    ))
                }
                "blacklist" if listed => {
                    return Err(format!("rules.recipients names {who}, which the blacklist refuses"))
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Build the exact byte string the OutLayer coordinator's `verify_near_auth_fields`
/// expects for a given auth purpose, with a fresh `timestamp`. MUST stay byte-for-byte
/// identical to the coordinator's formats:
/// - `bearer`   → `auth:<seed>:<ts>` or `auth:<seed>:<ts>:<vault_id>`
/// - `register` → `register:<seed>:<ts>` (no vault in the signed message)
/// - `api-key`  → `api-key:<seed>:<ts>:<key_hash>` or `api-key:<seed>:<ts>:<key_hash>:<vault_id>`
///
/// An `api-key` signature registers a key for a wallet, so it names that key and the vault
/// the wallet is in: a signature seen in transit authorizes nothing else. No part holds a
/// `:` — a seed is `[a-zA-Z0-9._-]`, a key hash is hex, and a vault is an account id, which
/// the caller checks before it builds an `Op::Auth` — so the parts cannot run into each
/// other.
pub fn build_auth_message(
    purpose: &str,
    seed: &str,
    timestamp: u64,
    vault_id: Option<&str>,
    key_hash: Option<&str>,
) -> Result<String, String> {
    match (purpose, vault_id, key_hash) {
        ("bearer", None, None) => Ok(format!("auth:{seed}:{timestamp}")),
        ("bearer", Some(vid), None) => Ok(format!("auth:{seed}:{timestamp}:{vid}")),
        ("register", None, None) => Ok(format!("register:{seed}:{timestamp}")),
        ("api-key", vault, Some(key_hash)) => {
            if !is_key_hash(key_hash) {
                return Err("key_hash must be 64 lower-case hex characters (sha256 of the key)".to_string());
            }
            Ok(match vault {
                Some(vid) => format!("api-key:{seed}:{timestamp}:{key_hash}:{vid}"),
                None => format!("api-key:{seed}:{timestamp}:{key_hash}"),
            })
        }
        ("api-key", _, None) => Err("auth purpose 'api-key' needs key_hash: the signature names the key it registers".to_string()),
        ("bearer" | "register", _, Some(_)) => Err(format!("auth purpose '{purpose}' does not carry key_hash")),
        ("register", Some(_), _) => Err("auth purpose 'register' does not carry vault_id in the signed message".to_string()),
        (other, _, _) => Err(format!("unknown auth purpose '{other}'")),
    }
}

/// The sha256 of an API key as every signed message and stored row writes it: 64 lower-case
/// hex characters.
pub fn is_key_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What an `api-key:<seed>:<ts>:<key_hash>[:<vault_id>]` message says, after checking that
/// it is of that form and names `expected_seed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyMessage {
    pub timestamp: u64,
    pub key_hash: String,
    pub vault_id: Option<String>,
}

/// Read an `api-key` signed message. Refused when it is of any other form, the old
/// `api-key:<seed>:<ts>` included.
pub fn parse_api_key_message(message: &str, expected_seed: &str) -> Result<ApiKeyMessage, String> {
    const FORM: &str = "message must be 'api-key:<seed>:<timestamp>:<key_hash>[:<vault_id>]'";
    let parts: Vec<&str> = message.split(':').collect();
    let (seed, timestamp, key_hash, vault_id) = match parts.as_slice() {
        ["api-key", seed, timestamp, key_hash] => (*seed, *timestamp, *key_hash, None),
        ["api-key", seed, timestamp, key_hash, vault] if !vault.is_empty() => {
            (*seed, *timestamp, *key_hash, Some(vault.to_string()))
        }
        _ => return Err(FORM.to_string()),
    };
    if seed != expected_seed {
        return Err("seed in message does not match seed field".to_string());
    }
    let timestamp: u64 = timestamp.parse().map_err(|_| "Invalid timestamp in message".to_string())?;
    if !is_key_hash(key_hash) {
        return Err(FORM.to_string());
    }
    Ok(ApiKeyMessage { timestamp, key_hash: key_hash.to_string(), vault_id })
}

// ---------------------------------------------------------------------------
// Confidential-intents JWT auth challenge (NEP-413, recipient = intents.near)
// ---------------------------------------------------------------------------
//
// Minting a per-account confidential JWT requires a NEP-413 signature over a
// structured auth challenge whose `intents` array is EMPTY — so it is provably
// non-fund-moving (`intents.near` executes nothing) yet is bound to that contract
// as the NEP-413 recipient. This is why it MUST NOT go through `sign_message` (it
// would need `intents.near` in the recipient allowlist, opening a fund-moving
// recipient) — instead the keystore BUILDS this exact challenge itself via the
// `jwt` auth purpose. The builders live here so the keystore and the coordinator's
// verifier produce byte-identical output.

/// Magic prefix of the 32-byte versioned confidential-auth nonce.
pub const AUTH_NONCE_MAGIC: [u8; 4] = [0x56, 0x28, 0xF6, 0xC6];

/// `external_app_data.configs[].expires_in` used by the live confidential auth flow:
/// 36500 days (~100 years) in seconds.
pub const AUTH_CONFIG_EXPIRES_IN_SECS: u64 = 36500 * 86400;

/// Build the 32-byte versioned + salted confidential-auth nonce.
///
/// ```text
/// [0..4)   magic       0x56 28 F6 C6
/// [4..5)   reserved    0x00  (left zero — salt is 4 bytes at [5..9))
/// [5..9)   salt        from intents.near.current_salt()
/// [9..17)  deadline_ns u64 little-endian
/// [17..25) issued_ns   u64 little-endian
/// [25..32) random      7 bytes
/// ```
pub fn build_jwt_versioned_nonce(
    salt: [u8; 4],
    deadline_ns: u64,
    issued_ns: u64,
    random: [u8; 7],
) -> [u8; 32] {
    let mut nc = [0u8; 32];
    nc[0..4].copy_from_slice(&AUTH_NONCE_MAGIC);
    // nc[4] reserved = 0x00 (left zero).
    nc[5..9].copy_from_slice(&salt);
    nc[9..17].copy_from_slice(&deadline_ns.to_le_bytes());
    nc[17..25].copy_from_slice(&issued_ns.to_le_bytes());
    nc[25..32].copy_from_slice(&random);
    nc
}

/// Build the NEP-413 confidential-auth challenge message. Field order is
/// load-bearing — the message is signed and sent verbatim — so it is emitted from
/// a struct (serde preserves declaration order), producing the compact, space-free
/// form the live `/v0/auth/authenticate` flow expects. `deadline_iso` is the
/// caller-formatted `YYYY-MM-DDTHH:MM:SS.000Z` deadline; the `intents` array is
/// always empty (the domain-separation invariant: this challenge moves no funds).
pub fn build_jwt_auth_message(deadline_iso: &str, signer_id: &str) -> String {
    #[derive(Serialize)]
    struct AuthConfig {
        #[serde(rename = "type")]
        kind: &'static str,
        expires_in: u64,
    }
    #[derive(Serialize)]
    struct ExternalAppData {
        configs: Vec<AuthConfig>,
    }
    #[derive(Serialize)]
    struct AuthMessage<'a> {
        deadline: &'a str,
        intents: Vec<serde_json::Value>,
        signer_id: &'a str,
        external_app_data: ExternalAppData,
    }

    let msg = AuthMessage {
        deadline: deadline_iso,
        intents: Vec::new(),
        signer_id,
        external_app_data: ExternalAppData {
            configs: vec![AuthConfig {
                kind: "auth",
                expires_in: AUTH_CONFIG_EXPIRES_IN_SECS,
            }],
        },
    };
    serde_json::to_string(&msg).expect("auth message serialization is infallible")
}

/// How the keystore is permitted to produce the artifact it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindMode {
    /// Keystore constructs the artifact FROM the op fields → artifact == approved op.
    Built,
    /// Op carries a payload/message hash; keystore signs supplied bytes iff sha256==hash.
    HashPinned,
    /// Artifact cannot exist at approval time; keystore checks capability + policy +
    /// multisig on op fields, then signs the supplied artifact, trusting the generator.
    Trusted,
    /// No artifact at all: the op is what a locked policy's approvers vote on, and
    /// the keystore's `sign-policy` — never `wallet/sign` — acts on the votes.
    PolicyUpdate,
}

/// The bind mode for an op. Total function over all kinds.
pub fn bind_mode(op: &Op) -> BindMode {
    match op {
        Op::Transfer { .. }
        | Op::Call { .. }
        | Op::Delete { .. }
        | Op::Withdraw { .. }
        | Op::IntentsTransfer { .. }
        | Op::IntentsStorageDeposit { .. }
        | Op::ExecutionDeposit { .. } => BindMode::Built,
        Op::Raw { .. } | Op::SignMessage { .. } => BindMode::HashPinned,
        Op::Swap { .. }
        | Op::Confidential { .. }
        | Op::CrossChainWithdraw { .. }
        | Op::LimitOrder { .. }
        | Op::PaymentCheck { .. } => BindMode::Trusted,
        // Auth is constructed-from-op (fresh-ts auth string), like the Built kinds.
        Op::Auth { .. } => BindMode::Built,
        Op::PolicyUpdate { .. } => BindMode::PolicyUpdate,
    }
}

/// Deterministic canonical JSON for an op: serde-serialize, then recursively sort
/// every object's keys, then compact-encode. All amounts are already strings, so no
/// numeric renormalization can occur; the recursive sort defends against any nesting
/// and against `serde_json` builds compiled with the `preserve_order` feature.
pub fn canonical_json(op: &Op) -> String {
    let value = serde_json::to_value(op).expect("Op serialization is infallible");
    let canonical = canonicalize_value(&value);
    serde_json::to_string(&canonical).expect("Value serialization is infallible")
}

// ---------------------------------------------------------------------------
// A wallet signs with its own authority, always. EVM sub-keys
// (`subkey:{id}:evm:{sub_path}` in the keystore) are separate ADDRESSES of the
// same wallet, not separate principals: the policy below is evaluated for the
// wallet, and no op field and no decision here depends on a sub-key path. A
// connector-scoped PRINCIPAL — a signature that moves message, signature and
// the balance the funds leave from to an address of the connector's own —
// would be a different feature and is not this one.

/// `sha256(canonical_json(op))` as lowercase hex.
pub fn request_hash(op: &Op) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical_json(op).as_bytes());
    hex::encode(hasher.finalize())
}

fn canonicalize_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            // BTreeMap-backed insertion gives sorted keys even under `preserve_order`.
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                sorted.insert(key.clone(), canonicalize_value(&map[key]));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_value).collect())
        }
        other => other.clone(),
    }
}

impl Op {
    /// The policy `transaction_types` strings this op is allowed to match against.
    /// Multiple aliases preserve compatibility with policies authored against the
    /// legacy coordinator action names (`intents_withdraw`, `intents_swap`).
    pub fn type_aliases(&self) -> &'static [&'static str] {
        match self {
            Op::Transfer { .. } => &["transfer"],
            Op::Call { .. } => &["call"],
            Op::Delete { .. } => &["delete"],
            Op::Withdraw { .. } => &["withdraw", "intents_withdraw"],
            // Internal intents transfer gets its OWN type (NOT folded into `transfer`, which
            // is native NEAR, nor `withdraw`): a policy must explicitly list `intents_transfer`
            // to permit it. Gated by the `to` whitelist + per-token amount limit like withdraw.
            Op::IntentsTransfer { .. } => &["intents_transfer"],
            // Its OWN type, like intents_transfer: it spends the intents balance, which a
            // `call` (or the legacy `storage_deposit`) never permitted, so a policy lists it
            // to permit it.
            Op::IntentsStorageDeposit { .. } => &["intents_storage_deposit"],
            // Its own type, and `call`: a list naming either permits it; a list with
            // neither refuses it.
            Op::ExecutionDeposit { .. } => &["execution_deposit", "call"],
            // Cross-chain is the riskiest exit (irreversible, leaves NEAR via a bridge),
            // so it is gated by its OWN type — NOT folded into `withdraw`/`intents_withdraw`.
            // A policy must explicitly list `cross_chain_withdraw` to permit it (default-DENY
            // / opt-in); allowing same-chain withdraw does NOT allow cross-chain.
            Op::CrossChainWithdraw { .. } => &["cross_chain_withdraw"],
            // Its own type, like cross_chain_withdraw: permitting swaps, or even
            // permitting cross-chain exits, does not permit resting an order that
            // pays out unattended.
            Op::LimitOrder { .. } => &["limit_order"],
            Op::PaymentCheck { .. } => &["payment_check"],
            Op::Swap { .. } => &["swap", "intents_swap"],
            Op::Confidential { .. } => &["confidential"],
            Op::Raw { .. } => &["raw"],
            Op::SignMessage { .. } => &["sign_message"],
            Op::Auth { .. } => &["auth"],
            Op::PolicyUpdate { .. } => &["policy_update"],
        }
    }

    /// Primary type string (for error messages and the multisig trigger).
    pub fn primary_type(&self) -> &'static str {
        self.type_aliases()[0]
    }

    /// Token this op moves, for per-token limit/allowed_tokens lookups. Native NEAR
    /// transfers and function calls are denominated in `"native"` (matches the
    /// deployed policy schema, where `per_transaction` is keyed by `"native"`).
    pub fn token(&self) -> &str {
        match self {
            Op::Transfer { .. } | Op::Call { .. } | Op::Delete { .. } => "native",
            // A withdrawal leaves the intents balance, where NEAR is wNEAR: delivered as
            // native NEAR or not, it spends `nep141:wrap.near`.
            Op::Withdraw { token, .. } => as_intents_token(token),
            Op::IntentsTransfer { token, .. }
            | Op::Confidential { token, .. }
            | Op::CrossChainWithdraw { token, .. }
            | Op::LimitOrder { token, .. }
            | Op::PaymentCheck { token, .. }
            | Op::ExecutionDeposit { token, .. } => token,
            // The wNEAR that leaves the wallet's intents balance.
            Op::IntentsStorageDeposit { .. } => INTENTS_WNEAR_TOKEN,
            Op::Swap { token_in, .. } => token_in,
            Op::Raw { .. } | Op::SignMessage { .. } | Op::Auth { .. } | Op::PolicyUpdate { .. } => {
                "native"
            }
        }
    }

    /// The fund-moving amount in raw units, if this op moves a measurable amount.
    /// `None` for ops that carry no amount (delete, raw, sign_message).
    pub fn amount(&self) -> Option<&str> {
        match self {
            Op::Transfer { amount, .. }
            | Op::Withdraw { amount, .. }
            | Op::IntentsTransfer { amount, .. }
            | Op::IntentsStorageDeposit { amount, .. }
            | Op::Confidential { amount, .. }
            | Op::CrossChainWithdraw { amount, .. }
            | Op::LimitOrder { amount, .. }
            | Op::PaymentCheck { amount, .. }
            | Op::ExecutionDeposit { amount, .. } => Some(amount),
            Op::Call { deposit, .. } => Some(deposit),
            Op::Swap { amount_in, .. } => Some(amount_in),
            Op::Delete { .. }
            | Op::Raw { .. }
            | Op::SignMessage { .. }
            | Op::Auth { .. }
            | Op::PolicyUpdate { .. } => None,
        }
    }

    /// Whether `approval.auto_up_to` can let this op run without the approvers:
    /// the kinds the keystore builds itself, whose amount is the whole of what
    /// leaves and is charged to the spend windows the rule reads — a native
    /// transfer, a withdrawal, an intents transfer.
    ///
    /// Every other kind waits whatever the window says. A `call`'s amount is the
    /// attached deposit (an `ft_transfer` of any size attaches one yoctoNEAR); a
    /// `delete` moves the whole balance and carries no amount; a storage deposit
    /// is not a payment. The Trusted kinds (swap, confidential, cross-chain
    /// withdrawal, limit order, payment check) are signed from an artifact the
    /// coordinator supplies, and a payment check is charged to no window at
    /// all, so no total bounds it.
    pub fn runs_inside_auto_window(&self) -> bool {
        match self {
            Op::Transfer { .. } | Op::Withdraw { .. } | Op::IntentsTransfer { .. } => true,
            Op::Call { .. }
            | Op::Delete { .. }
            | Op::IntentsStorageDeposit { .. }
            | Op::ExecutionDeposit { .. }
            | Op::Swap { .. }
            | Op::Confidential { .. }
            | Op::CrossChainWithdraw { .. }
            | Op::LimitOrder { .. }
            | Op::PaymentCheck { .. }
            | Op::Raw { .. }
            | Op::SignMessage { .. }
            | Op::Auth { .. }
            | Op::PolicyUpdate { .. } => false,
        }
    }

    /// Whether `addresses.unlisted: "ask"` may put this op in front of the
    /// approvers when its destination is off the whitelist: only a payment,
    /// where the destination is who receives the amount the approver reads — a
    /// native transfer, a withdrawal, an intents transfer, a cross-chain
    /// withdrawal.
    ///
    /// Everything else off the list is refused, asking or not. A `call` moves
    /// what its arguments say, not what its `to` says; a `delete` hands over the
    /// whole balance; a limit order pays out later with no further signature. A
    /// holder of the wallet's key must not be able to put those in front of the
    /// owner as a question.
    pub fn may_ask_about_destination(&self) -> bool {
        matches!(
            self,
            Op::Transfer { .. } | Op::Withdraw { .. } | Op::IntentsTransfer { .. } | Op::CrossChainWithdraw { .. }
        )
    }

    /// Whether a payment of this kind to an exempt address leaves the general
    /// caps ([`RecipientRule`]): a payment on NEAR, where the address is the
    /// account that receives it. Not a withdrawal to another chain: an address
    /// names no chain, and the same string elsewhere is another holder.
    fn is_exempt_kind(&self) -> bool {
        matches!(self, Op::Transfer { .. } | Op::Withdraw { .. } | Op::IntentsTransfer { .. })
    }

    /// Destination address subject to the whitelist/blacklist, if any.
    pub fn destination(&self) -> Option<&str> {
        match self {
            Op::Transfer { to, .. }
            | Op::Withdraw { to, .. }
            | Op::IntentsTransfer { to, .. }
            | Op::CrossChainWithdraw { to, .. }
            | Op::LimitOrder { to, .. } => Some(to),
            Op::Call { to, .. } => Some(to),
            // Where the NEAR goes, as `/storage-deposit`'s `Op::Call.to`.
            Op::IntentsStorageDeposit { contract_id, .. } => Some(contract_id),
            Op::ExecutionDeposit { contract_id, .. } => Some(contract_id),
            Op::Delete { beneficiary, .. } => Some(beneficiary),
            Op::Confidential { to, .. } => to.as_deref(),
            // PaymentCheck carries NO destination on purpose — the ephemeral escrow would
            // defeat a `to` whitelist, so it is gated by the `payment_check` capability +
            // amount limit instead (see the kind's doc).
            Op::Swap { .. }
            | Op::Raw { .. }
            | Op::SignMessage { .. }
            | Op::Auth { .. }
            | Op::PaymentCheck { .. }
            | Op::PolicyUpdate { .. } => None,
        }
    }

    /// Whether this op participates in the generic approval-threshold trigger: every
    /// fund-moving kind — Built (transfer/call/delete/withdraw/intents_transfer/
    /// intents_storage_deposit) AND the
    /// Trusted kinds swap/confidential/cross_chain_withdraw/limit_order/payment_check. For
    /// Built/HashPinned the approver signature binds to exactly what executes (constructed
    /// from the op / pinned by hash). For Trusted the approval is OWNER CONTROL: it gates
    /// WHETHER the op runs and binds its policy-checked token+amount; the coordinator
    /// supplies the off-chain artifact (e.g. the 1Click deposit address, a check's ephemeral
    /// account) at execution and that destination is coordinator-trusted — a documented
    /// tradeoff (we do not defend against a compromised coordinator, the access path).
    /// `raw`/`sign_message`/`auth` are non-fund or domain-separated and governed by their
    /// own capability rules. `policy_update` is what a locked policy's approvers vote on
    /// and is never evaluated here: the lock is its own check in `sign-policy`.
    fn triggers_generic_approval(&self) -> bool {
        matches!(
            self,
            Op::Transfer { .. }
                | Op::Call { .. }
                | Op::Delete { .. }
                | Op::Withdraw { .. }
                | Op::IntentsTransfer { .. }
                | Op::IntentsStorageDeposit { .. }
                | Op::Swap { .. }
                | Op::Confidential { .. }
                | Op::CrossChainWithdraw { .. }
                | Op::LimitOrder { .. }
                | Op::PaymentCheck { .. }
                | Op::ExecutionDeposit { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// Policy schema (deserializes the deployed on-chain shape)
// ---------------------------------------------------------------------------

/// Wallet policy. Deserializes the schema actually produced by the dashboard /
/// coordinator. Unknown top-level fields (`version`, `admin_quorum`,
/// `webhook_url`, `authorized_key_hashes`) are ignored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub frozen: bool,
    #[serde(default)]
    pub rules: Option<Rules>,
    #[serde(default)]
    pub approval: Option<Approval>,
    #[serde(default)]
    pub capabilities: Option<Capabilities>,
    /// Owner's event-delivery URL. Not a secret — the keystore surfaces ONLY this field
    /// to the coordinator (via check-policy) so it can deliver webhooks; the rest of the
    /// decrypted policy never leaves the keystore.
    #[serde(default)]
    pub webhook_url: Option<String>,
}


#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Rules {
    #[serde(default)]
    pub transaction_types: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_tokens: Option<Vec<String>>,
    /// Deployed schema names this `addresses`; the plan names it `whitelist`. Same shape.
    #[serde(default, alias = "whitelist")]
    pub addresses: Option<Addresses>,
    #[serde(default)]
    pub limits: Option<Limits>,
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    #[serde(default)]
    pub time_restrictions: Option<TimeRestrictions>,
    /// Addresses a payment to which is outside the general caps ([`RecipientRule`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Vec<RecipientRule>>,
    /// Caps on [`Op::ExecutionDeposit`], apart from `limits`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_deposits: Option<ExecutionDepositLimits>,
}

/// What the wallet may send to its own payment keys: per token, in the token's
/// smallest unit, `*` for any token not named. Absent, or a token not named and no
/// `*`: no cap. Counted under [`execution_deposit_usage_key`], so `limits` never
/// sees a deposit and these caps see nothing else.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecutionDepositLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_transaction: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly: Option<BTreeMap<String, String>>,
}

/// The key an execution deposit of `token` is counted under in the spend
/// windows: apart from every key `limits` reads.
pub fn execution_deposit_usage_key(token: &str) -> String {
    format!("execution_deposit:{token}")
}

/// An address a payment to which is outside the general caps.
///
/// A payment on NEAR to an exempt address (a transfer, a withdrawal, an
/// intents transfer: [`Op::is_exempt_kind`]) is not counted in `limits` and
/// not held to them, not held to the hourly count, and not put before the
/// approvers by the generic trigger. Everything else still applies: frozen,
/// the kinds, the tokens, the address filter, the hours, the capabilities.
/// A withdrawal to another chain is not exempt: an address string names no
/// chain, and the same string on another chain is another holder. Any other
/// kind aimed at the address — a call moves what its arguments say, not what
/// its `to` says — is judged and counted like a payment to any address.
///
/// A rule does not list an address: [`policy_is_storable`] refuses a rule for
/// an address the filter refuses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientRule {
    pub address: String,
    pub exempt: bool,
}

/// Which of an agent's two policies a request is about.
///
/// An agent with a wallet contract has two: its own (`agent`), over the
/// working account the enclave signs for alone, and the wallet contract's
/// (`wallet_contract`), over what the enclave co-signs from the contract. Each
/// is an entry of its own in the policy contract, under a key of its own, with
/// its own version, lock, freeze and spend counters; the owner stores both in
/// one transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOf {
    #[default]
    Agent,
    WalletContract,
}

impl PolicyOf {
    /// The word on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyOf::Agent => "agent",
            PolicyOf::WalletContract => "wallet_contract",
        }
    }
}

/// Whether a payment of `op` goes to an exempt address.
fn pays_exempt(rules: Option<&Rules>, op: &Op) -> bool {
    payment_recipient(op).is_some_and(|dest| exempt_keys(rules).contains(&dest))
}

/// The keys of the exempt addresses, each once however many entries name it.
fn exempt_keys(rules: Option<&Rules>) -> BTreeSet<String> {
    let recipients = rules.and_then(|r| r.recipients.as_ref());
    recipients.into_iter().flatten().filter(|r| r.exempt).map(|r| recipient_key(&r.address)).collect()
}

fn is_evm(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s.as_bytes()[2..].iter().all(u8::is_ascii_hexdigit)
}

/// The key an address is matched and counted under: an EVM address in lower
/// case (any case of it is the same twenty bytes), anything else exactly as
/// written ([`same_address`]).
pub fn recipient_key(address: &str) -> String {
    if is_evm(address) { address.to_ascii_lowercase() } else { address.to_string() }
}

/// The recipient a spend is counted under: the destination of a payment on
/// NEAR ([`Op::is_exempt_kind`]), the only kind an exempt address takes
/// outside the general caps. The coordinator records every spend with it; the
/// engine takes exempt payments off the totals by it.
pub fn payment_recipient(op: &Op) -> Option<String> {
    op.destination().filter(|d| !d.is_empty() && op.is_exempt_kind()).map(recipient_key)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Addresses {
    /// `"whitelist"`, `"blacklist"`, or `"none"`. Absent means `"whitelist"`.
    ///
    /// Any OTHER value refuses the operation, never reads as no filter: a
    /// typo — `allowlist` for `whitelist` — read that way would switch the
    /// address filter off while the policy still lists the addresses, and the
    /// owner's only symptom would be a payment that went through.
    ///
    /// `"none"` is how an owner asks for no filtering DELIBERATELY, which is
    /// why it is a value here and not the absence of one.
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub list: Vec<String>,
    /// What a whitelist does with a destination it does not list: `"refuse"`
    /// (and absent) refuses it, `"ask"` makes the operation wait for the
    /// approvers, who sign over the exact address (it is in the request hash).
    /// Any other value refuses the operation, like an unreadable `mode`.
    ///
    /// Read under `whitelist` only, and only for a payment
    /// ([`Op::may_ask_about_destination`]): a call, a delete, a limit order, a
    /// storage deposit or a confidential flow aimed off the list is refused
    /// whatever this says, and so are the accounts inside a
    /// `w_execute_extension` request.
    /// An asked address always waits — `approval.auto_up_to` and
    /// `approval.excluded_types` do not let it through — and without an
    /// approval threshold it is refused ([`policy_is_storable`] keeps such a
    /// policy from being stored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Limits {
    /// STATELESS — enforced by the keystore.
    #[serde(default)]
    pub per_transaction: Option<BTreeMap<String, String>>,
    /// STATEFUL — coordinator only.
    #[serde(default)]
    pub daily: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub hourly: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub monthly: Option<BTreeMap<String, String>>,
    /// STATEFUL — coordinator only. Alternative location for the hourly tx-count cap
    /// (the plan's §2.3 places it here; the deployed schema uses `rate_limit.max_per_hour`).
    #[serde(default)]
    pub hourly_tx_count: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RateLimit {
    /// STATEFUL — coordinator only.
    #[serde(default)]
    pub max_per_hour: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimeRestrictions {
    #[serde(default)]
    pub timezone: Option<String>,
    /// `[start_hour, end_hour]`, UTC. Wrap-around supported (e.g. `[22, 6]`).
    #[serde(default)]
    pub allowed_hours: Option<Vec<u32>>,
    /// Weekday 1=Mon .. 7=Sun.
    #[serde(default)]
    pub allowed_days: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Approval {
    #[serde(default)]
    pub threshold: Option<Threshold>,
    #[serde(default)]
    pub approvers: Option<Vec<Approver>>,
    /// The policy is changed only with these approvers' quorum: every later
    /// `store_wallet_policy` — including one that clears this flag — and every
    /// delete waits for `threshold` votes over [`Op::PolicyUpdate`]. The owner
    /// alone can set it (a tightening) and cannot clear it, and is none of the
    /// approvers ([`lock_excludes_controller`]). The contract's freeze is not a
    /// policy write: the owner sets it alone, and while the policy is locked
    /// only a write the quorum approved with [`Op::PolicyUpdate`]'s `unfreeze`
    /// lifts it. The policy's own
    /// `frozen` is a policy write and waits for the quorum like any. See
    /// [`lock_is_satisfiable`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    /// Op types exempt from the approval trigger (e.g. quote-driven flows that
    /// expire too fast to wait for multisig).
    #[serde(default)]
    pub excluded_types: Option<Vec<String>>,
    /// How much of a token may leave in a window without the approvers
    /// ([`AutoUpTo`]). Absent: every operation the trigger holds waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_up_to: Option<AutoUpTo>,
}

/// `approval.auto_up_to`: per window and token, the total (raw units) that may
/// leave without the approvers. An operation the generic trigger would hold
/// does not wait while, in every window that names its token, what the wallet
/// already spent there plus this amount stays at most the entry.
///
/// The windows and their counters are the limits' own (`rules.limits`): the
/// clock hour, the UTC day, the calendar month, counting everything the wallet
/// spent in the token — approved or not. So an amount above the entry waits by
/// itself, and so does the payment that would take the day's total over it.
///
/// It waits whenever the rule cannot be shown to hold: a token no window
/// names (there is no `*` — one number is different money in different
/// tokens), an entry that is not a whole number, counters that were not
/// supplied or could not be read. It never reads as "no threshold".
///
/// Applies only to a native transfer, a withdrawal and an intents transfer
/// ([`Op::runs_inside_auto_window`]); every other kind waits, and an address
/// the whitelist asks about is not lifted by it. The limits are
/// checked first and still hold: above a limit is a refusal, with or without
/// approvers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutoUpTo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly: Option<BTreeMap<String, String>>,
}

impl AutoUpTo {
    fn windows(&self) -> [(&'static str, Option<&BTreeMap<String, String>>); 3] {
        [("hourly", self.hourly.as_ref()), ("daily", self.daily.as_ref()), ("monthly", self.monthly.as_ref())]
    }
}

/// Either a bare number (plan §2.3 `"threshold": N`) or an object
/// (deployed schema `{"required": N}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Threshold {
    Number(i64),
    Object {
        #[serde(default)]
        required: Option<i64>,
    },
}

impl Threshold {
    /// Required number of approvals, defaulting to 2 when unspecified (matches the
    /// deployed default).
    pub fn required(&self) -> i64 {
        match self {
            Threshold::Number(n) => *n,
            Threshold::Object { required } => required.unwrap_or(2),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Approver {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    /// Optional pinned ed25519 pubkey (plan §2.3); the keystore otherwise verifies
    /// key ownership on-chain via RPC.
    #[serde(default)]
    pub pubkey: Option<String>,
}

/// The policy of a wallet whose owner has stated none: the default every
/// wallet starts under, written as a policy and judged by the same engine as a
/// stated one.
///
/// It opens what would otherwise default to DENY when no capability is named
/// (`raw_sign`, `confidential`, `payment_check`, `swap`,
/// `cross_chain_withdraw`, `limit_order`): those defaults exist so a STATED
/// policy cannot be walked around, and a wallet with no policy has no
/// whitelist and no type gate to walk around. So a fresh wallet may do
/// anything; the owner funds it and then states what it may not do.
///
/// What it leaves closed, by not naming it:
///
/// * `intents_call`. SECURITY — NEVER OPEN IT HERE. A wallet with no policy
///   may `call` any contract but the intents contract: a call there acts as
///   the wallet's intents account and can add a key that signs for it for
///   ever, past any policy or freeze set later. See the block at
///   [`INTENTS_CONTRACTS`].
/// * raw signing with the NEAR key. `raw_sign` is opened WITHOUT a `chains`
///   list on purpose, which opens every chain but near: a raw signature by
///   the NEAR key is any NEAR transaction, a call to the intents contract
///   included. Never add a list naming near here (`raw_sign_names_near`).
///
/// `sign_message`, `evm_sign` and `solana_sign` are not named either: their
/// engines read the STATED policy directly and treat an absent one as
/// unrestricted, so naming them here would be dead text that also answers
/// wrongly if it were ever reached (`chain_sign_decision` denies a raw
/// transaction unless `raw_tx` is explicitly true).
///
/// A change of this text changes what every wallet with no policy may do, in
/// both ways of custody. It ships with the enclave's image, like the engine.
pub const DEFAULT_POLICY_JSON: &str = r#"{
  "capabilities": {
    "raw_sign":             { "allowed": true },
    "confidential":         { "allowed": true },
    "payment_check":        { "allowed": true },
    "swap":                 { "allowed": true },
    "cross_chain_withdraw": { "allowed": true },
    "limit_order":          { "allowed": true }
  }
}"#;

impl Policy {
    /// [`DEFAULT_POLICY_JSON`] as the engine reads it.
    pub fn default_for_a_wallet_with_none() -> Policy {
        serde_json::from_str(DEFAULT_POLICY_JSON).expect("the default policy is a policy")
    }
}

/// Capabilities gating the non-Built primitives. Absent → per-capability defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub raw_sign: Option<Capability>,
    #[serde(default)]
    pub confidential: Option<Capability>,
    #[serde(default)]
    pub sign_message: Option<Capability>,
    /// Payment-check (claimable-link) capability. Default-DENY: a wallet must explicitly
    /// opt in, because a claimable link routes funds to an arbitrary holder (a `to`
    /// whitelist can't gate it). Honors `requires_approval`; pairs with a per-token amount
    /// limit.
    #[serde(default)]
    pub payment_check: Option<Capability>,
    /// Swap (1Click) capability. Default-DENY. Swap is Trusted (the coordinator supplies
    /// the quote/route/deposit-address artifact, unbound to the structured policy), so even
    /// single-sig it is full coordinator-trust of the input token's balance — opt-in only.
    /// Gating Swap ONLY via `transaction_types` left it ungated when that field was absent;
    /// this capability closes that (default-DENY regardless of transaction_types).
    #[serde(default)]
    pub swap: Option<Capability>,
    /// Cross-chain withdraw (1Click swap+bridge) capability. Default-DENY. The riskiest,
    /// irreversible exit AND Trusted — so, like `swap`, it must be default-DENY regardless of
    /// `transaction_types` (which is absent in a valid policy shape, where the type gate alone
    /// would fall through to Allow). Pairs with the `cross_chain_withdraw` transaction type +
    /// the `to` whitelist + amount limit.
    #[serde(default)]
    pub cross_chain_withdraw: Option<Capability>,
    /// Limit orders rested on 1Click. Default-DENY, like every capability that can move
    /// funds out: a policy that never mentions it does not permit it. Pairs with the
    /// `limit_order` transaction type, the `to` whitelist and the per-token amount limit —
    /// an order priced through the market executes at once, so it is gated as the exit it
    /// can be, not as the patient thing it is named after. See [`Op::LimitOrder`] for why
    /// the decision taken at creation is the only one that will be taken.
    #[serde(default)]
    pub limit_order: Option<Capability>,
    /// EVM signing (EIP-712 typed-data / EIP-191 personal_sign / raw tx).
    /// **Default-DENY under a policy** — like every other fund-moving capability,
    /// a policy must explicitly set `allowed: true` (a wallet with NO policy is
    /// unrestricted). See [`evm_sign_decision`] for the rationale and the
    /// fund-authority caveat. The `raw_tx` sub-flag on the inner [`Capability`]
    /// (default-OFF) additionally gates raw-transaction signing.
    #[serde(default)]
    pub evm_sign: Option<Capability>,
    /// Solana signing (raw message bytes / serialized transaction message).
    /// **Default-DENY under a policy** — same model as [`Capabilities::evm_sign`]:
    /// a policy must explicitly set `allowed: true` (a wallet with NO policy is
    /// unrestricted). See [`solana_sign_decision`]. The `raw_tx` sub-flag
    /// (default-OFF) additionally gates transaction signing; the base flag
    /// covers message signing only, and the keystore rejects a "message" whose
    /// bytes parse as a valid Solana transaction message so the sub-flag can't
    /// be bypassed through the message endpoint.
    #[serde(default)]
    pub solana_sign: Option<Capability>,
    /// A `call` to the NEAR Intents contract itself (`intents.near`), directly or as a
    /// `w_execute_extension` promise of the bound account. **Default-DENY, with or
    /// without a policy**: the contract takes the calling account as the owner, so such
    /// a call can add a key that signs for that account's intents balance forever, or
    /// move any of it past every limit. See the SECURITY block at [`INTENTS_CONTRACTS`].
    /// Needs `call` permitted as well.
    #[serde(default)]
    pub intents_call: Option<Capability>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capability {
    #[serde(default)]
    pub allowed: Option<bool>,
    #[serde(default)]
    pub requires_approval: Option<bool>,
    /// `raw_sign` only: restrict which chains may be raw-signed. `Some(list)` → the op's
    /// chain must be in the list; absent → every chain EXCEPT `near`, which is opened only
    /// by naming it (SECURITY: see [`raw_sign_names_near`]).
    #[serde(default)]
    pub chains: Option<Vec<String>>,
    /// `sign_message` only: the auth recipients this wallet may sign messages for. The
    /// recipient allowlist is enforced by the keystore (not this engine); the field
    /// lives here so it travels with the on-chain policy. Default-deny: absent/empty
    /// under a policy → no `sign_message` recipient is permitted.
    #[serde(default)]
    pub allowed_recipients: Option<Vec<String>>,
    /// `evm_sign` / `solana_sign` only: additionally permit signing **raw
    /// transactions** (arbitrary contract calls / native-value transfers).
    /// Default-OFF. For EVM this is a kill-switch for arbitrary raw tx only —
    /// it does NOT contain typed-data fund drains (EIP-3009
    /// `transferWithAuthorization` ≈ transfer and EIP-2612 `Permit` ≈ approve
    /// ride the base `evm_sign` capability). For Solana it gates
    /// `sign-transaction`; the message endpoint cannot smuggle a tx past it
    /// (the keystore rejects message bytes that parse as a tx message).
    #[serde(default)]
    pub raw_tx: Option<bool>,
}

// ---------------------------------------------------------------------------
// Usage (stateful state supplied by the coordinator)
// ---------------------------------------------------------------------------

/// Cumulative per-token spend + tx count, read from the coordinator DB: every token
/// the wallet was charged for in the window, whether or not the policy limits it.
/// All amounts are raw units.
///
/// NOTE: the engine is stateless — it compares against whatever `Usage` the caller
/// supplies. Cumulative (daily/hourly/monthly + tx-count) enforcement is therefore
/// best-effort under concurrency: simultaneous requests can read the same pre-spend
/// counter and all pass, so caps may be exceeded by an in-flight batch. The caller
/// owns serialization / safety-margins if it needs exact cumulative enforcement; the
/// stateless rules (per-tx, whitelist, time, capability, freeze, multisig trigger) are
/// always exact. See the agent-custody docs.
#[derive(Debug, Clone, Default)]
pub struct Usage {
    pub daily: BTreeMap<String, u128>,
    pub hourly: BTreeMap<String, u128>,
    pub monthly: BTreeMap<String, u128>,
    pub hourly_tx_count: i64,
    /// Counters the coordinator stored but this engine could not read, as
    /// `"<window>:<token>"` (`"daily:native"`).
    ///
    /// An absent counter and an unreadable one are not the same fact. Absent
    /// means nothing has been spent; unreadable means we do not know what has,
    /// and reading the second as the first is a cap that silently stops
    /// applying — the one direction a velocity rule must never fail in. Only
    /// the operations measured against such a counter are refused, so one bad
    /// row cannot wedge every token in the wallet.
    pub unreadable: BTreeSet<String>,
    /// The counters could not be read AT ALL — the coordinator's query failed,
    /// or what arrived is not a usage document.
    ///
    /// Distinct from an empty `Usage`, which says "this wallet has spent
    /// nothing today" and is a fact. This says we do not know, and it is the
    /// far likelier failure: a pool exhausted, a database restarting, a query
    /// timing out. Read as "nothing spent" it lifts every velocity cap in the
    /// wallet for the duration, silently, at exactly the moment the system is
    /// least healthy.
    pub all_unreadable: bool,
    /// The payments on NEAR to each recipient ([`payment_recipient`]), under
    /// [`recipient_key`]; every one of them is in the totals above as well.
    /// `None`: the document carried no breakdown, or one this engine cannot
    /// read — what went to an exempt address is unknown, so nothing is taken
    /// off the totals (stricter, never looser).
    pub by_recipient: Option<BTreeMap<String, WindowCounts>>,
}

/// One recipient's payments in each window, its hourly count, and the figures
/// that could not be read (`"<window>:<token>"`).
#[derive(Debug, Clone, Default)]
pub struct WindowCounts {
    pub daily: BTreeMap<String, u128>,
    pub hourly: BTreeMap<String, u128>,
    pub monthly: BTreeMap<String, u128>,
    pub hourly_tx_count: i64,
    pub unreadable: BTreeSet<String>,
}

impl Usage {
    /// Build `Usage` from the coordinator's existing `current_usage` JSON shape:
    /// `{ "daily": {tok: "amt"}, "hourly": {...}, "monthly": {...}, "hourly_tx_count": N }`.
    /// Unparseable amounts are treated as 0 (matches the legacy engine).
    pub fn from_current_usage(value: &serde_json::Value) -> Self {
        fn parse_map(
            window: &str,
            v: Option<&serde_json::Value>,
            unreadable: &mut BTreeSet<String>,
        ) -> BTreeMap<String, u128> {
            let mut out = BTreeMap::new();
            let Some(map) = v.and_then(|m| m.as_object()) else { return out };
            for (token, val) in map {
                match val.as_str().and_then(|s| s.parse::<u128>().ok()) {
                    Some(amt) => {
                        out.insert(token.clone(), amt);
                    }
                    // NOT zero. A stored figure we cannot read means the spend
                    // is unknown, and a cap compared against an unknown spend
                    // is no cap at all.
                    None => {
                        unreadable.insert(format!("{window}:{token}"));
                    }
                }
            }
            out
        }
        // A usage DOCUMENT names its windows. The coordinator's reader always
        // writes all three, so anything without at least one of them is not a
        // usage document at all — a `null` from a query that failed, a body
        // that did not parse, a shape from some other version.
        //
        // This is where a failed read is caught, rather than at each of the
        // fifteen callers that ask for one: `unwrap_or_default()` on the
        // coordinator's `Result<Value, _>` yields `Value::Null`, and every one
        // of those calls used to hand it on as "nothing has been spent".
        let is_document = ["daily", "hourly", "monthly"]
            .iter()
            .any(|k| value.get(k).is_some());
        if !is_document {
            return Usage { all_unreadable: true, ..Usage::default() };
        }

        // A recipient's entry has the totals' shape with every field there,
        // and one key has one entry; a breakdown that breaks either is unknown
        // as a whole.
        fn recipient_counts(v: &serde_json::Value) -> Option<WindowCounts> {
            let mut unreadable = BTreeSet::new();
            let mut window = |k: &str| v.get(k).filter(|m| m.is_object()).map(|m| parse_map(k, Some(m), &mut unreadable));
            let (daily, hourly, monthly) = (window("daily")?, window("hourly")?, window("monthly")?);
            let hourly_tx_count = v.get("hourly_tx_count")?.as_i64()?;
            Some(WindowCounts { daily, hourly, monthly, hourly_tx_count, unreadable })
        }
        let by_recipient = value.get("by_recipient").and_then(|v| v.as_object()).and_then(|map| {
            let mut out = BTreeMap::new();
            for (who, v) in map {
                if out.insert(recipient_key(who), recipient_counts(v)?).is_some() {
                    return None;
                }
            }
            Some(out)
        });
        let mut unreadable = BTreeSet::new();
        Usage {
            daily: parse_map("daily", value.get("daily"), &mut unreadable),
            hourly: parse_map("hourly", value.get("hourly"), &mut unreadable),
            monthly: parse_map("monthly", value.get("monthly"), &mut unreadable),
            hourly_tx_count: value
                .get("hourly_tx_count")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            unreadable,
            all_unreadable: false,
            by_recipient,
        }
    }

    /// The general counters with the payments to exempt addresses taken off:
    /// what the general caps and `auto_up_to` are measured against. A figure
    /// of an exempt address that cannot be read makes the general figure of
    /// that window and token unknown, not smaller.
    fn net_of_exempt(&self, rules: Option<&Rules>) -> Usage {
        let mut net = self.clone();
        // Unknown how much went to an exempt address: the totals stand, which
        // counts those payments against the caps — stricter, never looser.
        let Some(by_recipient) = &self.by_recipient else { return net };
        for paid in exempt_keys(rules).iter().filter_map(|key| by_recipient.get(key)) {
            net.unreadable.extend(paid.unreadable.iter().cloned());
            for (spent, total) in [(&paid.daily, &mut net.daily), (&paid.hourly, &mut net.hourly), (&paid.monthly, &mut net.monthly)] {
                for (token, amount) in spent {
                    if let Some(t) = total.get_mut(token) {
                        *t = t.saturating_sub(*amount);
                    }
                }
            }
            net.hourly_tx_count = net.hourly_tx_count.saturating_sub(paid.hourly_tx_count).max(0);
        }
        net
    }
}

// ---------------------------------------------------------------------------
// Decision + evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny { reason: String },
    RequiresApproval { threshold: i64 },
    Frozen,
}

/// Evaluate a policy against an op.
///
/// `usage = None` (keystore): only STATELESS clauses are enforced. `usage = Some`
/// (coordinator): full enforcement, including per-token velocity and tx-count.
/// `now_unix` is the current Unix time in seconds (used only by time_restrictions);
/// the function is otherwise pure for reproducible test vectors.
pub fn evaluate(policy: &Policy, op: &Op, usage: Option<&Usage>, now_unix: u64) -> Decision {
    // The wallet's own verdict, decided FIRST and on its own terms.
    let wallet = evaluate_section(
        policy.frozen,
        policy.rules.as_ref(),
        policy.capabilities.as_ref(),
        policy.approval.as_ref(),
        op,
        usage,
        now_unix,
    );

    wallet
}

/// The one op a frozen wallet may still sign: the confidential shard's session proof.
///
/// A freeze leaves resting orders resting, and cancelling is how the wallet gets its
/// money back out of them, so cancelling must keep working under a freeze. An order on
/// the confidential shard is cancelled under the wallet's per-account JWT, which lasts
/// fifteen minutes and is minted from this proof. The proof moves nothing: the keystore
/// builds its challenge with an empty `intents` array and it is not reachable by a
/// caller of the wallet API, and every fund-moving op a JWT could lead to still needs a
/// signature that the freeze refuses.
fn survives_a_freeze(op: &Op) -> bool {
    matches!(op, Op::Auth { purpose, .. } if purpose == "jwt")
}

/// Evaluate one rule set in isolation.
#[allow(clippy::too_many_arguments)]
fn evaluate_section(
    frozen: bool,
    rules: Option<&Rules>,
    capabilities: Option<&Capabilities>,
    approval: Option<&Approval>,
    op: &Op,
    usage: Option<&Usage>,
    now_unix: u64,
) -> Decision {
    // The general caps are measured against what left the wallet less the
    // payments to exempt addresses ([`RecipientRule`]).
    let net = usage.map(|u| u.net_of_exempt(rules));
    let usage = net.as_ref();

    // 0. A policy update is not something a wallet signs; its approvers vote on it
    //    and `sign-policy` checks the votes against the lock. Refused before any
    //    rule is read, so no rule — not `transaction_types`, not `excluded_types`
    //    — can let it through this path.
    if matches!(op, Op::PolicyUpdate { .. }) {
        return deny(
            "policy_update is not signed by wallet/sign: a locked policy is changed through \
             sign-policy with the approvers' votes"
                .to_string(),
        );
    }
    // 0a. Under a lock, no raw signature by the NEAR key: it is the key the
    //     contract's policy message is verified with, and 32 raw bytes are any
    //     hash. A locked policy never has this open (`lock_is_satisfiable`);
    //     refused here as well so a stored one cannot be stepped around.
    if approval.and_then(|a| a.locked).unwrap_or(false) {
        if let Op::Raw { chain, .. } = op {
            if chain.eq_ignore_ascii_case("near") {
                return deny(
                    "raw signing on near is refused while the policy is locked: a raw signature \
                     by the NEAR key could stand in for the policy signature the lock protects"
                        .to_string(),
                );
            }
        }
    }

    // 1. Frozen wallet — reject everything, identity proofs included, until it is
    //    unfrozen: the controller's intent is a hard stop. The one exception is what
    //    cancelling a resting confidential order runs on ([`survives_a_freeze`]).
    if frozen {
        return if survives_a_freeze(op) { Decision::Allow } else { Decision::Frozen };
    }

    // 2. Auth ops are non-fund identity proofs (raw ed25519 over a domain-separated
    //    `auth:`/`register:`/`api-key:` string — never a 32-byte tx hash). On a wallet
    //    that is NOT frozen they are always allowed: no transaction_types, capability,
    //    or multisig applies (they move no funds and carry no recipient/amount).
    if matches!(op, Op::Auth { .. }) {
        return Decision::Allow;
    }

    // 2a. A limit we cannot read is not a limit we can ignore.
    //
    // `lookup_limit` parses and falls back to `None` on failure, and `None`
    // means "no cap for this token" — so `{"daily":{"native":"0.2"}}`, the
    // shape an owner reaches for first, silently disarms the wallet instead of
    // capping it at 0.2 NEAR. Nothing on the write path rejects it either:
    // [`policy_is_storable`] does not read a limit string.
    //
    // Checked over the WHOLE `limits` and `execution_deposits` blocks rather than
    // at each lookup, so an entry for a token or a kind this call does not touch
    // is still caught — the owner hears about the typo before it matters, not on
    // the first call that happens to hit it.
    //
    // SCOPED to ops that carry an amount, the way the address-rule check below
    // is scoped to ops that carry a destination: a rule refuses the operations
    // it applies to, and no others. `sign_message` moves nothing and reads no
    // limit; freezing it over a typo in a token cap it never consults would be
    // a refusal the owner cannot connect to anything they did.
    if op.amount().is_some() {
        if let Some(decision) = unreadable_limit(rules) {
            return decision;
        }
    }

    // 2b. `w_execute_extension` (defuse-wallet's extension door) — DECODE, then
    //     evaluate the DECODED effects. The outer fields of such a call describe
    //     nothing: `to` is the agent's own wallet-contract account, the deposit
    //     is a required 1-yocto marker, and the real recipients and amounts are
    //     nested inside `args_base64`. So the rules below would otherwise meter
    //     the marker instead of the economic action. Triggered by the METHOD
    //     NAME (part of the signed canonical op — no caller layer can relabel
    //     it), for EVERY account, bound or not: a binding flag would be an
    //     off-switch for whoever supplies flags. Anything that cannot be
    //     decoded and stated is a terminal Deny — before the multisig trigger,
    //     because an approver reading the outer fields would approve blind.
    //     On a pass, the op continues through the standard gates below (the
    //     outer `to` still faces the whitelist, the type gate, the approval
    //     trigger); mode-specific FORM rules are not here — they live in the
    //     binding profiles' admission, this engine is mode-blind.
    if let Op::Call { method, args_base64, .. } = op {
        if method == "w_execute_extension" {
            if let Some(decision) = evaluate_extension_call(rules, args_base64, usage) {
                return decision;
            }
        }
    }

    // 3. transaction_types (STATELESS). Deployed policies may list the legacy
    //    deposit-family types (`intents_deposit`/`storage_deposit`/`cross_chain_deposit`),
    //    which all collapse to `call` (plan §2c) — normalize them on the POLICY side so
    //    old policies keep matching. We do NOT alias the op the other way (that would let
    //    a generic call satisfy a deposit-only policy → coordinator-mislabel hole).
    if let Some(allowed) = rules.and_then(|r| r.transaction_types.as_ref()) {
        // sign_message is a non-fund, capability-gated signature (like auth above): the
        // fund-tx allowlist does NOT apply. It is gated by capabilities.sign_message + the
        // keystore's allowed_recipients allowlist, not transaction_types.
        let ok = matches!(op, Op::SignMessage { .. })
            || op
                .type_aliases()
                .iter()
                .any(|alias| allowed.iter().any(|t| normalize_policy_type(t) == *alias));
        if !ok {
            return deny(format!(
                "Transaction type '{}' is not allowed by policy{}",
                op.primary_type(),
                door_type_note(op)
            ));
        }
    }

    // 4. allowed_tokens (STATELESS). `["*"]` means any.
    if let Some(allowed) = rules.and_then(|r| r.allowed_tokens.as_ref()) {
        // sign_message carries no fund token (op.token() == "native") — exempt it too,
        // same rationale as the transaction_types exemption above.
        let any = allowed.iter().any(|t| t == "*");
        if !any && !matches!(op, Op::SignMessage { .. }) && !allowed.iter().any(|t| t == op.token()) {
            return deny(format!(
                "Token '{}' is not allowed by policy{}",
                op.token(),
                door_token_note(op)
            ));
        }
    }

    // 5. address whitelist/blacklist (STATELESS). A destination the whitelist is
    //    told to ask about is not decided here: every rule below still applies to
    //    it, and what survives them waits for the approvers (step 9a).
    let mut asked_address: Option<&str> = None;
    if let (Some(addresses), Some(dest)) = (rules.and_then(|r| r.addresses.as_ref()), op.destination()) {
        if !dest.is_empty() {
            match address_mode(addresses) {
                Err(unreadable) => return unreadable,
                Ok(AddressMode::Whitelist) => {
                    let unlisted = match unlisted_rule(addresses) {
                        Ok(rule) => rule,
                        Err(unreadable) => return unreadable,
                    };
                    if !addresses.list.iter().any(|a| same_address(a, dest)) {
                        match unlisted {
                            Unlisted::Ask if op.may_ask_about_destination() => asked_address = Some(dest),
                            Unlisted::Refuse | Unlisted::Ask => {
                                return deny(format!(
                                    "Address '{}' is not in whitelist{}",
                                    dest,
                                    door_note(op)
                                ));
                            }
                        }
                    }
                }
                // No door note here, deliberately: an owner who blacklisted an
                // account NAMED it, so "is blacklisted" is already the sentence
                // they can act on. The note exists for the whitelist, where the
                // refused account is one they never wrote down.
                Ok(AddressMode::Blacklist) => {
                    if addresses.list.iter().any(|a| same_address(a, dest)) {
                        return deny(format!("Address '{}' is blacklisted", dest));
                    }
                }
                // `none` means what it says: the owner wrote an address block
                // and asked for no filtering from it. It is a DOCUMENTED value
                // of this field (see `Addresses::mode`) and the dashboard's own
                // default, so it gets a branch of its own rather than riding on
                // a fall-through.
                Ok(AddressMode::None) => {}
            }
        }
    }

    // Parse the op amount once (reject a non-integer amount where one is expected).
    let amount: Option<u128> = match op.amount() {
        Some(s) => match s.parse::<u128>() {
            Ok(v) => Some(v),
            Err(_) => return deny(format!("Invalid amount '{}': must be a valid integer", s)),
        },
        None => None,
    };

    // 5a. A payment on NEAR to an exempt address ([`RecipientRule`]) leaves
    //     the general caps, the hourly count and the generic trigger (6, 7, 10) out.
    let exempt = pays_exempt(rules, op);

    if exempt {
        // Outside the general caps: nothing of 6 and 7 applies.
    } else if let Some(limits) = rules.and_then(|r| r.limits.as_ref()) {
        let token = op.token();
        // An execution deposit is held to `rules.execution_deposits` (7a), not to
        // the token caps here; the hourly count below still counts it.
        let token_caps = !matches!(op, Op::ExecutionDeposit { .. });

        // 6a. A deletion carries no amount and hands the whole NEAR balance to its
        //     beneficiary, so no cap on NEAR can be applied to it: under one, it is refused.
        if matches!(op, Op::Delete { .. }) {
            let capped = [&limits.per_transaction, &limits.hourly, &limits.daily, &limits.monthly]
                .into_iter()
                .flatten()
                .any(|map| lookup_limit(map, "native").is_some());
            if capped {
                return deny(
                    "delete is refused while the policy limits NEAR: a deletion hands the whole \
                     balance to its beneficiary, which no limit can measure. Remove the NEAR \
                     limits to delete the account"
                        .to_string(),
                );
            }
        }

        // 6. per_transaction cap (STATELESS).
        if let (true, Some(amt), Some(per_tx)) = (token_caps, amount, limits.per_transaction.as_ref()) {
            if let Some(limit) = lookup_limit(per_tx, token) {
                if amt > limit {
                    return deny(format!(
                        "Per-transaction limit exceeded for {}: {} > {}",
                        token, amt, limit
                    ));
                }
            }
        }

        // 7. velocity caps (STATEFUL — only when usage is supplied).
        if let Some(usage) = usage {
            if let (true, Some(amt)) = (token_caps, amount) {
                for (window, key, configured, current) in [
                    ("Daily", "daily", limits.daily.as_ref(), &usage.daily),
                    ("Hourly", "hourly", limits.hourly.as_ref(), &usage.hourly),
                    ("Monthly", "monthly", limits.monthly.as_ref(), &usage.monthly),
                ] {
                    if let Some(map) = configured {
                        if let Some(limit) = lookup_limit(map, token) {
                            if let Some(d) = counter_unreadable(usage, key, token) {
                                return d;
                            }
                            let spent = current.get(token).copied().unwrap_or(0);
                            if spent.saturating_add(amt) > limit {
                                return deny(format!(
                                    "{} limit exceeded for {}: {} + {} > {}",
                                    window, token, spent, amt, limit
                                ));
                            }
                        }
                    }
                }
            }

            // hourly tx-count cap (STATEFUL). `limits.hourly_tx_count` (plan) or
            // `rate_limit.max_per_hour` (deployed schema) — whichever is stricter.
            let count_cap = [
                limits.hourly_tx_count,
                rules.and_then(|r| r.rate_limit.as_ref()).and_then(|rl| rl.max_per_hour),
            ]
            .into_iter()
            .flatten()
            .min();
            if let Some(max) = count_cap {
                // The count is a counter too, and an unknown one is not zero.
                if usage.all_unreadable {
                    return deny(
                        "this wallet's transaction count could not be read, so the hourly rate \
                         limit cannot be applied. Nothing is signed while a rule cannot be \
                         applied — this is our stored figure rather than anything in the policy, \
                         so it needs an operator, not a re-save"
                            .to_string(),
                    );
                }
                if usage.hourly_tx_count >= max {
                    return deny(format!(
                        "Rate limit exceeded: {} this hour (max: {}). Every request that reached the \
                         chain counts, whether or not it moved anything; one moving both NEAR \
                         and a token counts twice. A request refused before it was sent — by \
                         this policy, or by a pre-flight check — costs nothing",
                        usage.hourly_tx_count, max
                    ));
                }
            }
        }
    } else if let Some(usage) = usage {
        // No `limits` block but a standalone `rate_limit` may still apply (STATEFUL).
        if let Some(max) = rules.and_then(|r| r.rate_limit.as_ref()).and_then(|rl| rl.max_per_hour) {
            if usage.all_unreadable {
                return deny(
                    "this wallet's transaction count could not be read, so the hourly rate limit \
                     cannot be applied. Nothing is signed while a rule cannot be applied — this \
                     is our stored figure rather than anything in the policy, so it needs an \
                     operator, not a re-save"
                        .to_string(),
                );
            }
            if usage.hourly_tx_count >= max {
                return deny(format!(
                    "Rate limit exceeded: {} this hour (max: {}). Every request that reached the \
                         chain counts, whether or not it moved anything; one moving both NEAR \
                         and a token counts twice. A request refused before it was sent — by \
                         this policy, or by a pre-flight check — costs nothing",
                    usage.hourly_tx_count, max
                ));
            }
        }
    }

    // 7a. An execution deposit against its own caps and its own counters.
    if let (Op::ExecutionDeposit { token, .. }, Some(caps), Some(amt)) =
        (op, rules.and_then(|r| r.execution_deposits.as_ref()), amount)
    {
        if let Some(decision) = execution_deposit_caps(caps, token, amt, usage) {
            return decision;
        }
    }

    // 8. time restrictions (STATELESS — uses `now_unix`).
    if let Some(tr) = rules.and_then(|r| r.time_restrictions.as_ref()) {
        if let Some(decision) = check_time_restrictions(tr, now_unix) {
            return decision;
        }
    }

    // 8a. Under a cap on execution deposits, a call that may pay into OutLayer is
    //     refused, a direct `ft_withdraw` from intents included: the cap is kept by
    //     the one route it counts. An `execute_intents` carries its own withdrawals
    //     and is not read here: an open `intents_call` hands over the intents
    //     balance whatever this cap says. Without the cap such a call is judged
    //     like any other.
    if let (Some(_), Op::Call { to, method, args_base64, .. }) =
        (rules.and_then(|r| r.execution_deposits.as_ref()), op)
    {
        if is_execution_deposit_call(to, method, args_base64) {
            return deny(EXECUTION_DEPOSIT_CALL_REFUSED.to_string());
        }
    }

    // 9. capabilities (STATELESS) — gate the non-Built primitives and decide whether
    // they need approval, independent of the generic threshold.
    if let Some(decision) = check_capabilities(capabilities, approval, op) {
        return decision;
    }

    // 9a. An address the whitelist asks about (step 5) waits for the approvers,
    //     whatever the op's type and amount: `excluded_types` and `auto_up_to`
    //     describe payments to addresses the owner already listed.
    if let Some(dest) = asked_address {
        return match approval.and_then(|a| a.threshold.as_ref()) {
            Some(threshold) => Decision::RequiresApproval { threshold: threshold.required() },
            None => deny(format!(
                "Address '{dest}' is not in whitelist, and the policy asks its approvers about a \
                 new address but has no approval threshold{}",
                door_note(op)
            )),
        };
    }

    // 10. generic multisig trigger (STATELESS) for fund-moving kinds. An
    //     exempt payment is outside it.
    if op.triggers_generic_approval() && !exempt {
        if let Some(approval) = approval {
            let excluded = approval
                .excluded_types
                .as_ref()
                .map(|ex| {
                    op.type_aliases()
                        .iter()
                        .any(|alias| ex.iter().any(|t| t == alias))
                })
                .unwrap_or(false);
            if !excluded && !runs_without_approvers(approval, op, amount, usage) {
                if let Some(threshold) = approval.threshold.as_ref() {
                    return Decision::RequiresApproval {
                        threshold: threshold.required(),
                    };
                }
            }
        }
    }

    Decision::Allow
}

fn deny(reason: String) -> Decision {
    Decision::Deny { reason }
}

/// Core evaluation of a `w_execute_extension` call: decode the nested request
/// and hold its DECODED effects against the owner's rules. `Some(decision)`
/// is terminal; `None` means every effect passed and the op continues through
/// the standard pipeline.
///
/// Mode-blind on purpose (see the guard test in `binding.rs`): everything
/// here is a rule ANY mode must enforce — account-control ops, unstatable
/// calls, the owner's address/token/limit rules over what actually moves.
/// Mode-specific FORM rules (standalone/1-yocto/refund_to) are the binding
/// profiles' admission, not this engine.
fn evaluate_extension_call(
    rules: Option<&Rules>,
    args_base64: &str,
    usage: Option<&Usage>,
) -> Option<Decision> {
    use crate::wallet_request_decode::{decode, effects, TokenAmount};
    use base64::Engine;

    let raw = match base64::engine::general_purpose::STANDARD.decode(args_base64) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Some(deny(format!(
                "w_execute_extension args are not valid base64: {e}"
            )))
        }
    };
    let envelope = match decode(&raw) {
        Ok(v) => v,
        Err(e) => return Some(deny(e.to_string())),
    };
    let fx = match effects(&envelope, raw.len()) {
        Ok(v) => v,
        Err(e) => return Some(deny(e.to_string())),
    };

    // R4: internal operations are account CONTROL (AddExtension grants a
    // stranger the whole lane) — hard deny, no capability can opt in.
    if fx.has_internal {
        return Some(deny(format!(
            "w_execute_extension carries internal account-control operations ({}) — \
             this lane only spends, it never rewires the account",
            fx.internal_ops.join(", ")
        )));
    }

    // Fail closed on anything whose effects cannot be stated: a call no rule
    // could read could move value no rule counted.
    if let Some(u) = fx.unknown_fund_moving.first() {
        return Some(deny(format!(
            "promise {}: cannot state the effects of {}.{} ({})",
            u.promise_index, u.contract, u.method, u.reason
        )));
    }

    // Address rules over every account the request touches: immediate
    // receivers, refund destinations (they get failed deposits), the LOGICAL
    // recipients of token moves (R3: permitting token.near says nothing about
    // bob.near), and storage-registration beneficiaries.
    if let Some(addresses) = rules.and_then(|r| r.addresses.as_ref()) {
        // Same rule as the scalar path, and it has to be the same: the door
        // route reaches this with the SAME policy document, so a mode the two
        // read differently would leave one request's destinations filtered and
        // another's not, for reasons nobody could see.
        // Read ONCE, before any destination is judged. While the unknown case
        // was collapsed into the closure below, an unreadable mode refused
        // every destination in turn and reported the DESTINATION as the
        // problem — sending an owner to audit a payee list that was correct,
        // over a misspelt word two lines above it. The word is what they can
        // act on, and only this path could name it.
        let mode = match address_mode(addresses) {
            Ok(mode) => mode,
            Err(unreadable) => return Some(unreadable),
        };
        let allowed = |dest: &str| -> bool {
            match mode {
                AddressMode::Whitelist => addresses.list.iter().any(|a| same_address(a, dest)),
                AddressMode::Blacklist => !addresses.list.iter().any(|a| same_address(a, dest)),
                AddressMode::None => true,
            }
        };
        let mut touched: Vec<(usize, &str, &str)> = Vec::new();
        for (i, r) in fx.receivers.iter().enumerate() {
            touched.push((i, "receiver", r));
        }
        for (promise_index, r) in &fx.refund_tos {
            touched.push((*promise_index, "refund_to", r));
        }
        for m in &fx.token_moves {
            touched.push((m.promise_index, "token recipient", &m.recipient));
        }

        for s in &fx.storage_registrations {
            if let Some(account) = &s.account {
                touched.push((s.promise_index, "storage beneficiary", account));
            }
        }
        for (promise_index, role, dest) in touched {
            if !allowed(dest) {
                return Some(deny(format!(
                    "promise {promise_index}: {role} '{dest}' is not permitted by the address rules"
                )));
            }
        }
    }

    // Token allowlist: a moved token is a token, whatever the outer op said.
    if let Some(allowed) = rules.and_then(|r| r.allowed_tokens.as_ref()) {
        if !allowed.iter().any(|t| t == "*") {
            for m in &fx.token_moves {
                if !allowed.iter().any(|t| t == &m.token) {
                    return Some(deny(format!(
                        "promise {}: token '{}' is not allowed by policy",
                        m.promise_index, m.token
                    )));
                }
            }
        }
    }

    // Per-token fungible totals across the WHOLE request (R2 aggregate:
    // splitting a payment must not split the rule that meters it).
    let mut token_totals: std::collections::BTreeMap<&str, u128> = std::collections::BTreeMap::new();
    for m in &fx.token_moves {
        if let TokenAmount::Fungible(amount) = m.amount {
            let entry = token_totals.entry(m.token.as_str()).or_insert(0);
            *entry = entry.saturating_add(amount);
        }
    }

    if let Some(limits) = rules.and_then(|r| r.limits.as_ref()) {
        // Per-transaction caps: native first, then each moved token in its
        // own units.
        if let Some(per_tx) = limits.per_transaction.as_ref() {
            if let Some(limit) = lookup_limit(per_tx, "native") {
                if fx.native_total > limit {
                    return Some(deny(format!(
                        "Per-transaction limit exceeded for native: {} > {} (decoded total)",
                        fx.native_total, limit
                    )));
                }
            }
            for (token, total) in &token_totals {
                if let Some(limit) = lookup_limit(per_tx, token) {
                    if *total > limit {
                        return Some(deny(format!(
                            "Per-transaction limit exceeded for {token}: {total} > {limit} (decoded total)"
                        )));
                    }
                }
            }
        }

        // Velocity windows (STATEFUL — coordinator supplies usage), same
        // windows the scalar path enforces, over the decoded totals.
        if let Some(usage) = usage {
            for (window, key, configured, current) in [
                ("Daily", "daily", limits.daily.as_ref(), &usage.daily),
                ("Hourly", "hourly", limits.hourly.as_ref(), &usage.hourly),
                ("Monthly", "monthly", limits.monthly.as_ref(), &usage.monthly),
            ] {
                let Some(map) = configured else { continue };
                if fx.native_total > 0 {
                    if let Some(limit) = lookup_limit(map, "native") {
                        // Redundant today and kept anyway: a door call always
                        // carries a native deposit, so the scalar gate below
                        // reaches this same window a moment later and refuses
                        // on the same counter. That is a coincidence of the
                        // 1-yocto marker, not a property of this path, and the
                        // token arm beside it has no such second chance.
                        if let Some(d) = counter_unreadable(usage, key, "native") {
                            return Some(d);
                        }
                        let spent = current.get("native").copied().unwrap_or(0);
                        if spent.saturating_add(fx.native_total) > limit {
                            return Some(deny(format!(
                                "{window} limit exceeded for native: {} + {} > {} (decoded total)",
                                spent, fx.native_total, limit
                            )));
                        }
                    }
                }
                for (token, total) in &token_totals {
                    if let Some(limit) = lookup_limit(map, token) {
                        if let Some(d) = counter_unreadable(usage, key, token) {
                            return Some(d);
                        }
                        let spent = current.get(*token).copied().unwrap_or(0);
                        if spent.saturating_add(*total) > limit {
                            return Some(deny(format!(
                                "{window} limit exceeded for {token}: {spent} + {total} > {limit} (decoded total)"
                            )));
                        }
                    }
                }
            }
        }
    }

    None
}

/// Normalize a legacy policy `transaction_types` entry. The deposit family
/// (`intents_deposit`/`storage_deposit`/`cross_chain_deposit`) is non-fund-exit and
/// collapses to `call` (plan §2c); all other entries pass through unchanged.
fn normalize_policy_type(t: &str) -> &str {
    match t {
        "intents_deposit" | "storage_deposit" | "cross_chain_deposit" => "call",
        other => other,
    }
}

/// The three values `addresses.mode` may take, once it has been read.
///
/// An enum rather than the string, so that the two places which apply address
/// rules — the scalar pipeline and the `w_execute_extension` door — cannot
/// disagree about what a mode MEANS, and so that adding a fourth mode is a
/// compile error at both rather than a silent fall-through at one.
#[derive(Clone, Copy)]
enum AddressMode {
    Whitelist,
    Blacklist,
    None,
}

/// Read `addresses.mode`, or refuse the whole request naming the word that
/// cannot be read.
///
/// Absent means `whitelist` (the documented default). Anything else is read at
/// its STRICTEST, never dropped: falling through to allow would let a single
/// typo — `allowlist` for `whitelist` — switch the filter off silently, with
/// the policy still listing the addresses it does not enforce.
/// The owner is told WHICH word, because the policy is encrypted and nothing
/// else will ever show it to them; and the message says what to do, because the
/// alternative is a wall with no door.
fn address_mode(addresses: &Addresses) -> Result<AddressMode, Decision> {
    match addresses.mode.as_deref().unwrap_or("whitelist") {
        "whitelist" => Ok(AddressMode::Whitelist),
        "blacklist" => Ok(AddressMode::Blacklist),
        "none" => Ok(AddressMode::None),
        other => Err(deny(format!(
            "this wallet's policy is not readable: address rule mode '{other}' is \
             not one of whitelist, blacklist, none. Nothing is signed while a rule \
             cannot be applied — re-save the policy in the dashboard, or contact \
             support if it was not written there"
        ))),
    }
}

/// What a whitelist does with a destination it does not list, once read.
#[derive(Clone, Copy)]
enum Unlisted {
    Refuse,
    Ask,
}

/// Read `addresses.unlisted`, or refuse the request naming the word that cannot
/// be read — the posture of [`address_mode`]. Absent means `refuse`.
fn unlisted_rule(addresses: &Addresses) -> Result<Unlisted, Decision> {
    match addresses.unlisted.as_deref().unwrap_or("refuse") {
        "refuse" => Ok(Unlisted::Refuse),
        "ask" => Ok(Unlisted::Ask),
        other => Err(deny(format!(
            "this wallet's policy is not readable: addresses.unlisted '{other}' is not one of \
             refuse, ask. Nothing is signed while a rule cannot be applied — re-save the policy \
             in the dashboard, or contact support if it was not written there"
        ))),
    }
}

/// Whether `approval.auto_up_to` lets this op run without the approvers
/// ([`AutoUpTo`]). `false` is "waits", and is the answer to everything that
/// cannot be shown to fit.
fn runs_without_approvers(approval: &Approval, op: &Op, amount: Option<u128>, usage: Option<&Usage>) -> bool {
    if !op.runs_inside_auto_window() {
        return false;
    }
    let (Some(up_to), Some(amount), Some(usage)) = (approval.auto_up_to.as_ref(), amount, usage) else {
        return false;
    };
    if usage.all_unreadable {
        return false;
    }
    let token = op.token();
    let mut named = false;
    for (window, entries) in up_to.windows() {
        let Some(raw) = entries.and_then(|m| m.get(token)) else { continue };
        let Ok(max) = raw.parse::<u128>() else { return false };
        if usage.unreadable.contains(&format!("{window}:{token}")) {
            return false;
        }
        let spent = match window {
            "hourly" => &usage.hourly,
            "daily" => &usage.daily,
            _ => &usage.monthly,
        }
        .get(token)
        .copied()
        .unwrap_or(0);
        if spent.saturating_add(amount) > max {
            return false;
        }
        named = true;
    }
    named
}

/// Whether a listed address and a destination are the same address.
///
/// Exact, with one exception: an EVM address — `0x` and forty hex digits — is the
/// same twenty bytes in any letter case (the mixed case of EIP-55 is a checksum,
/// not part of the address). Compared exactly, a blacklist holding `0xabc…` let
/// `0xABC…` through to the very account the owner had named.
///
/// Nothing else is folded. Base58 addresses (Solana, Bitcoin) and bech32 mean
/// different things in different case; a NEAR account id is lower case only, so a
/// differently-cased one is simply not that account, and refusing it is right.
/// Both sides must have the EVM shape: a listed entry of another shape is never
/// matched loosely.
fn same_address(listed: &str, dest: &str) -> bool {
    if is_evm(listed) && is_evm(dest) {
        return listed.eq_ignore_ascii_case(dest);
    }
    listed == dest
}

/// What a refusal has to add when the account it names is the OUTER destination
/// of an extension call rather than a payee.
///
/// A `w_execute_extension` op continues through the scalar gates after its
/// decoded effects pass (see the dispatch above), and there the destination is
/// the account the call is aimed AT — which on a bound wallet's fund lane is
/// the wallet's own bound account, not anyone it is paying. A bare "not in
/// whitelist" therefore names an account the owner never listed as a payee and
/// gives them nothing to do about it.
///
/// States the RULE and what the destination is on the lane, rather than
/// asserting that this particular account is the lane's door. Two reasons, and
/// the second is the load-bearing one:
///
/// * this engine is mode-blind — it holds no binding, so "your bound account"
///   is not a fact available here;
/// * `receiver_id` is the caller's to choose, and the coordinator's pre-flight
///   steps aside for any target that is NOT the bound account, so an extension
///   call can be aimed at some third contract and still arrive here. Telling
///   the owner that one is their own door would have them whitelist a stranger
///   on our advice.
fn door_note(op: &Op) -> &'static str {
    match op {
        Op::Call { method, .. } if method == "w_execute_extension" => {
            " — a w_execute_extension is judged by its decoded effects AND by this outer \
             destination. On a bound wallet's fund lane that destination is the wallet's own \
             bound account, which has to be listed in `addresses` too (or use mode 'none')"
        }
        _ => "",
    }
}

/// The type half of [`door_note`]: a `w_execute_extension` IS a call, whatever
/// the payment inside it turns out to be.
///
/// An owner who permits `transfer` and nothing else has described what the
/// agent may do, and the lane that does it is refused for being a call — a word
/// their policy never mentions and their intention never contradicted.
fn door_type_note(op: &Op) -> &'static str {
    match op {
        Op::Call { method, .. } if method == "w_execute_extension" => {
            " — a w_execute_extension is a `call`, whatever moves inside it, and it is the \
             only way a bound wallet spends. A policy governing this lane must list `call` in \
             transaction_types as well"
        }
        _ => "",
    }
}

/// The token half of [`door_note`]: a function call is denominated in NEAR,
/// whatever token its decoded effects move.
///
/// NOT because the deposit is "just the 1-yoctoNEAR marker". The caller picks
/// the deposit, and the coordinator meters whatever is attached as native
/// spend; a sentence promising a marker would teach an owner that native limits
/// do not apply on this lane, when they apply to exactly this number.
fn door_token_note(op: &Op) -> &'static str {
    match op {
        Op::Call { method, .. } if method == "w_execute_extension" => {
            " — a function call is denominated in NEAR whatever token moves inside it, and \
             its attached deposit is metered as native spend. A policy governing this lane \
             must allow `native` (or `*`) as well"
        }
        _ => "",
    }
}

/// The first limit in the policy that is not a whole number of the token's
/// smallest unit, if any — reported so the owner can fix it, refused so it
/// cannot pass for "unlimited".
///
/// Same posture as the address-rule mode check above: nothing is signed while a
/// rule cannot be applied. The alternative was in production until it was
/// noticed — a decimal like `"0.2"` parsed as nothing, `lookup_limit` returned
/// `None`, and the cap that was meant to be the wallet's tightest became no cap
/// at all.
fn unreadable_limit(rules: Option<&Rules>) -> Option<Decision> {
    let limits = rules.and_then(|r| r.limits.as_ref());
    let deposits = rules.and_then(|r| r.execution_deposits.as_ref());
    for (window, map) in [
        ("per_transaction", limits.and_then(|l| l.per_transaction.as_ref())),
        ("daily", limits.and_then(|l| l.daily.as_ref())),
        ("hourly", limits.and_then(|l| l.hourly.as_ref())),
        ("monthly", limits.and_then(|l| l.monthly.as_ref())),
        ("execution_deposits.per_transaction", deposits.and_then(|d| d.per_transaction.as_ref())),
        ("execution_deposits.daily", deposits.and_then(|d| d.daily.as_ref())),
        ("execution_deposits.hourly", deposits.and_then(|d| d.hourly.as_ref())),
        ("execution_deposits.monthly", deposits.and_then(|d| d.monthly.as_ref())),
    ] {
        let Some(map) = map else { continue };
        for (token, raw) in map {
            if raw.parse::<u128>().is_err() {
                // The offending VALUE is deliberately not quoted back. This
                // refusal reaches the caller, who may be the agent rather than
                // the owner, and gate 2a runs before the type, token,
                // capability and address gates — so someone every later gate
                // would refuse still reads a figure out of a policy that is
                // encrypted precisely so it stays inside the keystore. Naming
                // the window and the token is enough to find and fix it.
                let _ = raw;
                return Some(deny(format!(
                    "this wallet's policy is not readable: the {window} limit for {token} is not \
                     a whole number in the token's smallest unit (yoctoNEAR for native — 0.2 \
                     NEAR is '200000000000000000000000'). Nothing is signed while a rule cannot \
                     be applied — re-save the policy with an integer amount"
                )));
            }
        }
    }
    None
}

/// A counter this operation would be measured against, which we could not read.
///
/// Mirrors [`unreadable_limit`] from the other side: that one refuses when the
/// RULE cannot be applied, this one when the FIGURE it applies to cannot. Both
/// refuse rather than fall through, because the fall-through in each case is
/// "no cap".
///
/// SCOPED to the window and token actually being checked. An unreadable row for
/// some other token is not this operation's problem, and refusing the whole
/// wallet over it would leave an owner with no remedy at all — the figure is in
/// our database, not in their policy.
fn counter_unreadable(usage: &Usage, window: &str, token: &str) -> Option<Decision> {
    if usage.all_unreadable {
        return Some(deny(format!(
            "this wallet's spend counters could not be read, so the {window} limit for {token} \
             cannot be applied. Nothing is signed while a rule cannot be applied — this is our \
             stored figure rather than anything in the policy, so it needs an operator, not a \
             re-save"
        )));
    }
    usage
        .unreadable
        .contains(&format!("{window}:{token}"))
        .then(|| {
            deny(format!(
                "this wallet's {window} spend for {token} could not be read, so the {window} \
                 limit cannot be applied. Nothing is signed while a rule cannot be applied — \
                 this is a stored figure rather than anything in the policy, so it needs an \
                 operator, not a re-save"
            ))
        })
}

/// Token-specific limit, falling back to the `"*"` wildcard. Unparseable caps
/// cannot reach here: [`unreadable_limit`] refuses the whole request first.
fn lookup_limit(map: &BTreeMap<String, String>, token: &str) -> Option<u128> {
    map.get(token)
        .or_else(|| map.get("*"))
        .and_then(|s| s.parse::<u128>().ok())
}

/// `rules.execution_deposits` for a deposit of `amt` of `token`: the cap per
/// transaction, then each window against what was deposited in it
/// ([`execution_deposit_usage_key`]) — the windows only when usage is supplied.
fn execution_deposit_caps(
    caps: &ExecutionDepositLimits,
    token: &str,
    amt: u128,
    usage: Option<&Usage>,
) -> Option<Decision> {
    if let Some(limit) = caps.per_transaction.as_ref().and_then(|m| lookup_limit(m, token)) {
        if amt > limit {
            return Some(deny(format!(
                "Execution deposit limit per transaction exceeded for {token}: {amt} > {limit}"
            )));
        }
    }
    let usage = usage?;
    let key = execution_deposit_usage_key(token);
    for (window, name, configured, current) in [
        ("Daily", "daily", caps.daily.as_ref(), &usage.daily),
        ("Hourly", "hourly", caps.hourly.as_ref(), &usage.hourly),
        ("Monthly", "monthly", caps.monthly.as_ref(), &usage.monthly),
    ] {
        let Some(limit) = configured.and_then(|m| lookup_limit(m, token)) else { continue };
        if let Some(d) = counter_unreadable(usage, name, &key) {
            return Some(d);
        }
        let spent = current.get(&key).copied().unwrap_or(0);
        if spent.saturating_add(amt) > limit {
            return Some(deny(format!(
                "{window} execution deposit limit exceeded for {token}: {spent} + {amt} > {limit}"
            )));
        }
    }
    None
}

fn check_time_restrictions(tr: &TimeRestrictions, now_unix: u64) -> Option<Decision> {
    // v1: only UTC. Reject other timezones rather than silently checking in the wrong one.
    let tz = tr.timezone.as_deref().unwrap_or("UTC");
    if tz != "UTC" {
        return Some(deny(format!(
            "Unsupported timezone '{}'. Only 'UTC' is supported in v1.",
            tz
        )));
    }

    let secs_in_day = now_unix % 86_400;
    let hour = (secs_in_day / 3_600) as u32;
    // Unix epoch (1970-01-01) was a Thursday (=4). 1=Mon .. 7=Sun.
    let weekday = (((now_unix / 86_400) + 3) % 7 + 1) as u32;

    if let Some(hours) = tr.allowed_hours.as_ref() {
        // Exactly two entries, both a real hour, or the rule cannot be applied
        // — and a rule that cannot be applied is not a rule that is absent.
        //
        // The field is named for the hours it allows, so `[9, 10, 11, 12]` is
        // what an owner writing one by hand reaches for first; `[9]` is the
        // second. Skipping the check for either of them leaves the policy
        // listing a restriction it no longer enforces, with no symptom but a
        // payment that went through at three in the morning. That is the same
        // failure the `addresses.mode` typo used to cause, and it is refused
        // here for the same reason.
        let readable = hours.len() == 2 && hours.iter().all(|h| *h < 24);
        if !readable {
            return Some(deny(
                "this wallet's policy is not readable: `allowed_hours` must be exactly two \
                 entries, `[start, end]`, each an hour from 0 to 23 — nine to five is \
                 `[9, 17]`, and a window may wrap midnight as `[22, 6]`. Nothing is signed \
                 while a rule cannot be applied; re-save the policy with two hours, or omit \
                 the field if no hour restriction was meant"
                    .to_string(),
            ));
        }
        let (start, end) = (hours[0], hours[1]);
        let in_range = if start <= end {
            hour >= start && hour < end
        } else {
            hour >= start || hour < end
        };
        if !in_range {
            return Some(deny(format!(
                "Operation not allowed at this hour ({} UTC). Allowed: {}-{}",
                hour, start, end
            )));
        }
    }

    if let Some(days) = tr.allowed_days.as_ref() {
        if !days.iter().any(|d| *d == weekday) {
            return Some(deny(format!("Operation not allowed on weekday {}", weekday)));
        }
    }

    None
}

/// Capability gate. Returns `Some(Deny)` when the capability is disabled,
/// `Some(RequiresApproval)` when it demands approval, or `None` to continue.
/// Decision for an EVM signing request (sign-typed-data / sign-message /
/// raw-tx). EVM ops carry no token / amount / recipient for the engine to
/// gate, and EVM signing intentionally has no per-op multisig flow, so they
/// are NOT routed through [`evaluate`] / [`Op`]; this focused check covers the
/// only things that matter: freeze + the `evm_sign` capability (+ the `raw_tx`
/// sub-flag for raw transactions).
///
/// Defaults — **default-DENY when a policy is present**, consistent with every
/// other fund-moving capability (swap / cross_chain_withdraw / payment_check /
/// raw_sign): a wallet whose policy does NOT explicitly set
/// `capabilities.evm_sign.allowed = true` cannot EVM-sign. A wallet with **no
/// policy at all** is single-sig and unrestricted (the `None` arm below), so
/// no-policy trading agents are unaffected — which is exactly why a default-ON
/// gave nothing extra while leaving a fail-open hole for owners who DID lock
/// their wallet down. To enable EVM signing under a policy, opt in explicitly:
/// `"evm_sign": { "allowed": true }` (the dashboard writes this for you).
///
/// CAVEAT (why this must be opt-in): an EIP-712 signature is itself fund-moving
/// (EIP-3009 `transferWithAuthorization` ≈ transfer; EIP-2612 `Permit` ≈
/// approve), so `evm_sign` grants full authority over the EVM EOA's float.
/// `raw_tx` (default-OFF) is a separate kill-switch for *arbitrary raw
/// transactions*, NOT a containment boundary for typed-data drains.
///
/// The **stateless wallet-global gates** — `frozen` and `time_restrictions` —
/// apply to EVM signing exactly as they do in [`evaluate`]; the time check
/// reuses the same [`check_time_restrictions`] helper (no reimplementation).
/// `now_unix` is the current Unix time in seconds (used only by the time gate;
/// pass `0` in tests with no `time_restrictions`). Op-semantic checks
/// (amount/token/recipient limits) and STATEFUL velocity/rate-limits do NOT
/// apply: an EVM signing request carries no amount/token/recipient, and the
/// keystore neither broadcasts nor meters EVM signatures.
///
/// **The decision does not depend on `sub_path`**: a sub-key is the same
/// wallet's authority over a separate address. See the note above
/// [`request_hash`].
pub fn evm_sign_decision(policy: Option<&Policy>, want_raw_tx: bool, now_unix: u64) -> Decision {
    chain_sign_decision(policy, |c| c.evm_sign.as_ref(), "EVM", "evm_sign", want_raw_tx, now_unix)
}

/// Decision for a Solana signing request (sign-message / sign-transaction).
/// Identical model to [`evm_sign_decision`] — same defaults, same global
/// gates, same fail-closed `requires_approval`, same `raw_tx` sub-flag for
/// transaction signing — just keyed on `capabilities.solana_sign`.
///
/// CAVEAT (why this must be opt-in, mirroring `evm_sign`): a Solana signature
/// over a transaction message is itself fund-moving, so `solana_sign` +
/// `raw_tx` grants full authority over the wallet's Solana float. The base
/// flag covers message signing only; the keystore additionally rejects
/// "message" bytes that parse as a valid transaction message, so the message
/// endpoint cannot bypass the `raw_tx` sub-flag.
pub fn solana_sign_decision(policy: Option<&Policy>, want_raw_tx: bool, now_unix: u64) -> Decision {
    chain_sign_decision(
        policy,
        |c| c.solana_sign.as_ref(),
        "Solana",
        "solana_sign",
        want_raw_tx,
        now_unix,
    )
}

/// Shared body of [`evm_sign_decision`] / [`solana_sign_decision`] — one
/// implementation so the two chains can't drift on defaults or gate order.
fn chain_sign_decision(
    policy: Option<&Policy>,
    cap_field: fn(&Capabilities) -> Option<&Capability>,
    label: &str,
    cap_name: &str,
    want_raw_tx: bool,
    now_unix: u64,
) -> Decision {
    let policy = match policy {
        // No on-chain policy → single-sig wallet, unrestricted (as today).
        None => return Decision::Allow,
        Some(p) => p,
    };
    if policy.frozen {
        return Decision::Frozen;
    }
    // Owner-set time window gates chain signing too (same stateless global gate
    // as `evaluate` step 8) — reuse the shared helper, don't reimplement time math.
    if let Some(tr) = policy.rules.as_ref().and_then(|r| r.time_restrictions.as_ref()) {
        if let Some(decision) = check_time_restrictions(tr, now_unix) {
            return decision;
        }
    }
    let cap = policy.capabilities.as_ref().and_then(cap_field);

    // Base capability: DEFAULT-DENY under a policy (like raw_sign/swap/etc.).
    // A policy must explicitly set `<cap>.allowed = true` to permit signing.
    if !cap.and_then(|c| c.allowed).unwrap_or(false) {
        return deny(format!(
            "{} signing is not enabled by policy (set capabilities.{}.allowed = true)",
            label, cap_name
        ));
    }

    // Per-op approval is not wired for chain signing in v1. Fail closed rather
    // than silently ignore an owner who set `requires_approval`.
    if cap.and_then(|c| c.requires_approval).unwrap_or(false) {
        return deny(format!(
            "{}.requires_approval is not supported — per-op approval for {} signing is unavailable",
            cap_name, label
        ));
    }

    // Raw transactions need the explicit sub-flag (default-OFF).
    if want_raw_tx && !cap.and_then(|c| c.raw_tx).unwrap_or(false) {
        return deny(format!(
            "Raw {} transaction signing requires capabilities.{}.raw_tx = true",
            label, cap_name
        ));
    }

    Decision::Allow
}

fn check_capabilities(
    caps: Option<&Capabilities>,
    approval: Option<&Approval>,
    op: &Op,
) -> Option<Decision> {
    // A limit order paying out onto the confidential shard is ALSO a confidential
    // operation, and answers to that capability first — by the same rules, its
    // `requires_approval` included. A denial ends it here; an approval demand stands
    // unless the order's own capability below denies.
    let mut confidential_demand = None;
    if let Op::LimitOrder { to_type, .. } = op {
        let onto_the_confidential_shard = match to_type {
            RecipientType::ConfidentialIntents => true,
            RecipientType::Intents | RecipientType::DestinationChain => false,
        };
        if onto_the_confidential_shard {
            let cap = caps.and_then(|c| c.confidential.as_ref());
            if !cap.and_then(|c| c.allowed).unwrap_or(false) {
                return Some(deny(
                    "A limit order paying out to confidential_intents needs the 'confidential' \
                     capability, which is not enabled by policy"
                        .to_string(),
                ));
            }
            if cap.and_then(|c| c.requires_approval).unwrap_or(false) {
                match approval_demand(approval, "confidential") {
                    denied @ Decision::Deny { .. } => return Some(denied),
                    demand => confidential_demand = Some(demand),
                }
            }
        }
    }

    let (cap, default_allowed) = match op {
        // raw signing is powerful and opaque: default-DENY unless explicitly enabled.
        Op::Raw { .. } => (caps.and_then(|c| c.raw_sign.as_ref()), false),
        // confidential is fund-moving and Trusted: default-DENY unless explicitly enabled.
        Op::Confidential { .. } => (caps.and_then(|c| c.confidential.as_ref()), false),
        // sign_message capability defaults on; the keystore enforces the recipient allowlist.
        Op::SignMessage { .. } => (caps.and_then(|c| c.sign_message.as_ref()), true),
        // payment_check (claimable link) is a whitelist-bypass fund primitive: default-DENY.
        Op::PaymentCheck { .. } => (caps.and_then(|c| c.payment_check.as_ref()), false),
        // swap is Trusted (coordinator-supplied artifact) → default-DENY, even when
        // transaction_types is absent (which would otherwise leave it ungated).
        Op::Swap { .. } => (caps.and_then(|c| c.swap.as_ref()), false),
        // cross_chain_withdraw is Trusted AND the riskiest exit → default-DENY too, even when
        // transaction_types is absent (the type gate alone would fall through to Allow).
        Op::CrossChainWithdraw { .. } => (caps.and_then(|c| c.cross_chain_withdraw.as_ref()), false),
        // A limit order pays out unattended, to an address of the caller's choosing →
        // default-DENY on the same footing as the exit it can become.
        Op::LimitOrder { .. } => (caps.and_then(|c| c.limit_order.as_ref()), false),
        // SECURITY: the keystore DAO takes its caller for an owner. Never, under any
        // policy. See `KEYSTORE_DAO_CONTRACTS`.
        Op::Call { to, .. } if is_keystore_dao_contract(to) => {
            return Some(deny(format!(
                "A call to '{to}' is refused: the keystore DAO is where an owner leaves with their \
                 wallets, and a wallet never calls it"
            )));
        }
        Op::Call { method, args_base64, .. }
            if method == "w_execute_extension" && extension_reaches(args_base64, is_keystore_dao_contract) =>
        {
            return Some(deny(
                "A w_execute_extension promise aimed at the keystore DAO is refused: it would act as \
                 the bound account, which the DAO takes for an owner leaving with their wallets"
                    .to_string(),
            ));
        }
        // SECURITY: a call to the intents contract acts as the wallet's intents
        // account itself — default-DENY. See the block at `INTENTS_CONTRACTS`.
        Op::Call { to, method, .. } if is_fenced_intents_call(to, method) => {
            return intents_call_decision(
                caps,
                approval,
                format!("A call to '{to}' is refused: it would act as this wallet's intents account"),
            );
        }
        // SECURITY: an Agent Connect request whose nested promise is aimed at the
        // intents contract acts as the BOUND account's intents account. Same gate.
        Op::Call { method, args_base64, .. }
            if method == "w_execute_extension" && extension_reaches_intents(args_base64) =>
        {
            return intents_call_decision(
                caps,
                approval,
                "A w_execute_extension promise aimed at the intents contract is refused: it would \
                 act as the bound account's intents account"
                    .to_string(),
            );
        }
        _ => return None,
    };

    let allowed = cap.and_then(|c| c.allowed).unwrap_or(default_allowed);
    if !allowed {
        return Some(deny(format!(
            "Capability for '{}' is not enabled by policy",
            op.primary_type()
        )));
    }

    // raw_sign chain restriction: when `chains` is configured, the op's chain must be in it.
    if let Op::Raw { chain, .. } = op {
        // SECURITY: near only when named — an absent list does not open it. A list
        // that omits near is refused just below, in the list's own words.
        if chain.trim().eq_ignore_ascii_case("near") && cap.and_then(|c| c.chains.as_ref()).is_none() {
            return Some(deny(
                "Raw signing on near is refused: a raw signature by the NEAR key is any NEAR \
                 transaction. An owner who means it lists \"near\" in capabilities.raw_sign.chains"
                    .to_string(),
            ));
        }
        if let Some(chains) = cap.and_then(|c| c.chains.as_ref()) {
            if !chains.iter().any(|c| c == chain) {
                return Some(deny(format!(
                    "Raw signing is not enabled for chain '{}' by policy",
                    chain
                )));
            }
        }
    }

    if cap.and_then(|c| c.requires_approval).unwrap_or(false) {
        return Some(approval_demand(approval, op.primary_type()));
    }

    confidential_demand
}

/// SECURITY: the `intents_call` gate, for every door that makes an account we sign
/// for the predecessor of a call to the intents contract. Default-DENY; see the
/// block at [`INTENTS_CONTRACTS`].
fn intents_call_decision(
    caps: Option<&Capabilities>,
    approval: Option<&Approval>,
    refused: String,
) -> Option<Decision> {
    let cap = caps.and_then(|c| c.intents_call.as_ref());
    if !cap.and_then(|c| c.allowed).unwrap_or(false) {
        return Some(deny(format!(
            "{refused} (add a key, move any balance). Use the /wallet/v1/intents/* endpoints; an \
             owner who means it sets capabilities.intents_call.allowed"
        )));
    }
    if cap.and_then(|c| c.requires_approval).unwrap_or(false) {
        return Some(approval_demand(approval, "intents_call"));
    }
    None
}

/// Whether a `w_execute_extension` request has a promise whose receiver is the
/// intents contract. A request that does not decode is refused earlier
/// (`evaluate_extension_call`), so it reads `false` here.
fn extension_reaches_intents(args_base64: &str) -> bool {
    extension_reaches(args_base64, is_intents_contract)
}

/// Whether a `w_execute_extension` request has a promise whose receiver `is_fenced`. A
/// request that does not decode is refused earlier (`evaluate_extension_call`), so it reads
/// `false` here.
fn extension_reaches(args_base64: &str, is_fenced: fn(&str) -> bool) -> bool {
    use crate::wallet_request_decode::{decode, effects};
    use base64::Engine;
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(args_base64) else {
        return false;
    };
    let Ok(envelope) = decode(&raw) else { return false };
    let Ok(fx) = effects(&envelope, raw.len()) else { return false };
    fx.receivers.iter().any(|r| is_fenced(r))
}

/// What a capability's `requires_approval` turns into. The threshold comes from the
/// approval block; absent → fail-closed (a capability that demands approval but has no
/// approvers is a misconfiguration).
fn approval_demand(approval: Option<&Approval>, capability: &str) -> Decision {
    match approval.and_then(|a| a.threshold.as_ref()) {
        Some(threshold) => Decision::RequiresApproval { threshold: threshold.required() },
        None => deny(format!(
            "Capability '{}' requires approval but no approval threshold is configured",
            capability
        )),
    }
}

#[cfg(test)]
mod tests {
    /// An agent whose wallet has no policy keeps working: every kind of
    /// operation is allowed, with nothing spent and with a great deal spent,
    /// since nothing limits it. Four things stay refused, which no absent
    /// policy opens. Written out by hand, kind by kind: a change of the
    /// default that stops an agent with no policy shows here by its name.
    #[test]
    fn an_agent_with_no_policy_keeps_working() {
        use serde_json::json;
        let default = Policy::default_for_a_wallet_with_none();
        let op = |v: serde_json::Value| -> Op { serde_json::from_value(v).unwrap() };
        let call = |to: &str, method: &str, deposit: &str| {
            json!({"kind": "call", "to": to, "method": method, "args_base64": "e30=", "gas": "30000000000000", "deposit": deposit})
        };
        let hash = "00".repeat(32);
        let works = [
            ("a transfer", json!({"kind": "transfer", "to": "bob.near", "amount": "5"})),
            ("a large transfer", json!({"kind": "transfer", "to": "anyone.near", "amount": "1000000000000000000000000000"})),
            ("a call", call("app.near", "do", "0")),
            ("a call with a deposit", call("app.near", "do", "1000000000000000000000000")),
            ("a token's ft_transfer", call("wrap.near", "ft_transfer", "1")),
            ("a delete", json!({"kind": "delete", "beneficiary": "bob.near"})),
            ("a withdrawal", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
            ("a withdrawal of a bare token id", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "wrap.near"})),
            ("a native withdrawal", json!({"kind": "withdraw", "to": "bob.near", "amount": "5", "token": "native"})),
            ("an intents transfer", json!({"kind": "intents_transfer", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near"})),
            ("an intents storage deposit", json!({"kind": "intents_storage_deposit", "contract_id": "wrap.near", "account_id": "bob.near", "amount": "1250000000000000000000"})),
            ("a swap", json!({"kind": "swap", "token_in": "nep141:wrap.near", "amount_in": "5", "token_out": "nep141:usdt.tether-token.near", "min_out": "1"})),
            ("a cross-chain withdrawal", json!({"kind": "cross_chain_withdraw", "to": "0x0000000000000000000000000000000000000001", "amount": "5", "token": "nep141:wrap.near", "chain": "base"})),
            ("a confidential withdrawal", json!({"kind": "confidential", "flow": "withdraw", "to": "bob.near", "amount": "5", "token": "nep141:wrap.near", "chain": "near"})),
            ("a limit order", json!({"kind": "limit_order", "to": "bob.near", "to_type": "intents", "amount": "5", "token": "nep141:wrap.near", "token_out": "nep141:usdt.tether-token.near", "min_amount_out": "1"})),
            ("a payment check", json!({"kind": "payment_check", "amount": "5", "token": "nep141:wrap.near"})),
            ("a raw signature on ethereum", json!({"kind": "raw", "chain": "ethereum", "payload_hash": hash})),
            ("a raw signature on solana", json!({"kind": "raw", "chain": "solana", "payload_hash": hash})),
            ("a signed message", json!({"kind": "sign_message", "message_hash": hash, "recipient": "app.near"})),
            ("a bearer token", json!({"kind": "auth", "purpose": "bearer", "seed": "s"})),
        ];
        let spent = Usage::from_current_usage(&json!({
            "hourly": {"native": "999000000000000000000000000000", "nep141:wrap.near": "999000000000000000000000000000"},
            "daily": {"native": "999000000000000000000000000000", "nep141:wrap.near": "999000000000000000000000000000"},
            "monthly": {"native": "999000000000000000000000000000", "nep141:wrap.near": "999000000000000000000000000000"},
            "hourly_tx_count": 100000
        }));
        for (what, body) in &works {
            let op = op(body.clone());
            for (state, usage) in [("nothing known of its spending", None), ("a great deal spent", Some(&spent))] {
                assert_eq!(
                    evaluate(&default, &op, usage, 0),
                    Decision::Allow,
                    "{what} is no longer allowed for a wallet with no policy ({state})"
                );
            }
        }

        let refused = [
            ("a call to the intents contract", call("intents.near", "add_public_key", "1"), "intents.near"),
            ("a call to the keystore DAO", call("dao.outlayer.near", "act_proposal", "0"), "keystore DAO"),
            ("a raw signature by the NEAR key", json!({"kind": "raw", "chain": "near", "payload_hash": hash}), "Raw signing on near"),
        ];
        for (what, body, why) in &refused {
            match evaluate(&default, &op(body.clone()), None, 0) {
                Decision::Deny { reason } => assert!(reason.contains(why), "{what}: {reason}"),
                other => panic!("{what} is not refused for a wallet with no policy: {other:?}"),
            }
        }
        // and nothing asks for approvers or reads as frozen: there is nobody to ask
        assert!(default.approval.is_none() && !default.frozen);
    }

    /// The default policy is a policy, and says exactly this: six capabilities
    /// opened and nothing else stated. `intents_call` is not opened, and
    /// `raw_sign` names no chain, so the NEAR key signs no raw transaction.
    #[test]
    fn the_default_policy_opens_six_capabilities_and_states_nothing_else() {
        let policy = Policy::default_for_a_wallet_with_none();
        assert!(!policy.frozen && policy.rules.is_none() && policy.approval.is_none() && policy.webhook_url.is_none());
        let stated = serde_json::to_value(policy.capabilities.as_ref().expect("capabilities")).unwrap();
        let opened: std::collections::BTreeSet<&str> = stated
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| {
                assert_eq!(v["allowed"], true, "{k}");
                assert!(v.as_object().unwrap().iter().all(|(f, x)| f == "allowed" || x.is_null()), "{k} states more than `allowed`");
                k.as_str()
            })
            .collect();
        assert_eq!(
            opened,
            ["confidential", "cross_chain_withdraw", "limit_order", "payment_check", "raw_sign", "swap"].into()
        );
        // the text itself names nothing the engine does not read
        let text: serde_json::Value = serde_json::from_str(DEFAULT_POLICY_JSON).unwrap();
        assert_eq!(text.as_object().unwrap().keys().collect::<Vec<_>>(), ["capabilities"]);
    }

    use super::*;
    use serde_json::json;

    fn policy_from(v: serde_json::Value) -> Policy {
        serde_json::from_value(v).expect("policy parse")
    }

    /// A cap the engine cannot read must FREEZE the wallet, not free it.
    ///
    /// `lookup_limit` parses and falls back to `None`, and `None` means "no cap
    /// for this token" — so the single most likely owner typo, writing NEAR
    /// where yoctoNEAR is meant, turned the tightest limit in the policy into
    /// no limit at all. Nothing on the write path caught it either, and every
    /// test in this file wrote well-formed integers, so the suite passed over
    /// it for as long as it existed.
    #[test]
    fn a_limit_we_cannot_parse_denies_instead_of_disappearing() {
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };

        // 0.2 NEAR, written the way a person writes it.
        let typo = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "0.2" } } }
        }));
        match evaluate(&typo, &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(
                    reason.contains("daily") && reason.contains("native"),
                    "the owner cannot fix what the refusal does not name: {reason}"
                );
                // And it must NOT quote the value back: this refusal reaches
                // the caller, and the policy is encrypted to keep its figures
                // inside the keystore. `0.2` appears in the message only as
                // part of the worked example, which is why this checks the
                // quoted form.
                assert!(
                    !reason.contains("'0.2'"),
                    "the refusal quotes a figure out of an encrypted policy: {reason}"
                );
            }
            d => panic!("a decimal cap must not read as 'unlimited', got {d:?}"),
        }

        // Caught even when this call could never touch the offending entry —
        // a native transfer against a malformed cap for some token.
        let other_token = policy_from(json!({
            "rules": { "limits": { "monthly": { "usdc.near": "1_000" } } }
        }));
        assert!(
            matches!(evaluate(&other_token, &op, None, 0), Decision::Deny { .. }),
            "a typo waiting in an unused entry is still a policy nobody can apply"
        );

        // The same limit written correctly still allows the transfer, so the
        // check refuses malformed input rather than limits in general.
        let ok = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "200000000000000000000000" } } }
        }));
        assert_eq!(evaluate(&ok, &op, None, 0), Decision::Allow);

        // And it refuses only what it applies to. A signature moves nothing and
        // consults no cap, so a typo in one cannot be a reason to refuse it —
        // the owner would get a refusal about limits for an operation that has
        // no amount, and nothing they could act on.
        let signing = Op::SignMessage {
            message_hash: "00".repeat(32),
            recipient: "app.near".into(),
            purpose: None,
        };
        match evaluate(&typo, &signing, None, 0) {
            Decision::Deny { reason } => assert!(
                !reason.contains("0.2"),
                "sign_message was refused over a limit it never reads: {reason}"
            ),
            _ => {}
        }
    }

    #[test]
    fn evm_sign_capability_defaults_and_raw_tx_subflag() {
        use Decision::*;
        let allow = |d: &Decision| matches!(d, Allow);
        let deny = |d: &Decision| matches!(d, Deny { .. });

        // now_unix only matters when time_restrictions are set; 0 elsewhere.
        let t = 0u64;

        // No policy → single-sig, unrestricted (both typed and raw).
        assert!(allow(&evm_sign_decision(None, false, t)));
        assert!(allow(&evm_sign_decision(None, true, t)));

        // Policy that never mentions evm_sign → DEFAULT-DENY (like raw_sign/swap),
        // for both typed-data and raw-tx.
        let bare = policy_from(json!({
            "rules": { "transaction_types": ["transfer"] },
            "capabilities": { "raw_sign": { "allowed": false } }
        }));
        assert!(deny(&evm_sign_decision(Some(&bare), false, t)), "evm_sign is default-DENY under a policy");
        assert!(deny(&evm_sign_decision(Some(&bare), true, t)));

        // Explicitly enabled → typed-data allowed, but raw-tx stays OFF (sub-flag default).
        let on = policy_from(json!({ "capabilities": { "evm_sign": { "allowed": true } } }));
        assert!(allow(&evm_sign_decision(Some(&on), false, t)));
        assert!(deny(&evm_sign_decision(Some(&on), true, t)), "raw_tx is default-OFF");

        // Explicitly disabled → deny everything EVM.
        let off = policy_from(json!({ "capabilities": { "evm_sign": { "allowed": false } } }));
        assert!(deny(&evm_sign_decision(Some(&off), false, t)));
        assert!(deny(&evm_sign_decision(Some(&off), true, t)));

        // raw_tx opted in (with allowed:true) → raw-tx allowed (and typed-data too).
        let raw_ok = policy_from(json!({ "capabilities": { "evm_sign": { "allowed": true, "raw_tx": true } } }));
        assert!(allow(&evm_sign_decision(Some(&raw_ok), false, t)));
        assert!(allow(&evm_sign_decision(Some(&raw_ok), true, t)));
        // raw_tx:true WITHOUT allowed:true → still denied (base capability default-DENY).
        let raw_no_base = policy_from(json!({ "capabilities": { "evm_sign": { "raw_tx": true } } }));
        assert!(deny(&evm_sign_decision(Some(&raw_no_base), true, t)));

        // requires_approval is not wired for EVM → fail closed (capability is allowed).
        let needs_approval = policy_from(json!({
            "capabilities": { "evm_sign": { "allowed": true, "requires_approval": true } }
        }));
        assert!(deny(&evm_sign_decision(Some(&needs_approval), false, t)));

        // Frozen halts EVM signing too.
        let frozen = policy_from(json!({
            "frozen": true,
            "capabilities": { "evm_sign": { "allowed": true, "raw_tx": true } }
        }));
        assert!(matches!(evm_sign_decision(Some(&frozen), false, t), Frozen));

        // time_restrictions gate EVM signing too (same stateless gate as
        // `evaluate`): allowed_hours [9,17) UTC, with evm_sign explicitly enabled.
        // 12:00 UTC = 43200s → allowed; 20:00 UTC = 72000s → denied by the window.
        let hours = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 17] } },
            "capabilities": { "evm_sign": { "allowed": true } }
        }));
        assert!(allow(&evm_sign_decision(Some(&hours), false, 43_200)), "within 9-17 UTC → allow");
        assert!(deny(&evm_sign_decision(Some(&hours), false, 72_000)), "outside 9-17 UTC → deny");
        // The window also gates raw-tx when raw_tx is enabled.
        let hours_raw = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 17] } },
            "capabilities": { "evm_sign": { "allowed": true, "raw_tx": true } }
        }));
        assert!(deny(&evm_sign_decision(Some(&hours_raw), true, 72_000)), "raw-tx outside window → deny");
    }

    #[test]
    fn solana_sign_capability_defaults_and_raw_tx_subflag() {
        use Decision::*;
        let allow = |d: &Decision| matches!(d, Allow);
        let deny = |d: &Decision| matches!(d, Deny { .. });
        let t = 0u64;

        // No policy → single-sig, unrestricted (both message and tx).
        assert!(allow(&solana_sign_decision(None, false, t)));
        assert!(allow(&solana_sign_decision(None, true, t)));

        // Policy that never mentions solana_sign → DEFAULT-DENY (like evm_sign).
        let bare = policy_from(json!({
            "rules": { "transaction_types": ["transfer"] },
            "capabilities": { "evm_sign": { "allowed": true } }
        }));
        assert!(deny(&solana_sign_decision(Some(&bare), false, t)), "solana_sign is default-DENY under a policy");
        assert!(deny(&solana_sign_decision(Some(&bare), true, t)));

        // Explicitly enabled → messages allowed, but tx stays OFF (sub-flag default).
        let on = policy_from(json!({ "capabilities": { "solana_sign": { "allowed": true } } }));
        assert!(allow(&solana_sign_decision(Some(&on), false, t)));
        assert!(deny(&solana_sign_decision(Some(&on), true, t)), "raw_tx is default-OFF");

        // Explicitly disabled → deny everything Solana.
        let off = policy_from(json!({ "capabilities": { "solana_sign": { "allowed": false } } }));
        assert!(deny(&solana_sign_decision(Some(&off), false, t)));
        assert!(deny(&solana_sign_decision(Some(&off), true, t)));

        // raw_tx opted in (with allowed:true) → tx allowed (and messages too).
        let raw_ok = policy_from(json!({ "capabilities": { "solana_sign": { "allowed": true, "raw_tx": true } } }));
        assert!(allow(&solana_sign_decision(Some(&raw_ok), false, t)));
        assert!(allow(&solana_sign_decision(Some(&raw_ok), true, t)));
        // raw_tx:true WITHOUT allowed:true → still denied (base capability default-DENY).
        let raw_no_base = policy_from(json!({ "capabilities": { "solana_sign": { "raw_tx": true } } }));
        assert!(deny(&solana_sign_decision(Some(&raw_no_base), true, t)));

        // requires_approval is not wired for Solana → fail closed.
        let needs_approval = policy_from(json!({
            "capabilities": { "solana_sign": { "allowed": true, "requires_approval": true } }
        }));
        assert!(deny(&solana_sign_decision(Some(&needs_approval), false, t)));

        // Frozen halts Solana signing too.
        let frozen = policy_from(json!({
            "frozen": true,
            "capabilities": { "solana_sign": { "allowed": true, "raw_tx": true } }
        }));
        assert!(matches!(solana_sign_decision(Some(&frozen), false, t), Frozen));

        // time_restrictions gate Solana signing too (shared stateless gate).
        let hours = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 17] } },
            "capabilities": { "solana_sign": { "allowed": true, "raw_tx": true } }
        }));
        assert!(allow(&solana_sign_decision(Some(&hours), false, 43_200)), "within 9-17 UTC → allow");
        assert!(deny(&solana_sign_decision(Some(&hours), true, 72_000)), "outside 9-17 UTC → deny");

        // The two chains stay independent: evm_sign on ≠ solana_sign on.
        let evm_only = policy_from(json!({ "capabilities": { "evm_sign": { "allowed": true, "raw_tx": true } } }));
        assert!(deny(&solana_sign_decision(Some(&evm_only), false, t)));
        assert!(allow(&evm_sign_decision(Some(&evm_only), true, t)));
    }

    #[test]
    fn sign_message_exempt_from_transaction_types_and_tokens() {
        // sign_message is capability-gated (capabilities.sign_message + the keystore's
        // allowed_recipients allowlist), NOT a fund transaction — the transaction_types /
        // allowed_tokens fund-rules must NOT deny it. Regression for the masked-502 bug
        // (a policy listing only `transfer` used to deny sign_message via transaction_types).
        let policy = policy_from(json!({
            "rules": { "transaction_types": ["transfer"], "allowed_tokens": ["usdc"] },
            "capabilities": { "sign_message": { "allowed": true, "allowed_recipients": ["app.example.near"] } }
        }));
        let op = Op::SignMessage {
            message_hash: "ab".into(),
            recipient: "app.example.near".into(),
            purpose: None };
        assert!(
            matches!(evaluate(&policy, &op, None, 0), Decision::Allow),
            "sign_message must not be denied by transaction_types/allowed_tokens"
        );
    }

    /// Build a `w_execute_extension` op whose args are the given request JSON.
    fn door_op(request_json: &str) -> Op {
        use base64::Engine;
        Op::Call {
            to: "agent.tla".into(),
            method: "w_execute_extension".into(),
            args_base64: base64::engine::general_purpose::STANDARD.encode(request_json),
            gas: "100000000000000".into(),
            deposit: "1".into(),
        }
    }

    /// A policy that permits the door itself and generous native amounts —
    /// what a real bound wallet's owner would set. Every refusal in the tests
    /// below must therefore come from the DECODED effects, not the outer op.
    fn door_policy() -> Policy {
        policy_from(json!({
            "rules": {
                "transaction_types": ["call", "transfer"],
                "addresses": { "mode": "whitelist",
                               "list": ["agent.tla", "token.near", "good.near"] },
                "limits": { "per_transaction": {
                    "native": "1000000000000000000000000",
                    "token.near": "1000000"
                } }
            }
        }))
    }

    #[test]
    fn w_execute_extension_is_evaluated_by_its_decoded_effects() {
        let policy = door_policy();

        // Undecodable args are a terminal Deny — including on a multisig
        // wallet, where escalating to approval would have a human approve
        // fields that describe nothing.
        let opaque = door_op("{}");
        match evaluate(&policy, &opaque, None, 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("w_execute_extension"),
                "the reason must name the method, got: {reason}"
            ),
            other => panic!("expected Deny for undecodable args, got {other:?}"),
        }
        let multisig = policy_from(json!({
            "rules": { "addresses": { "mode": "whitelist", "list": ["agent.tla"] } },
            "approval": { "threshold": { "required": 2 } }
        }));
        assert!(
            matches!(evaluate(&multisig, &opaque, None, 0), Decision::Deny { .. }),
            "must be Deny, never RequiresApproval"
        );

        // A readable request whose every effect passes the rules continues
        // through the standard pipeline (here: to the generic approval-free
        // Allow). Whitelisted recipient, in-limit amount.
        let good = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"good.near",
                "actions":[{"action":"transfer","payload":{"amount":"1000"}}]}]}}"#,
        );
        assert!(matches!(evaluate(&policy, &good, None, 0), Decision::Allow));

        // Other methods on the same account keep their prior behaviour.
        let ordinary = Op::Call {
            to: "agent.tla".into(),
            method: "ft_transfer".into(),
            args_base64: "e30=".into(),
            gas: "100000000000000".into(),
            deposit: "1".into(),
        };
        assert!(matches!(evaluate(&policy, &ordinary, None, 0), Decision::Allow));
    }

    #[test]
    fn r4_internal_operations_are_denied_with_no_capability_escape() {
        // AddExtension inside an otherwise innocent request = handing the
        // whole lane to a stranger. Denied under ANY policy, terminally.
        let op = door_op(
            r#"{"request":{
                "internal":[{"op":"add_extension","payload":{"account_id":"evil.near"}}],
                "external":[{"receiver_id":"good.near",
                             "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        // "Under ANY policy" includes the EMPTY one, and that case is the one
        // that bites: a wallet with nothing stored on chain is the state every
        // wallet is in immediately after registration, and it is where the
        // keystore used to skip evaluation entirely. If this arm is ever
        // allowed to pass, a freshly registered bound wallet can hand its
        // leased account to a stranger and no component says a word.
        for (label, policy) in [
            ("the owner's own rules", door_policy()),
            ("no policy at all", Policy::default()),
        ] {
            match evaluate(&policy, &op, None, 0) {
                Decision::Deny { reason } => {
                    assert!(reason.contains("add_extension"), "{label}: {reason}");
                    assert!(reason.contains("account-control"), "{label}: {reason}");
                }
                other => panic!("{label}: expected Deny, got {other:?}"),
            }
        }
    }

    /// The other half of what an empty policy must still refuse: effects it
    /// cannot state. A call no rule could read could move value no rule
    /// counted, and "the owner set no rules" is not consent to that.
    #[test]
    fn an_empty_policy_still_refuses_a_request_it_cannot_read() {
        let op = door_op(
            r#"{"request":{"external":[{"receiver_id":"token.near",
                 "actions":[{"action":"function_call","payload":{
                    "function_name":"ft_transfer","args":"!!not base64!!","deposit":"1"}}]}]}}"#,
        );
        match evaluate(&Policy::default(), &op, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("cannot state"), "{reason}"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    /// The change that made the two tests above possible must not have made
    /// an empty policy restrictive for anything else — it is the default state
    /// of every wallet, and a wallet that cannot transfer after registration
    /// is a worse bug than the one being fixed.
    #[test]
    fn an_empty_policy_allows_every_ordinary_op() {
        let ops = [
            Op::Transfer { to: "bob.near".into(), amount: "1".into() },
            Op::Call {
                to: "token.near".into(),
                method: "ft_transfer".into(),
                args_base64: String::new(),
                gas: "30000000000000".into(),
                deposit: "1".into(),
            },
        ];
        for op in &ops {
            assert!(
                matches!(evaluate(&Policy::default(), op, None, 0), Decision::Allow),
                "an empty policy must not restrict {op:?}"
            );
        }
    }

    #[test]
    fn r2_the_limit_applies_to_the_decoded_amount_not_the_marker() {
        // 250 NEAR hidden in the args, 1 yocto on the outside. The per-tx
        // limit (1 NEAR) must meter the 250.
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"good.near",
                "actions":[{"action":"transfer","payload":{"amount":"250000000000000000000000000"}}]}]}}"#,
        );
        match evaluate(&door_policy(), &op, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("Per-transaction"), "{reason}"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn r2_sublimit_pieces_that_sum_over_the_limit_are_denied() {
        // Three transfers of 0.4 NEAR against a 1 NEAR limit: each is fine,
        // the request is not. The request is ONE atomic policy object.
        let op = door_op(
            r#"{"request":{"external":[
                {"receiver_id":"good.near","actions":[{"action":"transfer","payload":{"amount":"400000000000000000000000"}}]},
                {"receiver_id":"good.near","actions":[
                    {"action":"transfer","payload":{"amount":"400000000000000000000000"}},
                    {"action":"transfer","payload":{"amount":"400000000000000000000000"}}]}
            ]}}"#,
        );
        assert!(matches!(
            evaluate(&door_policy(), &op, None, 0),
            Decision::Deny { .. }
        ));
    }

    /// The same rule, in a token's own units — and the half that had no test.
    ///
    /// Native was covered; fungible was not, and breaking the aggregation on
    /// purpose left all 152 tests green. A per-token cap a caller can walk past
    /// by sending 6 and 6 against a limit of 10 is not a cap, and the whole
    /// point of metering the DECODED effects is that one request is one policy
    /// object however many promises it is spread across.
    #[test]
    fn r2_a_token_cap_is_measured_over_the_whole_request() {
        use base64::Engine;
        let half = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"6"}"#);
        let op = door_op(&format!(
            r#"{{"request":{{"external":[
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{half}","deposit":"1"}}}}]}},
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{half}","deposit":"1"}}}}]}}
            ]}}}}"#
        ));
        let policy = policy_from(json!({
            "rules": {
                "transaction_types": ["call", "transfer"],
                "addresses": { "mode": "whitelist", "list": ["agent.tla", "good.near", "token.near"] },
                "allowed_tokens": ["*"],
                "limits": { "per_transaction": { "token.near": "10" } }
            }
        }));
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("token.near") && reason.contains("12"),
                "the refusal must name the token and the SUM it measured, not one piece: {reason}"
            ),
            d => panic!("6 + 6 of token.near against a cap of 10 must be denied, got {d:?}"),
        }

        // And the control, or the test above passes on a rule that simply
        // refuses everything: the same two moves under the same cap, summing to
        // exactly the limit, go through.
        let ok = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"5"}"#);
        let within = door_op(&format!(
            r#"{{"request":{{"external":[
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ok}","deposit":"1"}}}}]}},
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ok}","deposit":"1"}}}}]}}
            ]}}}}"#
        ));
        assert!(
            matches!(evaluate(&policy, &within, None, 0), Decision::Allow),
            "5 + 5 against a cap of 10 is within it"
        );
    }

    #[test]
    fn r3_the_logical_recipient_is_ruled_not_the_token_contract() {
        use base64::Engine;
        // token.near is whitelisted; bob.near is not. An ft_transfer TO BOB
        // via token.near must be denied — permitting the contract says
        // nothing about the destination.
        let ft = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"bob.near","amount":"5"}"#);
        let op = door_op(&format!(
            r#"{{"request":{{"external":[{{
                "receiver_id":"token.near",
                "actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ft}","deposit":"1"}}}}]}}]}}}}"#
        ));
        match evaluate(&door_policy(), &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(reason.contains("bob.near"), "{reason}");
                assert!(reason.contains("promise 0"), "{reason}");
            }
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn a_refund_destination_faces_the_same_address_rules() {
        // A deposit on a call engineered to revert lands on refund_to; a rule
        // keyed on receivers alone would never see it.
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"good.near",
                "refund_to":"evil.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        match evaluate(&door_policy(), &op, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("refund_to"), "{reason}"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }

    #[test]
    fn unstatable_calls_are_denied_fail_closed() {
        use base64::Engine;
        // ft_transfer_call's msg reaches a third contract; swap has no
        // semantics at all. Both must refuse, naming the method.
        let ftc = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"1","msg":"x"}"#);
        for (method, args) in [("ft_transfer_call", ftc.as_str()), ("swap", "e30=")] {
            let op = door_op(&format!(
                r#"{{"request":{{"external":[{{
                    "receiver_id":"token.near",
                    "actions":[{{"action":"function_call","payload":{{
                        "function_name":"{method}","args":"{args}","deposit":"1"}}}}]}}]}}}}"#
            ));
            match evaluate(&door_policy(), &op, None, 0) {
                Decision::Deny { reason } => assert!(reason.contains(method), "{reason}"),
                other => panic!("expected Deny for {method}, got {other:?}"),
            }
        }
    }

    #[test]
    fn decoded_token_velocity_counts_against_the_windows() {
        use base64::Engine;
        // 600k token units moved with 500k already spent today against a 1M
        // daily cap → denied by the WINDOW, not the per-tx cap.
        let policy = policy_from(json!({
            "rules": {
                "limits": {
                    "per_transaction": { "token.near": "1000000" },
                    "daily": { "token.near": "1000000" }
                }
            }
        }));
        let ft = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"600000"}"#);
        let op = door_op(&format!(
            r#"{{"request":{{"external":[{{
                "receiver_id":"token.near",
                "actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ft}","deposit":"1"}}}}]}}]}}}}"#
        ));

        let mut daily = std::collections::BTreeMap::new();
        daily.insert("token.near".to_string(), 500_000u128);
        let usage = Usage { daily, ..Usage::default() };

        assert!(matches!(
            evaluate(&policy, &op, Some(&usage), 0),
            Decision::Deny { .. }
        ));
        // Without prior spend the same move passes the window.
        assert!(matches!(
            evaluate(&policy, &op, Some(&Usage::default()), 0),
            Decision::Allow
        ));
    }

    #[test]
    fn bind_modes_cover_all_kinds() {
        assert_eq!(bind_mode(&policy_update_op()), BindMode::PolicyUpdate);
        assert_eq!(
            bind_mode(&Op::Transfer { to: "a.near".into(), amount: "1".into() }),
            BindMode::Built
        );
        assert_eq!(
            bind_mode(&Op::Call {
                to: "c.near".into(),
                method: "m".into(),
                args_base64: "e30=".into(),
                gas: "30000000000000".into(),
                deposit: "0".into() }),
            BindMode::Built
        );
        assert_eq!(bind_mode(&Op::Delete { beneficiary: "a.near".into() }), BindMode::Built);
        assert_eq!(
            bind_mode(&Op::Withdraw { to: "a.near".into(), amount: "1".into(), token: "near".into() }),
            BindMode::Built
        );
        assert_eq!(
            bind_mode(&Op::Raw { chain: "ethereum".into(), payload_hash: "ab".into(), label: None }),
            BindMode::HashPinned
        );
        assert_eq!(
            bind_mode(&Op::SignMessage { message_hash: "ab".into(), recipient: "x".into(), purpose: None }),
            BindMode::HashPinned
        );
        assert_eq!(
            bind_mode(&Op::Swap {
                token_in: "a".into(),
                amount_in: "1".into(),
                token_out: "b".into(),
                min_out: "1".into() }),
            BindMode::Trusted
        );
        assert_eq!(
            bind_mode(&Op::Confidential {
                flow: "withdraw".into(),
                to: Some("a.near".into()),
                amount: "1".into(),
                token: "near".into(),
                chain: Some("near".into()),
                token_out: None,
                min_amount_out: None }),
            BindMode::Trusted
        );
        assert_eq!(
            bind_mode(&Op::CrossChainWithdraw {
                to: "0xabc".into(),
                amount: "1".into(),
                token: "nep141:usdt.tether-token.near".into(),
                chain: "ethereum".into() }),
            BindMode::Trusted
        );
    }

    #[test]
    fn jwt_auth_message_is_non_fund_and_field_ordered() {
        // Field order + empty `intents` are load-bearing: the message is signed and sent
        // verbatim to /v0/auth/authenticate, and the empty intents array is the
        // domain-separation invariant (this challenge can never move funds).
        let msg = build_jwt_auth_message("2026-06-12T00:00:00.000Z", "abc123");
        assert_eq!(
            msg,
            r#"{"deadline":"2026-06-12T00:00:00.000Z","intents":[],"signer_id":"abc123","external_app_data":{"configs":[{"type":"auth","expires_in":3153600000}]}}"#
        );
    }

    #[test]
    fn jwt_versioned_nonce_layout() {
        let salt = [0x11, 0x22, 0x33, 0x44];
        let random = [1, 2, 3, 4, 5, 6, 7];
        let nc = build_jwt_versioned_nonce(salt, 0x0A0B0C0D, 0x01020304, random);
        assert_eq!(&nc[0..4], &AUTH_NONCE_MAGIC); // magic
        assert_eq!(nc[4], 0); // reserved
        assert_eq!(&nc[5..9], &salt);
        assert_eq!(&nc[9..17], &0x0A0B0C0Du64.to_le_bytes());
        assert_eq!(&nc[17..25], &0x01020304u64.to_le_bytes());
        assert_eq!(&nc[25..32], &random);
    }

    #[test]
    fn trusted_kinds_trigger_generic_multisig_when_threshold_set() {
        // Owner control: a wallet with an approval threshold requires approval for Trusted ops
        // too (swap/confidential/cross_chain_withdraw/payment_check). The keystore signs the
        // coordinator-supplied artifact AFTER approval; approval bounds the op's token+amount,
        // while the off-chain destination stays coordinator-trusted (documented tradeoff).
        let policy: Policy = serde_json::from_str(
            r#"{"approval":{"threshold":{"required":2}},
                "capabilities":{"swap":{"allowed":true},"confidential":{"allowed":true},
                "cross_chain_withdraw":{"allowed":true},"payment_check":{"allowed":true}}}"#,
        )
        .unwrap();
        let ops = [
            Op::Swap { token_in: "a".into(), amount_in: "1".into(), token_out: "b".into(), min_out: "1".into() },
            Op::Confidential { flow: "withdraw".into(), to: Some("x".into()), amount: "1".into(), token: "near".into(), chain: Some("near".into()), token_out: None, min_amount_out: None },
            Op::CrossChainWithdraw { to: "0x".into(), amount: "1".into(), token: "nep141:usdt.tether-token.near".into(), chain: "ethereum".into() },
            Op::PaymentCheck { amount: "1".into(), token: "nep141:usdt.tether-token.near".into() },
        ];
        for op in &ops {
            assert!(op.triggers_generic_approval(), "Trusted must trigger generic approval: {:?}", op);
            assert!(matches!(evaluate(&policy, op, None, 0), Decision::RequiresApproval { .. }), "Trusted op must require approval on a multisig wallet: {:?}", op);
        }
        // Without an approval threshold the same ops are allowed by their capability (no approval).
        let no_threshold: Policy = serde_json::from_str(
            r#"{"capabilities":{"swap":{"allowed":true},"confidential":{"allowed":true},
                "cross_chain_withdraw":{"allowed":true},"payment_check":{"allowed":true}}}"#,
        )
        .unwrap();
        for op in &ops {
            assert!(matches!(evaluate(&no_threshold, op, None, 0), Decision::Allow), "Trusted op without threshold should allow: {:?}", op);
        }
        // Built fund-movers also trigger the threshold.
        assert!(Op::Transfer { to: "a".into(), amount: "1".into() }.triggers_generic_approval());
        assert!(Op::Withdraw { to: "a".into(), amount: "1".into(), token: "near".into() }.triggers_generic_approval());
        assert!(Op::IntentsTransfer { to: "a".into(), amount: "1".into(), token: "nep141:usdt.tether-token.near".into() }.triggers_generic_approval());
    }

    #[test]
    fn intents_transfer_is_built_whitelist_gated() {
        let op = Op::IntentsTransfer {
            to: "partner.near".into(),
            amount: "1000".into(),
            token: "nep141:usdt.tether-token.near".into() };
        // Built (keystore constructs the transfer intent → recipient can't be substituted).
        assert_eq!(bind_mode(&op), BindMode::Built);
        // Its OWN type — NOT folded into native `transfer` or `withdraw`.
        assert_eq!(op.primary_type(), "intents_transfer");
        assert_eq!(op.type_aliases(), &["intents_transfer"]);
        // Accessors expose the fund-moving fields for the whitelist + per-token limit gates.
        assert_eq!(op.token(), "nep141:usdt.tether-token.near");
        assert_eq!(op.amount(), Some("1000"));
        assert_eq!(op.destination(), Some("partner.near"));
        // No capability gate (catch-all `None`) → gated only by transaction_types + whitelist +
        // amount, exactly like Withdraw. A policy that allows `intents_transfer` to a whitelisted
        // `to` permits it; one that doesn't list the type denies it.
        let allow: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["intents_transfer"],"addresses":{"mode":"whitelist","list":["partner.near"]}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&allow, &op, None, 0), Decision::Allow));
        let bad_to = Op::IntentsTransfer { to: "evil.near".into(), amount: "1".into(), token: "nep141:usdt.tether-token.near".into() };
        assert!(matches!(evaluate(&allow, &bad_to, None, 0), Decision::Deny { .. }));
    }

    fn intents_storage_deposit_op() -> Op {
        Op::IntentsStorageDeposit {
            contract_id: "usdc.near".into(),
            account_id: "fresh.near".into(),
            amount: "1250000000000000000000".into(),
        }
    }

    /// Paying a receiver's storage from intents spends the intents balance, so only its
    /// own type permits it — never `call` or the legacy `storage_deposit`, which did not
    /// reach that balance; the token contract is the destination; the wNEAR is the token.
    #[test]
    fn intents_storage_deposit_is_permitted_by_its_own_type_only() {
        let op = intents_storage_deposit_op();
        assert_eq!(bind_mode(&op), BindMode::Built);
        assert_eq!(op.primary_type(), "intents_storage_deposit");
        assert_eq!(op.type_aliases(), &["intents_storage_deposit"]);
        assert_eq!(op.token(), "nep141:wrap.near");
        assert_eq!(op.amount(), Some("1250000000000000000000"));
        assert_eq!(op.destination(), Some("usdc.near"));
        assert!(op.triggers_generic_approval());
        assert_eq!(
            canonical_json(&op),
            r#"{"account_id":"fresh.near","amount":"1250000000000000000000","contract_id":"usdc.near","kind":"intents_storage_deposit"}"#
        );

        let own: Policy = serde_json::from_str(r#"{"rules":{"transaction_types":["intents_storage_deposit"]}}"#).unwrap();
        assert!(matches!(evaluate(&own, &op, None, 0), Decision::Allow));
        for allowed in [r#"["call"]"#, r#"["storage_deposit"]"#, r#"["call","transfer","intents_transfer","withdraw"]"#] {
            let p: Policy = serde_json::from_str(&format!(r#"{{"rules":{{"transaction_types":{allowed}}}}}"#)).unwrap();
            match evaluate(&p, &op, None, 0) {
                Decision::Deny { reason } => assert!(reason.contains("'intents_storage_deposit'"), "{reason}"),
                d => panic!("{allowed} permitted spending the intents balance on storage: {d:?}"),
            }
        }

        // The whitelist is held to the token contract, as for `/storage-deposit`.
        let listed: Policy = serde_json::from_str(r#"{"rules":{"addresses":{"mode":"whitelist","list":["usdc.near"]}}}"#).unwrap();
        assert!(matches!(evaluate(&listed, &op, None, 0), Decision::Allow));
        let unlisted: Policy = serde_json::from_str(r#"{"rules":{"addresses":{"mode":"whitelist","list":["fresh.near"]}}}"#).unwrap();
        assert!(matches!(evaluate(&unlisted, &op, None, 0), Decision::Deny { .. }));

        // A wNEAR per-transaction limit applies to it.
        let capped: Policy = serde_json::from_str(r#"{"rules":{"limits":{"per_transaction":{"nep141:wrap.near":"1000"}}}}"#).unwrap();
        assert!(matches!(evaluate(&capped, &op, None, 0), Decision::Deny { .. }));

        let frozen: Policy = serde_json::from_str(r#"{"frozen":true}"#).unwrap();
        assert!(!matches!(evaluate(&frozen, &op, None, 0), Decision::Allow));

        let multisig: Policy = serde_json::from_str(r#"{"approval":{"threshold":{"required":2},"approvers":[{"id":"a"},{"id":"b"}]}}"#).unwrap();
        assert!(matches!(evaluate(&multisig, &op, None, 0), Decision::RequiresApproval { .. }));
    }

    fn intents_call(method: &str) -> Op {
        Op::Call {
            to: "intents.near".into(),
            method: method.into(),
            args_base64: "e30=".into(),
            gas: "30000000000000".into(),
            deposit: "1".into(),
        }
    }

    /// SECURITY guard for the block at `INTENTS_CONTRACTS`: a call to the intents
    /// contract is refused unless the owner wrote `intents_call`, and `call` alone
    /// never opens it.
    #[test]
    fn intents_contract_calls_are_fenced() {
        let methods = ["add_public_key", "ft_withdraw", "mt_transfer", "native_withdraw", "disable_auth_by_predecessor_id"];
        let open_call: Policy = serde_json::from_str(r#"{"rules":{"transaction_types":["call"]}}"#).unwrap();
        let no_types: Policy = serde_json::from_str(r#"{}"#).unwrap();
        // Every other capability opened, as the keystore's stand-in for no policy does.
        let all_but: Policy = serde_json::from_str(
            r#"{"capabilities":{"raw_sign":{"allowed":true},"confidential":{"allowed":true},"payment_check":{"allowed":true},
                "swap":{"allowed":true},"cross_chain_withdraw":{"allowed":true},"limit_order":{"allowed":true}}}"#,
        )
        .unwrap();
        for m in methods {
            for (name, p) in [("call", &open_call), ("{}", &no_types), ("every other capability", &all_but)] {
                match evaluate(p, &intents_call(m), None, 0) {
                    Decision::Deny { reason } => assert!(reason.contains("intents_call"), "{reason}"),
                    d => panic!("{name} let a call to intents.near {m} through: {d:?}"),
                }
            }
        }
        for to in ["INTENTS.NEAR", " intents.near "] {
            let op = Op::Call { to: to.into(), method: "add_public_key".into(), args_base64: "e30=".into(), gas: "1".into(), deposit: "1".into() };
            assert!(matches!(evaluate(&open_call, &op, None, 0), Decision::Deny { .. }), "{to:?} passed");
        }

        // The owner opens it on purpose; `call` must be permitted as well.
        let opened: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["call"]},"capabilities":{"intents_call":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&opened, &intents_call("add_public_key"), None, 0), Decision::Allow));
        let opened_no_call: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["transfer"]},"capabilities":{"intents_call":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&opened_no_call, &intents_call("add_public_key"), None, 0), Decision::Deny { .. }));
        let with_approval: Policy = serde_json::from_str(
            r#"{"capabilities":{"intents_call":{"allowed":true,"requires_approval":true}},
                "approval":{"threshold":{"required":1},"approvers":[{"id":"a"}]}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&with_approval, &intents_call("ft_withdraw"), None, 0), Decision::RequiresApproval { .. }));

        // The gate-only deposit question is still answered; other contracts are untouched.
        assert!(matches!(evaluate(&open_call, &intents_call("cross_chain_deposit"), None, 0), Decision::Allow));
        let elsewhere = Op::Call { to: "usdc.near".into(), method: "ft_transfer".into(), args_base64: "e30=".into(), gas: "1".into(), deposit: "1".into() };
        assert!(matches!(evaluate(&open_call, &elsewhere, None, 0), Decision::Allow));
        for m in GATE_ONLY_INTENTS_METHODS {
            assert!(!methods.contains(m), "{m} is a real intents method and cannot be gate-only");
        }
    }

    fn transfer_msg(intents: serde_json::Value) -> String {
        json!({"signer_id": "me.near", "deadline": "2026-11-08T12:00:00Z", "intents": intents}).to_string()
    }

    /// SECURITY guard for the block above `TRUSTED_TRANSFER_FIELDS`: a Trusted artifact is
    /// one plain transfer or it is not signed — the account-control intents above all.
    #[test]
    fn a_trusted_artifact_is_one_plain_transfer() {
        let ok = transfer_msg(json!([{"intent":"transfer","receiver_id":"dep.near","tokens":{"nep141:usdc.near":"10"}}]));
        let t = parse_trusted_transfer(&ok).unwrap();
        assert_eq!((t.signer_id.as_str(), t.receiver_id.as_str(), t.token.as_str(), t.amount.as_str()),
                   ("me.near", "dep.near", "nep141:usdc.near", "10"));
        assert!(parse_trusted_transfer(&transfer_msg(json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"},"memo":null}]))).is_ok());

        for (why, intents) in [
            ("add_public_key", json!([{"intent":"add_public_key","public_key":"ed25519:x"}])),
            ("remove_public_key", json!([{"intent":"remove_public_key","public_key":"ed25519:x"}])),
            ("set_auth_by_predecessor_id", json!([{"intent":"set_auth_by_predecessor_id","enabled":true}])),
            ("auth_call", json!([{"intent":"auth_call","contract_id":"c.near","msg":""}])),
            ("ft_withdraw", json!([{"intent":"ft_withdraw","token":"usdc.near","receiver_id":"x","amount":"1"}])),
            // Only the kind differs from a transfer, so only the kind check can refuse it.
            ("another kind with a transfer's fields", json!([{"intent":"mt_withdraw","receiver_id":"d","tokens":{"t":"1"}}])),
            ("no kind at all", json!([{"receiver_id":"d","tokens":{"t":"1"}}])),
            ("a key beside a transfer", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"}},{"intent":"add_public_key","public_key":"ed25519:x"}])),
            ("two transfers", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"}},{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"}}])),
            ("no intents", json!([])),
            ("a memo", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"},"memo":"x"}])),
            ("an unread field", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"},"notification":{"msg":"x"}}])),
            ("two tokens", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":"1","u":"1"}}])),
            ("a numeric amount", json!([{"intent":"transfer","receiver_id":"d","tokens":{"t":1}}])),
        ] {
            assert!(parse_trusted_transfer(&transfer_msg(intents)).is_err(), "{why} would be signed");
        }
        for bad in ["not json", "{}", r#"{"intents":[]}"#, r#"{"signer_id":"me.near"}"#] {
            assert!(parse_trusted_transfer(bad).is_err(), "{bad} would be signed");
        }

        // A key twice, at any depth: the LAST copy is the one a Value keeps, so each
        // case puts the harmless copy last — a reader taking the first would execute
        // the other one.
        let t = r#"{"intent":"transfer","receiver_id":"d","tokens":{"t":"1"}}"#;
        for (why, dup) in [
            ("intents twice", format!(r#"{{"signer_id":"me.near","intents":[{{"intent":"add_public_key","public_key":"ed25519:x"}}],"intents":[{t}]}}"#)),
            ("signer twice", format!(r#"{{"signer_id":"victim.near","signer_id":"me.near","intents":[{t}]}}"#)),
            ("the kind twice", r#"{"signer_id":"me.near","intents":[{"intent":"add_public_key","intent":"transfer","receiver_id":"d","tokens":{"t":"1"}}]}"#.to_string()),
            ("the receiver twice", r#"{"signer_id":"me.near","intents":[{"intent":"transfer","receiver_id":"thief","receiver_id":"d","tokens":{"t":"1"}}]}"#.to_string()),
            ("the token twice", r#"{"signer_id":"me.near","intents":[{"intent":"transfer","receiver_id":"d","tokens":{"t":"999","t":"1"}}]}"#.to_string()),
        ] {
            match parse_trusted_transfer(&dup) {
                Err(e) => assert!(e.contains("twice"), "{why}: {e}"),
                Ok(t) => panic!("{why} would be signed as {t:?}"),
            }
        }
        assert!(parse_trusted_transfer(&format!(r#"{{"signer_id":"me.near","intents":[{t}]}} trailing"#)).is_err());
    }

    /// The transfer is held to the op the policy and the approvers judged.
    #[test]
    fn a_trusted_transfer_fits_its_op() {
        let t = |token: &str, amount: &str, signer: &str| TrustedTransfer {
            signer_id: signer.into(), receiver_id: "dep".into(), token: token.into(), amount: amount.into(), deadline: None,
        };
        let swap = Op::Swap { token_in: "nep141:usdc.near".into(), amount_in: "100".into(), token_out: "nep141:wrap.near".into(), min_out: "1".into() };
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "100", "me"), &swap, "me").is_ok());
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "99", "me"), &swap, "me").is_ok());
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "101", "me"), &swap, "me").is_err(), "more than authorised");
        assert!(trusted_transfer_fits_op(&t("nep141:btc.near", "100", "me"), &swap, "me").is_err(), "another token");
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "100", "them"), &swap, "me").is_err(), "another signer");
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "x", "me"), &swap, "me").is_err());

        // Native NEAR leaves the intents balance as wNEAR.
        let native = Op::CrossChainWithdraw { to: "0xabc".into(), amount: "5".into(), token: "native".into(), chain: "eth".into() };
        assert!(trusted_transfer_fits_op(&t("nep141:wrap.near", "5", "me"), &native, "me").is_ok());

        // The confidential balance names the same asset under the Private Treasury,
        // as in the unshield 1Click generated on mainnet; the amount bound is the same.
        let usdc = "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1";
        let shard = format!("imt:51e8f94d77b5e90dc9852ca6113771e11e8382ce69473a75e313e41665de7cbe:{usdc}");
        assert_eq!(confidential_token(usdc), shard);
        let unshield = Op::Confidential {
            flow: "unshield".into(), to: None, amount: "100000".into(), token: usdc.into(),
            chain: None, token_out: None, min_amount_out: None,
        };
        assert!(trusted_transfer_fits_op(&t(&shard, "100000", "me"), &unshield, "me").is_ok());
        assert!(trusted_transfer_fits_op(&t(&shard, "100001", "me"), &unshield, "me").is_err(), "more than authorised");
        let other_treasury = shard.replace("51e8f94d", "00000000");
        assert!(trusted_transfer_fits_op(&t(&other_treasury, "1", "me"), &unshield, "me").is_err(), "another treasury");
        let other_token = format!("imt:{PRIVATE_TREASURY_ACCOUNT_ID}:nep141:btc.near");
        assert!(trusted_transfer_fits_op(&t(&other_token, "1", "me"), &unshield, "me").is_err(), "another token");
        assert!(trusted_transfer_fits_op(&t(&format!("{shard}:x"), "1", "me"), &unshield, "me").is_err(), "a longer name");
        assert!(trusted_transfer_fits_op(&t(&format!("imt:{PRIVATE_TREASURY_ACCOUNT_ID}:"), "1", "me"), &unshield, "me").is_err());
        assert!(trusted_transfer_fits_op(&t(usdc, "100000", "me"), &unshield, "me").is_err(), "an unshield spends the confidential balance");
        // Every confidential flow but the shield spends the confidential balance, and
        // only its name; the shield (`deposit`) and an unknown flow the public one only.
        let flow = |name: &str| Op::Confidential {
            flow: name.into(), to: None, amount: "100000".into(), token: usdc.into(),
            chain: None, token_out: None, min_amount_out: None,
        };
        for name in ["unshield", "withdraw", "transfer", "swap"] {
            assert!(trusted_transfer_fits_op(&t(&shard, "100000", "me"), &flow(name), "me").is_ok(), "{name}");
            assert!(trusted_transfer_fits_op(&t(usdc, "100000", "me"), &flow(name), "me").is_err(), "{name} from the public balance");
        }
        for name in ["deposit", "shield", "something-new"] {
            assert!(trusted_transfer_fits_op(&t(usdc, "100000", "me"), &flow(name), "me").is_ok(), "{name}");
            assert!(trusted_transfer_fits_op(&t(&shard, "100000", "me"), &flow(name), "me").is_err(), "{name} from the confidential balance");
        }
        // An op the `confidential` capability does not judge never spends the
        // confidential balance: a swap, a cross-chain withdraw, a payment check.
        let swap_usdc = Op::Swap { token_in: usdc.into(), amount_in: "100000".into(), token_out: "nep141:wrap.near".into(), min_out: "1".into() };
        let bridge = Op::CrossChainWithdraw { to: "0xabc".into(), amount: "100000".into(), token: usdc.into(), chain: "base".into() };
        let check = Op::PaymentCheck { amount: "100000".into(), token: usdc.into() };
        for (why, op) in [("a swap", &swap_usdc), ("a cross-chain withdraw", &bridge), ("a payment check", &check)] {
            assert!(trusted_transfer_fits_op(&t(usdc, "100000", "me"), op, "me").is_ok(), "{why}");
            match trusted_transfer_fits_op(&t(&shard, "100000", "me"), op, "me") {
                Err(e) => assert!(e.contains("from the public balance"), "{why}: {e}"),
                Ok(()) => panic!("{why} would spend the confidential balance"),
            }
        }
        // A limit order paying out to the confidential balance (which the capability
        // judges) may be funded from either balance; any other order from the public one.
        let order = |to_type: RecipientType| Op::LimitOrder {
            to: "me".into(), to_type, amount: "200000".into(), token: usdc.into(),
            token_out: "nep141:wrap.near".into(), min_amount_out: "1".into(),
        };
        assert!(trusted_transfer_fits_op(&t(&shard, "200000", "me"), &order(RecipientType::ConfidentialIntents), "me").is_ok());
        assert!(trusted_transfer_fits_op(&t(usdc, "200000", "me"), &order(RecipientType::ConfidentialIntents), "me").is_ok());
        assert!(trusted_transfer_fits_op(&t(&shard, "200001", "me"), &order(RecipientType::ConfidentialIntents), "me").is_err());
        for to_type in [RecipientType::Intents, RecipientType::DestinationChain] {
            assert!(trusted_transfer_fits_op(&t(usdc, "200000", "me"), &order(to_type), "me").is_ok(), "{to_type:?}");
            assert!(trusted_transfer_fits_op(&t(&shard, "200000", "me"), &order(to_type), "me").is_err(), "{to_type:?} from the confidential balance");
        }
        // Native NEAR on the shard is wNEAR there too.
        let native_out = Op::Confidential {
            flow: "withdraw".into(), to: None, amount: "5".into(), token: "native".into(),
            chain: None, token_out: None, min_amount_out: None,
        };
        assert!(trusted_transfer_fits_op(
            &t(&format!("imt:{PRIVATE_TREASURY_ACCOUNT_ID}:nep141:wrap.near"), "5", "me"), &native_out, "me"
        ).is_ok());
        assert!(trusted_transfer_fits_op(
            &t(&format!("imt:{PRIVATE_TREASURY_ACCOUNT_ID}:nep141:wrap.near"), "5", "me"), &native, "me"
        ).is_err(), "a native cross-chain withdraw spends the public balance");

        // Only Trusted ops are signed over an artifact.
        let built = Op::Withdraw { to: "x".into(), amount: "5".into(), token: "nep141:usdc.near".into() };
        assert!(trusted_transfer_fits_op(&t("nep141:usdc.near", "5", "me"), &built, "me").is_err());
    }

    /// The amount is the caller's contract's answer, so it is capped where it is read.
    #[test]
    fn an_intents_storage_deposit_pays_at_most_the_standard_minimum() {
        assert_eq!(INTENTS_STORAGE_DEPOSIT_MAX, 1_250_000_000_000_000_000_000);
        assert_eq!(intents_storage_deposit_amount("1250000000000000000000"), Ok(INTENTS_STORAGE_DEPOSIT_MAX));
        assert_eq!(intents_storage_deposit_amount("1"), Ok(1));
        for bad in ["1250000000000000000001", "0", "", "-1", "1e21", "340282366920938463463374607431768211456"] {
            assert!(intents_storage_deposit_amount(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn swap_is_default_deny_capability_even_without_transaction_types() {
        // The closed hole: gating Swap only via `transaction_types` left it UNGATED when
        // that field was absent. As a capability it is default-DENY regardless.
        let op = Op::Swap {
            token_in: "nep141:wrap.near".into(),
            amount_in: "1".into(),
            token_out: "nep141:usdt.tether-token.near".into(),
            min_out: "1".into() };
        // No transaction_types, no capabilities → DENY (previously this allowed).
        let bare: Policy = serde_json::from_str(r#"{"rules":{}}"#).unwrap();
        assert!(matches!(evaluate(&bare, &op, None, 0), Decision::Deny { .. }));
        // Even an entirely empty policy object → DENY.
        let empty: Policy = serde_json::from_str(r#"{}"#).unwrap();
        assert!(matches!(evaluate(&empty, &op, None, 0), Decision::Deny { .. }));
        // Capability enabled → Allow.
        let ok: Policy =
            serde_json::from_str(r#"{"capabilities":{"swap":{"allowed":true}}}"#).unwrap();
        assert!(matches!(evaluate(&ok, &op, None, 0), Decision::Allow));
    }

    #[test]
    fn payment_check_is_default_deny_capability_no_whitelist() {
        // Trusted by KIND, carries no destination (the claimable-link escrow defeats a
        // `to` whitelist), gated by the default-DENY `payment_check` capability + amount.
        let op = Op::PaymentCheck { amount: "5".into(), token: "nep141:usdt.tether-token.near".into() };
        assert_eq!(op.type_aliases(), &["payment_check"]);
        assert_eq!(op.destination(), None);
        assert_eq!(op.amount(), Some("5"));
        assert_eq!(op.token(), "nep141:usdt.tether-token.near");
        assert_eq!(bind_mode(&op), BindMode::Trusted);
        // Trusted and fund-moving: it faces the generic threshold like every other kind that
        // moves money, and its default-DENY capability + per-transaction amount cap besides.
        assert!(op.triggers_generic_approval());

        // Capability absent → default-DENY even if the type is allowed.
        let no_cap: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["payment_check"]}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&no_cap, &op, None, 0), Decision::Deny { .. }));

        // Capability enabled + within the per-token amount limit → Allow.
        let policy: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["payment_check"],
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}},
                "capabilities":{"payment_check":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&policy, &op, None, 0), Decision::Allow));

        // Over the amount limit → Deny.
        let over = Op::PaymentCheck { amount: "50".into(), token: "nep141:usdt.tether-token.near".into() };
        assert!(matches!(evaluate(&policy, &over, None, 0), Decision::Deny { .. }));
    }

    #[test]
    fn a_limit_order_is_gated_as_the_exit_it_can_become() {
        // The case this capability exists for: a SELL priced THROUGH the market fills at
        // once, so "limit order" is not a gentler thing than a withdrawal — it is one,
        // with a delay the owner does not control. It therefore carries a destination and
        // is gated on it, not merely on being allowed to trade.
        let op = Op::LimitOrder {
            to: "0xRecipient".into(),
            to_type: RecipientType::DestinationChain,
            amount: "5".into(),
            token: "nep141:usdt.tether-token.near".into(),
            token_out: "nep141:wrap.near".into(),
            min_amount_out: "1".into(),
        };
        assert_eq!(op.type_aliases(), &["limit_order"]);
        assert_eq!(op.destination(), Some("0xRecipient"));
        assert_eq!(op.amount(), Some("5"));
        assert_eq!(op.token(), "nep141:usdt.tether-token.near");
        // The deposit address exists only after the order does, so the op cannot be Built.
        assert_eq!(bind_mode(&op), BindMode::Trusted);
        assert!(op.triggers_generic_approval());

        // Absent from the policy → denied, like every capability that moves funds out.
        let no_cap: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["limit_order"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]},
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&no_cap, &op, None, 0), Decision::Deny { .. }));

        // Neither `swap` nor `cross_chain_withdraw` stands in for it: resting an order that
        // pays out unattended is its own permission.
        for other in ["swap", "cross_chain_withdraw"] {
            let borrowed: Policy = serde_json::from_str(&format!(
                r#"{{"rules":{{"transaction_types":["limit_order","{other}"],
                    "addresses":{{"mode":"whitelist","list":["0xRecipient"]}},
                    "limits":{{"per_transaction":{{"nep141:usdt.tether-token.near":"10"}}}}}},
                    "capabilities":{{"{other}":{{"allowed":true}}}}}}"#
            ))
            .unwrap();
            assert!(
                matches!(evaluate(&borrowed, &op, None, 0), Decision::Deny { .. }),
                "{other} must not stand in for limit_order",
            );
        }

        // Opted in, whitelisted destination, within the amount limit → Allow.
        let policy: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["limit_order"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]},
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}},
                "capabilities":{"limit_order":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&policy, &op, None, 0), Decision::Allow));

        // The capability does NOT excuse the destination: an order paying somewhere the
        // owner never listed is refused even when limit orders are permitted. This is the
        // whole point — the price is the caller's, the payout address must be the owner's.
        let elsewhere = Op::LimitOrder {
            to: "0xSomeoneElse".into(),
            to_type: RecipientType::DestinationChain,
            amount: "5".into(),
            token: "nep141:usdt.tether-token.near".into(),
            token_out: "nep141:wrap.near".into(),
            min_amount_out: "1".into(),
        };
        assert!(matches!(evaluate(&policy, &elsewhere, None, 0), Decision::Deny { .. }));

        // Nor the amount limit.
        let too_big = Op::LimitOrder {
            to: "0xRecipient".into(),
            to_type: RecipientType::DestinationChain,
            amount: "50".into(),
            token: "nep141:usdt.tether-token.near".into(),
            token_out: "nep141:wrap.near".into(),
            min_amount_out: "1".into(),
        };
        assert!(matches!(evaluate(&policy, &too_big, None, 0), Decision::Deny { .. }));

        // A frozen wallet rests nothing new. (What it cannot do is unwind an order that is
        // already resting — that is a cancel, not a policy decision.)
        let frozen: Policy = serde_json::from_str(
            r#"{"frozen":true,"rules":{"transaction_types":["limit_order"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]}},
                "capabilities":{"limit_order":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&frozen, &op, None, 0), Decision::Frozen));
    }

    #[test]
    fn an_evm_address_is_the_same_address_in_any_letter_case() {
        let lower = "0x52908400098527886e0f7030069857d2e4169ee7";
        let eip55 = "0x52908400098527886E0F7030069857D2E4169EE7";
        let op = |to: &str| Op::Withdraw { to: to.into(), amount: "1".into(), token: "t".into() };
        let policy = |mode: &str, listed: &str| -> Policy {
            serde_json::from_value(json!({"rules":{"addresses":{"mode":mode,"list":[listed]}}})).unwrap()
        };

        // The bypass this closes: a blacklisted address spelt in another case.
        for (listed, sent) in [(lower, eip55), (eip55, lower), (lower, lower)] {
            assert!(
                matches!(evaluate(&policy("blacklist", listed), &op(sent), None, 0), Decision::Deny { .. }),
                "blacklist {listed} let {sent} through",
            );
            assert!(matches!(evaluate(&policy("whitelist", listed), &op(sent), None, 0), Decision::Allow));
        }

        // Nothing else is folded.
        assert!(same_address("bob.near", "bob.near"));
        assert!(!same_address("bob.near", "Bob.near"));
        // Base58 is case-sensitive: these are two different Solana accounts.
        assert!(!same_address("7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV", "7ecdhsygxxyscszyep35khn8vvw3svaulktzxwcfltv"));
        // Only the exact EVM shape, on BOTH sides: wrong length, no prefix, non-hex.
        assert!(!same_address("0xABC", "0xabc"));
        assert!(!same_address(&lower[2..], &eip55[2..]));
        assert!(!same_address("0xZZ908400098527886e0f7030069857d2e4169ee7", "0xzz908400098527886e0f7030069857d2e4169ee7"));
        // A different address stays different.
        assert!(!same_address(lower, "0x52908400098527886e0f7030069857d2e4169ee8"));
    }

    #[test]
    fn the_hash_an_approver_signs_is_pinned_to_a_vector_the_dashboard_shares() {
        // The dashboard hashes the canonical string in the browser before an approver
        // signs (`test/approval-hash.test.mjs` carries this same pair). If the canonical
        // form or the hash ever changes, both sides must fail together, not one.
        let op = Op::LimitOrder {
            to: "me".into(),
            to_type: RecipientType::Intents,
            amount: "5".into(),
            token: "nep141:wrap.near".into(),
            token_out: "nep141:usdc.near".into(),
            min_amount_out: "1".into(),
        };
        assert_eq!(
            canonical_json(&op),
            r#"{"amount":"5","kind":"limit_order","min_amount_out":"1","to":"me","to_type":"intents","token":"nep141:wrap.near","token_out":"nep141:usdc.near"}"#
        );
        assert_eq!(request_hash(&op), "78e16d304ba33901ea4a41eef1abd675e8a9d33ae0edb489e90158ffa9ad5491");
    }

    #[test]
    fn a_limit_order_is_not_a_way_onto_the_confidential_shard() {
        let op = |to_type: &str| Op::LimitOrder {
            to: "me".into(),
            to_type: serde_json::from_value(json!(to_type)).expect("a recipient type"),
            amount: "5".into(),
            token: "nep141:wrap.near".into(),
            token_out: "nep141:usdc.near".into(),
            min_amount_out: "1".into(),
        };
        let policy = |caps: &str| -> Policy {
            serde_json::from_str(&format!(
                r#"{{"rules":{{"transaction_types":["limit_order"]}},"capabilities":{caps}}}"#
            ))
            .unwrap()
        };

        // Limit orders permitted, confidential never mentioned: the plain intents
        // balance is fine, the confidential shard is not.
        let orders_only = policy(r#"{"limit_order":{"allowed":true}}"#);
        assert!(matches!(evaluate(&orders_only, &op("intents"), None, 0), Decision::Allow));
        assert!(matches!(evaluate(&orders_only, &op("destination_chain"), None, 0), Decision::Allow));
        assert!(matches!(evaluate(&orders_only, &op("confidential_intents"), None, 0), Decision::Deny { .. }));

        // Both permitted → allowed.
        let both = policy(r#"{"limit_order":{"allowed":true},"confidential":{"allowed":true}}"#);
        assert!(matches!(evaluate(&both, &op("confidential_intents"), None, 0), Decision::Allow));

        // `confidential` alone does not stand in for `limit_order`.
        let conf_only = policy(r#"{"confidential":{"allowed":true}}"#);
        assert!(matches!(evaluate(&conf_only, &op("confidential_intents"), None, 0), Decision::Deny { .. }));

        // The confidential capability's own approval demand applies to the order — seen
        // here fail-closed, on a policy with no approvers to ask — and only to an order
        // that goes there.
        let conf_approval = policy(
            r#"{"limit_order":{"allowed":true},"confidential":{"allowed":true,"requires_approval":true}}"#,
        );
        assert!(matches!(evaluate(&conf_approval, &op("confidential_intents"), None, 0), Decision::Deny { .. }));
        assert!(matches!(evaluate(&conf_approval, &op("intents"), None, 0), Decision::Allow));

        // No other spelling of it exists: a value that is not one of the three does not
        // parse, so an op carrying it never reaches the engine at all.
        for bad in ["CONFIDENTIAL_INTENTS", "confidential-intents", "Intents", "", "origin_chain"] {
            let raw = json!({"kind":"limit_order","to":"me","to_type":bad,"amount":"5",
                "token":"a","token_out":"b","min_amount_out":"1"});
            assert!(serde_json::from_value::<Op>(raw).is_err(), "{bad:?} parsed as a recipient type");
        }
        assert!(canonical_json(&op("confidential_intents")).contains(r#""to_type":"confidential_intents""#));

        // The terms approvers sign say which kind of place `to` is.
        assert_ne!(canonical_json(&op("intents")), canonical_json(&op("destination_chain")));
    }

    #[test]
    fn cross_chain_withdraw_is_default_deny_own_type() {
        // Trusted by KIND. Gated by its OWN `cross_chain_withdraw` type (NOT folded into
        // `withdraw`): an owner must explicitly opt in, since cross-chain is the riskiest,
        // irreversible exit. Within an opted-in policy the `to` whitelist + amount limit
        // still apply, at check AND sign.
        let op = Op::CrossChainWithdraw {
            to: "0xRecipient".into(),
            amount: "5".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: "ethereum".into() };
        assert_eq!(op.type_aliases(), &["cross_chain_withdraw"]);
        assert_eq!(op.destination(), Some("0xRecipient"));
        assert_eq!(op.amount(), Some("5"));
        assert_eq!(op.token(), "nep141:usdt.tether-token.near");
        // Trusted, but participates in the generic threshold (owner control): a wallet with an
        // approval threshold requires approval; without one it resolves via its capability.
        assert!(op.triggers_generic_approval());

        // A withdraw-only policy does NOT permit cross-chain (default-DENY / opt-in).
        let withdraw_only: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["withdraw","intents_withdraw"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]},
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&withdraw_only, &op, None, 0), Decision::Deny { .. }));

        // Even with the type listed, the default-DENY capability must be opted in too.
        let type_only: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["cross_chain_withdraw"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]},
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&type_only, &op, None, 0), Decision::Deny { .. }));

        // Opted-in (type + capability) + whitelisted destination + within per_transaction → Allow.
        let policy: Policy = serde_json::from_str(
            r#"{"rules":{"transaction_types":["cross_chain_withdraw"],
                "addresses":{"mode":"whitelist","list":["0xRecipient"]},
                "limits":{"per_transaction":{"nep141:usdt.tether-token.near":"10"}}},
                "capabilities":{"cross_chain_withdraw":{"allowed":true}}}"#,
        )
        .unwrap();
        assert!(matches!(evaluate(&policy, &op, None, 0), Decision::Allow));

        // The closed hole: NO transaction_types (valid shape) must STILL deny (capability gate),
        // mirroring swap — not fall through to Allow on the riskiest exit.
        let bare: Policy = serde_json::from_str(r#"{"rules":{}}"#).unwrap();
        assert!(matches!(evaluate(&bare, &op, None, 0), Decision::Deny { .. }));
        let empty: Policy = serde_json::from_str(r#"{}"#).unwrap();
        assert!(matches!(evaluate(&empty, &op, None, 0), Decision::Deny { .. }));

        // Over the per_transaction cap → Deny.
        let over = Op::CrossChainWithdraw {
            to: "0xRecipient".into(),
            amount: "50".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: "ethereum".into() };
        assert!(matches!(evaluate(&policy, &over, None, 0), Decision::Deny { .. }));

        // Destination not on the whitelist → Deny.
        let bad_to = Op::CrossChainWithdraw {
            to: "0xAttacker".into(),
            amount: "1".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: "ethereum".into() };
        assert!(matches!(evaluate(&policy, &bad_to, None, 0), Decision::Deny { .. }));
    }

    #[test]
    fn canonical_json_sorts_keys_and_is_stable() {
        let op = Op::Transfer { to: "a.near".into(), amount: "1000".into() };
        // keys sorted: amount, kind, to
        assert_eq!(canonical_json(&op), r#"{"amount":"1000","kind":"transfer","to":"a.near"}"#);
        // hash reproduces from a JSON round-trip (different field order on the wire).
        let reparsed: Op = serde_json::from_str(r#"{"to":"a.near","amount":"1000","kind":"transfer"}"#).unwrap();
        assert_eq!(request_hash(&op), request_hash(&reparsed));
    }

    // ----- policy lock: Op::PolicyUpdate, policy_canonical_hash, lock_is_satisfiable -----

    fn policy_update_op() -> Op {
        Op::PolicyUpdate {
            wallet_pubkey: format!("ed25519:{}", "ab".repeat(32)),
            policy_hash: "cd".repeat(32),
            version: 3,
            locked: true,
            unfreeze: true,
            replaces_updated_at: "1800000000123456789".into(),
            caller: "alice.near".into(),
        }
    }

    /// The hash the approvers sign is a fixture: a change here breaks every
    /// vote already cast on a pending policy update.
    #[test]
    fn a_policy_update_hashes_to_its_fixture() {
        let op = policy_update_op();
        assert_eq!(
            canonical_json(&op),
            r#"{"caller":"alice.near","kind":"policy_update","locked":true,"policy_hash":"PH","replaces_updated_at":"1800000000123456789","unfreeze":true,"version":3,"wallet_pubkey":"ed25519:WP"}"#
                .replace("PH", &"cd".repeat(32))
                .replace("WP", &"ab".repeat(32))
        );
        assert_eq!(request_hash(&op), "1cfa2f597ded00383d4b29be386b39604cc892450f822a6305de6ed6fbdfcd81");
        let reparsed: Op = serde_json::from_str(&canonical_json(&op)).unwrap();
        assert_eq!(reparsed, op);
    }

    #[test]
    fn a_policy_update_is_its_own_kind_and_never_a_fund_op() {
        let op = policy_update_op();
        assert_eq!(bind_mode(&op), BindMode::PolicyUpdate);
        assert_eq!(op.type_aliases(), &["policy_update"]);
        assert!(!op.triggers_generic_approval());
        assert_eq!(op.amount(), None);
        assert_eq!(op.destination(), None);
    }

    /// No rule lets a policy update through `evaluate`: not a `transaction_types`
    /// that names it, not an `excluded_types`, not a threshold — and a frozen
    /// wallet answers Deny, not Frozen, because the refusal comes first.
    #[test]
    fn a_policy_update_is_refused_by_evaluate_whatever_the_policy_says() {
        let op = policy_update_op();
        let open = Policy::default();
        let naming_it = policy_from(json!({ "rules": { "transaction_types": ["policy_update"] } }));
        let excluding_it = policy_from(json!({
            "approval": { "threshold": 2, "approvers": [{"id": "a"}], "excluded_types": ["policy_update"] }
        }));
        let frozen = policy_from(json!({ "frozen": true }));
        for (name, policy) in [("open", &open), ("naming", &naming_it), ("excluding", &excluding_it), ("frozen", &frozen)] {
            match evaluate(policy, &op, None, 0) {
                Decision::Deny { reason } => assert!(reason.contains("sign-policy"), "{name}: {reason}"),
                d => panic!("{name}: expected Deny, got {d:?}"),
            }
        }
    }

    #[test]
    fn approval_locked_parses_and_defaults_to_none() {
        let p = policy_from(json!({ "approval": { "threshold": 2, "approvers": [{"id": "a"}], "locked": true } }));
        assert_eq!(p.approval.as_ref().unwrap().locked, Some(true));
        let p = policy_from(json!({ "approval": { "threshold": 2 } }));
        assert_eq!(p.approval.as_ref().unwrap().locked, None);
        // Absent stays absent on the wire: a policy that never set it is not rewritten with it.
        let text = serde_json::to_string(&p).unwrap();
        assert!(!text.contains("locked"), "{text}");
    }

    #[test]
    fn policy_hash_ignores_key_order_and_whitespace_and_sees_a_changed_value() {
        let a: serde_json::Value = serde_json::from_str(
            r#"{"version":1,"frozen":false,"rules":{"transaction_types":["transfer"]},"approval":{"threshold":{"required":2},"approvers":[{"id":"carol.testnet"},{"id":"daniel.testnet"}],"locked":true},"admin_quorum":null}"#,
        ).unwrap();
        let b: serde_json::Value = serde_json::from_str(
            "{ \"admin_quorum\": null, \"approval\": { \"locked\": true, \"approvers\": [ {\"id\": \"carol.testnet\"}, {\"id\": \"daniel.testnet\"} ], \"threshold\": { \"required\": 2 } },\n \"rules\": { \"transaction_types\": [ \"transfer\" ] }, \"frozen\": false, \"version\": 1 }",
        ).unwrap();
        assert_eq!(policy_canonical_hash(&a), policy_canonical_hash(&b));
        assert_eq!(policy_canonical_hash_hex(&a), "149d7d885307be69f752a8bbdc2a5578540958273ea986c7024ee24d8aeea7bf");
        let mut c = a.clone();
        c["approval"]["threshold"]["required"] = json!(1);
        assert_ne!(policy_canonical_hash(&a), policy_canonical_hash(&c));
        // A re-serialised Value hashes the same: what the coordinator gets from
        // decrypt-policy and what the keystore parsed from the blob agree.
        let round: serde_json::Value = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(policy_canonical_hash(&a), policy_canonical_hash(&round));
    }

    #[test]
    fn a_lock_needs_a_quorum_somebody_can_meet() {
        let ok = |v: serde_json::Value| lock_is_satisfiable(&policy_from(v));
        assert!(ok(json!({})).is_ok());
        assert!(ok(json!({ "approval": { "threshold": 5 } })).is_ok(), "not locked: anything goes");
        assert!(ok(json!({ "approval": { "locked": false, "threshold": 5 } })).is_ok());
        assert!(ok(json!({ "approval": { "locked": true, "threshold": 2, "approvers": [{"id": "a"}, {"id": "b"}] } })).is_ok());
        assert!(ok(json!({ "approval": { "locked": true, "threshold": {"required": 1}, "approvers": [{"id": "a"}] } })).is_ok());

        let err = |v: serde_json::Value| ok(v).expect_err("must be refused");
        assert!(err(json!({ "approval": { "locked": true } })).contains("threshold"));
        assert!(err(json!({ "approval": { "locked": true, "approvers": [{"id": "a"}] } })).contains("threshold"));
        assert!(err(json!({ "approval": { "locked": true, "threshold": 0, "approvers": [{"id": "a"}] } })).contains("at least 1"));
        assert!(err(json!({ "approval": { "locked": true, "threshold": 1 } })).contains("approvers"));
        assert!(err(json!({ "approval": { "locked": true, "threshold": 1, "approvers": [] } })).contains("approvers"));
        // An approver without an id cannot vote and does not count.
        assert!(err(json!({ "approval": { "locked": true, "threshold": 1, "approvers": [{"role": "x"}, {"id": "  "}] } })).contains("approvers"));
        assert!(err(json!({ "approval": { "locked": true, "threshold": 3, "approvers": [{"id": "a"}, {"id": "b"}] } })).contains("never be lifted"));
        // The deployed default: `{"required": null}` means 2.
        assert!(err(json!({ "approval": { "locked": true, "threshold": {}, "approvers": [{"id": "a"}] } })).contains("threshold 2"));
        // One voter listed twice is one voter.
        assert!(err(json!({ "approval": { "locked": true, "threshold": 2, "approvers": [{"id": "a"}, {"id": "a"}, {"id": " a "}] } })).contains("only 1 distinct"));
        assert!(ok(json!({ "approval": { "locked": true, "threshold": 2, "approvers": [{"id": "a"}, {"id": "a"}, {"id": "b"}] } })).is_ok());
    }

    #[test]
    fn a_lock_keeps_its_controller_out_of_its_approvers() {
        let check = |v: serde_json::Value| lock_excludes_controller(&policy_from(v), "owner.testnet");
        assert!(check(json!({})).is_ok());
        assert!(
            check(json!({ "approval": { "threshold": 1, "approvers": [{"id": "owner.testnet"}] } })).is_ok(),
            "not locked: the controller decides alone anyway"
        );
        assert!(check(json!({ "approval": { "locked": true, "threshold": 1, "approvers": [{"id": "x.testnet"}] } })).is_ok());
        for approvers in [
            json!([{"id": "owner.testnet"}]),
            json!([{"id": "x.testnet"}, {"id": " owner.testnet ", "pubkey": "ed25519:abc"}]),
        ] {
            let err = check(json!({ "approval": { "locked": true, "threshold": 1, "approvers": approvers } }))
                .expect_err("the controller among a lock's approvers");
            assert!(err.contains("owner.testnet") && err.contains("approvers other than"), "{err}");
        }
        // Any other account is the owner's choice, a sub-account of the controller included.
        for other in ["x.owner.testnet", "notowner.testnet"] {
            assert!(check(json!({ "approval": { "locked": true, "threshold": 1, "approvers": [{"id": other}] } })).is_ok(), "{other}");
        }
        // The controller is named by the caller, trimmed like an approver id.
        assert!(lock_excludes_controller(
            &policy_from(json!({ "approval": { "locked": true, "threshold": 1, "approvers": [{"id": "owner.testnet"}] } })),
            " owner.testnet "
        )
        .is_err());
    }

    /// A lock does not hold next to raw signing on the NEAR key.
    #[test]
    fn a_lock_cannot_leave_raw_signing_on_near_open() {
        let locked = json!({ "threshold": 1, "approvers": [{"id": "a"}], "locked": true });
        let err = |caps: serde_json::Value| {
            lock_is_satisfiable(&policy_from(json!({ "approval": locked, "capabilities": caps })))
                .expect_err("raw on near under a lock must be refused")
        };
        assert!(err(json!({ "raw_sign": { "allowed": true, "chains": ["solana", "NEAR"] } })).contains("raw signing"));
        assert!(err(json!({ "raw_sign": { "allowed": true, "chains": [" near "] } })).contains("raw signing"));
        let ok = |caps: serde_json::Value| {
            lock_is_satisfiable(&policy_from(json!({ "approval": locked, "capabilities": caps }))).is_ok()
        };
        assert!(ok(json!({})));
        assert!(ok(json!({ "raw_sign": { "allowed": false } })));
        assert!(ok(json!({ "raw_sign": { "allowed": true, "chains": ["solana"] } })));
        // No list opens every chain but near, so it leaves the lock standing.
        assert!(ok(json!({ "raw_sign": { "allowed": true } })));
        // Unlocked: the owner's choice.
        assert!(lock_is_satisfiable(&policy_from(json!({
            "approval": { "threshold": 1, "approvers": [{"id": "a"}] },
            "capabilities": { "raw_sign": { "allowed": true } }
        })))
        .is_ok());

        // And a stored locked policy that somehow has it open still refuses the op.
        let stored = policy_from(json!({ "approval": locked, "capabilities": { "raw_sign": { "allowed": true, "chains": ["near", "solana"] } } }));
        let near = Op::Raw { chain: "near".into(), payload_hash: "00".repeat(32), label: None };
        match evaluate(&stored, &near, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("locked"), "{reason}"),
            d => panic!("expected Deny, got {d:?}"),
        }
        let solana = Op::Raw { chain: "solana".into(), payload_hash: "00".repeat(32), label: None };
        assert_eq!(evaluate(&stored, &solana, None, 0), Decision::Allow, "the lock is about the NEAR key");
    }

    #[test]
    fn no_policy_allows() {
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        assert_eq!(evaluate(&Policy::default(), &op, None, 0), Decision::Allow);
    }

    #[test]
    fn frozen_rejects() {
        let policy = policy_from(json!({ "frozen": true }));
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Frozen);
    }

    #[test]
    fn transaction_type_not_allowed() {
        let policy = policy_from(json!({ "rules": { "transaction_types": ["transfer"] } }));
        let op = Op::Delete { beneficiary: "a.near".into() };
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
    }

    #[test]
    fn withdraw_matches_legacy_intents_withdraw_type() {
        let policy = policy_from(json!({ "rules": { "transaction_types": ["intents_withdraw"] } }));
        let op = Op::Withdraw { to: "a.near".into(), amount: "1".into(), token: "near".into() };
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
    }

    #[test]
    fn per_transaction_limit_stateless() {
        let policy = policy_from(json!({
            "rules": { "limits": { "per_transaction": { "native": "100" } } }
        }));
        let under = Op::Transfer { to: "a.near".into(), amount: "100".into() };
        let over = Op::Transfer { to: "a.near".into(), amount: "101".into() };
        assert_eq!(evaluate(&policy, &under, None, 0), Decision::Allow);
        match evaluate(&policy, &over, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
    }

    #[test]
    fn daily_limit_skipped_without_usage_enforced_with_usage() {
        let policy = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "100" } } }
        }));
        let op = Op::Transfer { to: "a.near".into(), amount: "60".into() };
        // keystore (usage=None): stateful clause skipped → Allow.
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
        // coordinator (usage=Some): 60 already spent + 60 > 100 → Deny.
        let mut usage = Usage::default();
        usage.daily.insert("native".into(), 60);
        match evaluate(&policy, &op, Some(&usage), 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
        // Under the cap → Allow.
        let mut usage2 = Usage::default();
        usage2.daily.insert("native".into(), 30);
        assert_eq!(evaluate(&policy, &op, Some(&usage2), 0), Decision::Allow);
    }

    #[test]
    fn whitelist_blocks_non_listed_destination() {
        let policy = policy_from(json!({
            "rules": { "addresses": { "mode": "whitelist", "list": ["good.near"] } }
        }));
        let bad = Op::Transfer { to: "evil.near".into(), amount: "1".into() };
        let good = Op::Transfer { to: "good.near".into(), amount: "1".into() };
        match evaluate(&policy, &bad, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
        assert_eq!(evaluate(&policy, &good, None, 0), Decision::Allow);
    }

    /// A whitelist of the accounts an owner means to PAY kills the fund lane,
    /// and the refusal names an account they never listed as a payee.
    ///
    /// The rule is deliberate — a `w_execute_extension` continues through the
    /// scalar gates after its decoded effects pass, and there the OUTER
    /// destination is judged too. What is pinned here is that the sentence says
    /// so, so the owner can act on it instead of auditing a correct list — and
    /// that it stops short of claiming whose account that destination is, which
    /// this engine cannot know.
    #[test]
    fn a_refusal_that_names_the_outer_destination_says_it_is_judged_too() {
        let policy = policy_from(json!({
            "rules": {
                "transaction_types": ["call", "transfer"],
                "addresses": { "mode": "whitelist", "list": ["payee.near"] }
            }
        }));
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"payee.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(
                    reason.contains("agent.tla"),
                    "the refusal names the account it refused: {reason}"
                );
                assert!(
                    reason.contains("outer destination") && reason.contains("addresses"),
                    "and says the outer destination is judged too, and what to put in the \
                     policy: {reason}"
                );
                // The engine holds no binding and the caller picks `receiver_id`, so an
                // extension call can be aimed at a third contract and reach exactly this
                // refusal. A sentence calling THAT account the wallet's own door would have
                // the owner whitelist a stranger on our advice.
                assert!(
                    !reason.contains("this is the account"),
                    "and does not assert whose account it is: {reason}"
                );
            }
            d => panic!("the outer destination still faces the whitelist, got {d:?}"),
        }
    }

    /// The same for the token gate: a call is `native` because that is what a
    /// call's deposit is denominated in, so narrowing `allowed_tokens` to one
    /// fungible token stops native spending on the lane — correctly, and
    /// unreadably until the sentence says which call it is talking about.
    #[test]
    fn a_token_refusal_on_the_lane_explains_why_a_call_is_native() {
        let policy = policy_from(json!({
            "rules": {
                "transaction_types": ["call", "transfer"],
                "addresses": { "mode": "none", "list": [] },
                "allowed_tokens": ["usdc.near"]
            }
        }));
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"payee.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(
                    reason.contains("native"),
                    "the refusal names the token it refused: {reason}"
                );
                assert!(
                    reason.contains("denominated in NEAR") && reason.contains("`*`"),
                    "and explains why a call is native at all, and what to allow: {reason}"
                );
                assert!(
                    !reason.contains("marker"),
                    "and does NOT promise the deposit is a marker — the caller picks it and \
                     it is metered: {reason}"
                );
            }
            d => panic!("the outer call's token still faces the allowlist, got {d:?}"),
        }
    }

    /// The third member of the same family, and the one an owner is most likely
    /// to write: `transaction_types: ["transfer"]` describes exactly what they
    /// want the agent to do, and refuses the only lane that does it.
    #[test]
    fn a_type_refusal_on_the_lane_says_the_lane_is_a_call() {
        let policy = policy_from(json!({
            "rules": {
                "transaction_types": ["transfer"],
                "addresses": { "mode": "none", "list": [] }
            }
        }));
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"payee.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(
                    reason.contains("call"),
                    "the refusal names the type it refused: {reason}"
                );
                assert!(
                    reason.contains("transaction_types") && reason.contains("bound wallet"),
                    "and says a bound wallet's lane IS a call, and what to list: {reason}"
                );
            }
            d => panic!("the outer op is a call and `call` is not permitted, got {d:?}"),
        }
    }

    /// The control, and the reason both notes are derived from the OP rather
    /// than bolted onto every refusal: an ordinary transfer has no door, and a
    /// sentence about extension lanes in ITS refusal would be noise the owner
    /// cannot use.
    #[test]
    fn an_ordinary_refusal_says_nothing_about_doors() {
        let policy = policy_from(json!({
            "rules": {
                "addresses": { "mode": "whitelist", "list": ["payee.near"] },
                "allowed_tokens": ["usdc.near"]
            }
        }));
        let op = Op::Transfer { to: "stranger.near".into(), amount: "1".into() };
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => assert!(
                !reason.contains("door") && !reason.contains("w_execute_extension"),
                "an ordinary refusal must not explain a lane it never used: {reason}"
            ),
            d => panic!("a stranger is not in the whitelist, got {d:?}"),
        }
    }

    /// A mode neither path recognises turns the address rule OFF, on both.
    ///
    /// This was the behaviour, and it was fail-OPEN: `"mode": "allowlist"` —
    /// a plausible spelling of the word — silently stopped filtering anything,
    /// while the policy on screen still listed the addresses it was no longer
    /// enforcing. Nothing anywhere said so, and the owner's only symptom would
    /// have been a payment that went through.
    ///
    /// Both paths are asserted because they read the SAME policy document from
    /// two different call routes, so a fix applied to one of them leaves a
    /// wallet whose filtering depends on which door a request came through.
    #[test]
    fn an_unrecognised_address_mode_refuses_on_both_paths() {
        let policy = policy_from(json!({
            "rules": { "addresses": { "mode": "allowlist", "list": ["good.near"] } }
        }));
        // Scalar path: even the address that IS listed is refused, because the
        // rule cannot be applied at all.
        for dest in ["good.near", "evil.near"] {
            let op = Op::Transfer { to: dest.into(), amount: "1".into() };
            match evaluate(&policy, &op, None, 0) {
                Decision::Deny { reason } => {
                    assert!(
                        reason.contains("allowlist"),
                        "the refusal must name the word it did not know: {reason}"
                    );
                    // And what to do about it. The policy is encrypted, so this
                    // sentence is the only thing that will ever show the owner
                    // where the problem is.
                    assert!(
                        reason.contains("dashboard"),
                        "the refusal must tell the owner how to fix it: {reason}"
                    );
                }
                d => panic!("'{dest}' under an unknown mode must be denied, got {d:?}"),
            }
        }

        // Door path: same document, same answer, and now the same SENTENCE.
        // The destination IS in the list, so anything but a refusal here means
        // the mode was ignored — and a refusal that names the destination
        // instead of the word sends the owner to audit a payee list that is
        // correct, which is what this path used to do.
        // `call` is deliberately NOT in the permitted types, and that is what
        // isolates the door: the type gate sits between the door dispatch and
        // the scalar address check, so if the door stopped refusing an
        // unreadable mode, this request would come back refused for its TYPE
        // instead — a different sentence, and the test would see it. Without
        // that, both paths produce the same words and the assertion cannot
        // tell which of them spoke.
        let door = policy_from(json!({
            "rules": {
                "transaction_types": ["transfer"],
                "addresses": { "mode": "allowlist", "list": ["good.near"] }
            }
        }));
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"good.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        match evaluate(&door, &op, None, 0) {
            Decision::Deny { reason } => {
                assert!(
                    reason.contains("allowlist"),
                    "the door refusal must name the word it did not know, exactly as the \
                     scalar path does: {reason}"
                );
                assert!(
                    reason.contains("dashboard"),
                    "and tell the owner how to fix it: {reason}"
                );
                assert!(
                    !reason.contains("good.near"),
                    "and must NOT blame the destination: it is in the list, and the list is \
                     not the problem: {reason}"
                );
            }
            d => panic!("the door path must refuse an unknown address mode too, got {d:?}"),
        }
    }

    /// `none` is a DOCUMENTED value, not an unknown one, and it means no
    /// filtering.
    ///
    /// It rides no fall-through: while the unknown-mode branch was the same
    /// branch `none` used, tightening one tightened the other, and a value the
    /// crate's own `Addresses::mode` documents — and the dashboard defaults to
    /// — would have started refusing every destination. Nothing could have
    /// found the affected wallets afterwards: policies are encrypted, and the
    /// write path takes `rules` as an unvalidated `serde_json::Value`.
    #[test]
    fn the_documented_none_mode_still_means_no_filtering() {
        let policy = policy_from(json!({
            "rules": { "addresses": { "mode": "none", "list": ["good.near"] } }
        }));
        // Including an address the list does NOT name: `none` is not a
        // whitelist spelled differently.
        for dest in ["good.near", "anyone.near"] {
            let op = Op::Transfer { to: dest.into(), amount: "1".into() };
            assert_eq!(
                evaluate(&policy, &op, None, 0),
                Decision::Allow,
                "'{dest}' under mode `none` must pass — the owner asked for no address filter"
            );
        }

        // Door path: same document, same answer.
        let door = policy_from(json!({
            "rules": {
                "transaction_types": ["call", "transfer"],
                "addresses": { "mode": "none", "list": ["good.near"] }
            }
        }));
        let op = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"anyone.near",
                "actions":[{"action":"transfer","payload":{"amount":"1"}}]}]}}"#,
        );
        assert_eq!(
            evaluate(&door, &op, None, 0),
            Decision::Allow,
            "the door path must honour `none` too, or a bound wallet filters where a plain \
             one does not"
        );
    }

    #[test]
    fn approval_triggers_for_fund_moving() {
        let policy = policy_from(json!({ "approval": { "threshold": { "required": 2 } } }));
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        assert_eq!(
            evaluate(&policy, &op, None, 0),
            Decision::RequiresApproval { threshold: 2 }
        );
    }

    #[test]
    fn approval_threshold_accepts_bare_number() {
        let policy = policy_from(json!({ "approval": { "threshold": 3 } }));
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        assert_eq!(
            evaluate(&policy, &op, None, 0),
            Decision::RequiresApproval { threshold: 3 }
        );
    }

    #[test]
    fn sign_message_does_not_trigger_generic_approval() {
        let policy = policy_from(json!({ "approval": { "threshold": { "required": 2 } } }));
        let op = Op::SignMessage { message_hash: "ab".into(), recipient: "auth.app".into(), purpose: Some("auth".into()) };
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
    }

    #[test]
    fn raw_denied_by_default_allowed_when_capable() {
        let op = Op::Raw { chain: "ethereum".into(), payload_hash: "ab".into(), label: None };
        // No capabilities → raw is default-denied.
        match evaluate(&Policy::default(), &op, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
        // Enabled → allowed.
        let policy = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true } } }));
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
        // Enabled + requires_approval with a threshold → RequiresApproval.
        let policy2 = policy_from(json!({
            "capabilities": { "raw_sign": { "allowed": true, "requires_approval": true } },
            "approval": { "threshold": { "required": 2 } }
        }));
        assert_eq!(
            evaluate(&policy2, &op, None, 0),
            Decision::RequiresApproval { threshold: 2 }
        );
    }

    #[test]
    fn raw_sign_chains_restrict_per_chain() {
        // chains = [ethereum] → ethereum allowed, near denied.
        let policy = policy_from(json!({
            "capabilities": { "raw_sign": { "allowed": true, "chains": ["ethereum"] } }
        }));
        let eth = Op::Raw { chain: "ethereum".into(), payload_hash: "ab".into(), label: None };
        let near = Op::Raw { chain: "near".into(), payload_hash: "ab".into(), label: None };
        assert_eq!(evaluate(&policy, &eth, None, 0), Decision::Allow);
        match evaluate(&policy, &near, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny for near, got {:?}", d),
        }
        // No chains key → every chain but near.
        let policy_all = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true } } }));
        assert!(matches!(evaluate(&policy_all, &near, None, 0), Decision::Deny { .. }));
        assert_eq!(evaluate(&policy_all, &eth, None, 0), Decision::Allow);
    }

    /// SECURITY guard for door 3 of the block at `INTENTS_CONTRACTS`: the NEAR key
    /// signs raw bytes only when the owner NAMED near; an absent list never opens it.
    #[test]
    fn raw_signing_on_near_needs_near_listed() {
        let near = Op::Raw { chain: "near".into(), payload_hash: "ab".into(), label: None };
        let near_upper = Op::Raw { chain: " NEAR".into(), payload_hash: "ab".into(), label: None };
        let solana = Op::Raw { chain: "solana".into(), payload_hash: "ab".into(), label: None };
        // As the keystore's stand-in for a wallet with no policy opens it: no list.
        let open = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true } } }));
        for op in [&near, &near_upper] {
            match evaluate(&open, op, None, 0) {
                Decision::Deny { reason } => assert!(reason.contains("raw_sign.chains"), "{reason}"),
                d => panic!("raw near passed without being named: {d:?}"),
            }
        }
        assert_eq!(evaluate(&open, &solana, None, 0), Decision::Allow);
        let named = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true, "chains": ["near"] } } }));
        assert_eq!(evaluate(&named, &near, None, 0), Decision::Allow);
        let empty = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true, "chains": [] } } }));
        assert!(matches!(evaluate(&empty, &near, None, 0), Decision::Deny { .. }));
    }

    fn extension_to(receiver: &str) -> Op {
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let request = format!(
            r#"{{"request":{{"external":[{{"receiver_id":"{receiver}","actions":[{{"action":"function_call","payload":{{"function_name":"storage_deposit","args":"{}","deposit":"1250000000000000000000"}}}}]}}]}}}}"#,
            b64(r#"{"account_id":"bob.near"}"#)
        );
        Op::Call {
            to: "alice.near".into(),
            method: "w_execute_extension".into(),
            args_base64: b64(&request),
            gas: "100000000000000".into(),
            deposit: "1".into(),
        }
    }

    /// SECURITY guard for door 2 of the block at `INTENTS_CONTRACTS`: a nested
    /// promise aimed at the intents contract makes the BOUND account the caller;
    /// it needs `intents_call` like a direct call. Any other receiver is untouched.
    #[test]
    fn extension_calls_to_intents_are_fenced() {
        let open = policy_from(json!({}));
        match evaluate(&open, &extension_to("intents.near"), None, 0) {
            Decision::Deny { reason } => {
                assert!(reason.contains("intents_call") && reason.contains("bound account"), "{reason}")
            }
            d => panic!("a nested call to intents.near passed: {d:?}"),
        }
        assert_eq!(evaluate(&open, &extension_to("usdc.near"), None, 0), Decision::Allow);
        let opened = policy_from(json!({ "capabilities": { "intents_call": { "allowed": true } } }));
        assert_eq!(evaluate(&opened, &extension_to("intents.near"), None, 0), Decision::Allow);
    }

    /// SECURITY guard for `KEYSTORE_DAO_CONTRACTS`: no policy lets a wallet call the
    /// keystore DAO, directly or as the account it is bound to.
    #[test]
    fn calls_to_the_keystore_dao_are_refused_under_every_policy() {
        let direct = |to: &str| Op::Call {
            to: to.into(),
            method: "initiate_exit".into(),
            args_base64: "e30=".into(),
            gas: "100000000000000".into(),
            deposit: "100000000000000000000000".into(),
        };
        let policies = [
            policy_from(json!({})),
            policy_from(json!({ "rules": { "transaction_types": ["call"] } })),
            policy_from(json!({ "capabilities": { "intents_call": { "allowed": true } } })),
        ];
        for policy in &policies {
            for dao in ["dao.outlayer.near", "dao.outlayer.testnet", " DAO.outlayer.near "] {
                match evaluate(policy, &direct(dao), None, 0) {
                    Decision::Deny { reason } => assert!(reason.contains("keystore DAO"), "{reason}"),
                    d => panic!("a call to {dao} passed: {d:?}"),
                }
                match evaluate(policy, &extension_to(dao.trim().to_ascii_lowercase().as_str()), None, 0) {
                    Decision::Deny { reason } => assert!(reason.contains("keystore DAO"), "{reason}"),
                    d => panic!("a nested call to {dao} passed: {d:?}"),
                }
            }
            // Another contract is judged as before.
            assert_eq!(evaluate(policy, &extension_to("usdc.near"), None, 0), Decision::Allow);
        }
    }

    /// SECURITY guard: the fences read the receivers of ONE request. A promise that calls
    /// `w_execute_extension` again carries a second request nobody read; it is a call whose
    /// effects cannot be stated, and such a call is refused under every policy — whatever
    /// account it is aimed at, the bound account itself included.
    #[test]
    fn a_request_nested_in_a_request_is_refused_under_every_policy() {
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        // The inner request: a promise to the keystore DAO.
        let inner = r#"{"request":{"external":[{"receiver_id":"dao.outlayer.near","actions":[{"action":"function_call","payload":{"function_name":"initiate_exit","args":"e30=","deposit":"100000000000000000000000"}}]}]}}"#;
        let nested_on = |receiver: &str| {
            let outer = format!(
                r#"{{"request":{{"external":[{{"receiver_id":"{receiver}","actions":[{{"action":"function_call","payload":{{"function_name":"w_execute_extension","args":"{}","deposit":"1"}}}}]}}]}}}}"#,
                b64(inner)
            );
            Op::Call {
                to: "alice.near".into(),
                method: "w_execute_extension".into(),
                args_base64: b64(&outer),
                gas: "100000000000000".into(),
                deposit: "1".into(),
            }
        };
        for policy in [
            policy_from(json!({})),
            policy_from(json!({ "rules": { "transaction_types": ["call"] } })),
            policy_from(json!({ "capabilities": { "intents_call": { "allowed": true } } })),
        ] {
            for receiver in ["alice.near", "other-wallet.near"] {
                match evaluate(&policy, &nested_on(receiver), None, 0) {
                    Decision::Deny { reason } => {
                        assert!(reason.contains("cannot state the effects") && reason.contains("w_execute_extension"), "{reason}")
                    }
                    d => panic!("a request nested on {receiver} passed: {d:?}"),
                }
            }
            // A request that nests nothing is judged as before.
            assert_eq!(evaluate(&policy, &extension_to("usdc.near"), None, 0), Decision::Allow);
        }
    }

    #[test]
    fn auth_message_formats_match_coordinator() {
        const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        // bearer → `auth:<seed>:<ts>` (+ optional vault).
        assert_eq!(build_auth_message("bearer", "default", 1_700_000_000, None, None).unwrap(), "auth:default:1700000000");
        assert_eq!(
            build_auth_message("bearer", "default", 1_700_000_000, Some("v1.vault.near"), None).unwrap(),
            "auth:default:1700000000:v1.vault.near"
        );
        // register → `register:<seed>:<ts>`, no vault in the signed message.
        assert_eq!(build_auth_message("register", "s", 42, None, None).unwrap(), "register:s:42");
        assert!(build_auth_message("register", "s", 42, Some("v"), None).is_err());
        // api-key names the key it registers, and the vault when there is one.
        assert_eq!(build_auth_message("api-key", "s", 42, None, Some(KEY)).unwrap(), format!("api-key:s:42:{KEY}"));
        assert_eq!(
            build_auth_message("api-key", "s", 42, Some("vault.alice.near"), Some(KEY)).unwrap(),
            format!("api-key:s:42:{KEY}:vault.alice.near")
        );
        assert!(build_auth_message("api-key", "s", 42, None, None).is_err(), "no key named");
        assert!(build_auth_message("api-key", "s", 42, None, Some("ABCD")).is_err(), "not a key hash");
        assert!(build_auth_message("api-key", "s", 42, None, Some(&KEY.to_uppercase())).is_err());
        // The other purposes carry no key; an unknown purpose is refused.
        assert!(build_auth_message("bearer", "s", 42, None, Some(KEY)).is_err());
        assert!(build_auth_message("register", "s", 42, None, Some(KEY)).is_err());
        assert!(build_auth_message("nope", "s", 42, None, None).is_err());
    }

    #[test]
    fn an_api_key_message_is_read_back_and_no_other_form_is() {
        const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let plain = build_auth_message("api-key", "sub-1", 42, None, Some(KEY)).unwrap();
        assert_eq!(
            parse_api_key_message(&plain, "sub-1").unwrap(),
            ApiKeyMessage { timestamp: 42, key_hash: KEY.into(), vault_id: None }
        );
        let vaulted = build_auth_message("api-key", "sub-1", 42, Some("vault.alice.near"), Some(KEY)).unwrap();
        assert_eq!(parse_api_key_message(&vaulted, "sub-1").unwrap().vault_id.as_deref(), Some("vault.alice.near"));

        assert!(parse_api_key_message(&plain, "sub-2").is_err(), "another seed");
        for bad in [
            "api-key:sub-1:42".to_string(),
            format!("api-key:sub-1:42:{KEY}:"),
            format!("api-key:sub-1:42:{KEY}:v:extra"),
            format!("api-key:sub-1:x:{KEY}"),
            format!("api-key:sub-1:42:{}", &KEY[..63]),
            format!("api-key:sub-1:42:{}", KEY.to_uppercase()),
            format!("auth:sub-1:42:{KEY}"),
        ] {
            assert!(parse_api_key_message(&bad, "sub-1").is_err(), "{bad}");
        }
    }

    #[test]
    fn auth_allowed_under_restrictive_policy_but_blocked_when_frozen() {
        let op = Op::Auth { purpose: "bearer".into(), seed: "default".into(), vault_id: None, key_hash: None };
        assert_eq!(bind_mode(&op), BindMode::Built);
        // Allowed under a restrictive (non-frozen) policy with no auth capability.
        let restrictive = policy_from(json!({
            "rules": { "transaction_types": ["transfer"] },
            "approval": { "threshold": { "required": 2 } }
        }));
        assert_eq!(evaluate(&restrictive, &op, None, 0), Decision::Allow);
        assert_eq!(evaluate(&Policy::default(), &op, None, 0), Decision::Allow);
        // But a freeze halts everything, including auth.
        let frozen = policy_from(json!({ "frozen": true }));
        assert_eq!(evaluate(&frozen, &op, None, 0), Decision::Frozen);
    }

    /// A frozen wallet can still cancel a resting confidential order, and that takes the
    /// confidential session proof. Nothing else gets through with it: not the other auth
    /// purposes, which are what a caller of the wallet API can ask for, and not the ops a
    /// session would lead to.
    #[test]
    fn a_freeze_passes_the_confidential_session_proof_and_nothing_else() {
        let frozen = policy_from(json!({ "frozen": true }));
        let auth = |purpose: &str| Op::Auth { purpose: purpose.into(), seed: "s".into(), vault_id: None, key_hash: None };
        assert_eq!(evaluate(&frozen, &auth("jwt"), None, 0), Decision::Allow);
        for purpose in ["bearer", "register", "api-key", "JWT", "jwt ", ""] {
            assert_eq!(evaluate(&frozen, &auth(purpose), None, 0), Decision::Frozen, "{purpose:?}");
        }
        let fund_moving = [
            Op::Confidential {
                flow: "unshield".into(),
                token: "nep141:wrap.near".into(),
                amount: "1".into(),
                to: None,
                chain: None,
                token_out: None,
                min_amount_out: None,
            },
            Op::LimitOrder {
                to: "me".into(),
                to_type: RecipientType::ConfidentialIntents,
                amount: "1".into(),
                token: "nep141:wrap.near".into(),
                token_out: "nep141:usdc.near".into(),
                min_amount_out: "1".into(),
            },
        ];
        for op in fund_moving {
            assert_eq!(evaluate(&frozen, &op, None, 0), Decision::Frozen, "{op:?}");
        }
    }

    #[test]
    fn legacy_deposit_types_normalize_to_call() {
        // A deployed policy listing the legacy `intents_deposit` must still admit a
        // `call` op (deposits collapse to call).
        let policy = policy_from(json!({ "rules": { "transaction_types": ["intents_deposit"] } }));
        let call = Op::Call {
            to: "wrap.near".into(),
            method: "ft_transfer_call".into(),
            args_base64: "e30=".into(),
            gas: "30000000000000".into(),
            deposit: "1".into() };
        assert_eq!(evaluate(&policy, &call, None, 0), Decision::Allow);
        // But it must NOT admit a transfer (only the deposit family → call).
        let transfer = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        match evaluate(&policy, &transfer, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
    }

    #[test]
    fn confidential_default_denied_allowed_when_enabled() {
        let op = Op::Confidential {
            flow: "withdraw".into(),
            to: Some("a.near".into()),
            amount: "1".into(),
            token: "near".into(),
            chain: Some("near".into()),
            token_out: None,
            min_amount_out: None };
        // No capabilities → confidential is now default-denied (like raw_sign).
        match evaluate(&Policy::default(), &op, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
        // Explicitly enabled → allowed.
        let policy = policy_from(json!({ "capabilities": { "confidential": { "allowed": true } } }));
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
    }

    #[test]
    fn confidential_swap_output_binds_into_hash_non_swap_unchanged() {
        // A non-swap confidential op with the new fields = None must hash IDENTICALLY to one
        // that omits them entirely (skip_serializing_if) → the legacy reference vectors and any
        // already-stored op_canonical reproduce. This is the "non-swap canonical unchanged"
        // invariant the FIX 2 acceptance requires.
        let legacy: Op = serde_json::from_str(
            r#"{"kind":"confidential","flow":"withdraw","to":"alice.near","amount":"5000000","token":"nep141:usdt.tether-token.near","chain":"near"}"#,
        )
        .unwrap();
        let explicit_none = Op::Confidential {
            flow: "withdraw".into(),
            to: Some("alice.near".into()),
            amount: "5000000".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: Some("near".into()),
            token_out: None,
            min_amount_out: None };
        assert_eq!(canonical_json(&legacy), canonical_json(&explicit_none));
        assert_eq!(request_hash(&legacy), request_hash(&explicit_none));
        assert_eq!(
            request_hash(&legacy),
            "e5088673f947e97b88d2869b56ef1891f9abe550dca86764ef103718ca040795",
            "non-swap confidential hash must match the pre-change reference vector"
        );

        // A SWAP-flow confidential op that carries token_out + min_amount_out hashes
        // DIFFERENTLY → the output terms are now bound into what approvers sign.
        let swap_bound = Op::Confidential {
            flow: "swap".into(),
            to: Some("0xdeadbeef".into()),
            amount: "5000000".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: Some("near".into()),
            token_out: Some("nep141:wrap.near".into()),
            min_amount_out: Some("4900000".into()) };
        let swap_unbound = Op::Confidential {
            flow: "swap".into(),
            to: Some("0xdeadbeef".into()),
            amount: "5000000".into(),
            token: "nep141:usdt.tether-token.near".into(),
            chain: Some("near".into()),
            token_out: None,
            min_amount_out: None };
        // Sanity: the unbound variant omits both fields from the canonical form.
        assert!(!canonical_json(&swap_unbound).contains("token_out"));
        assert!(!canonical_json(&swap_unbound).contains("min_amount_out"));
        // Binding the output changes the hash (a coordinator can no longer swap the output
        // terms after approvers signed).
        assert!(canonical_json(&swap_bound).contains("\"token_out\":\"nep141:wrap.near\""));
        assert!(canonical_json(&swap_bound).contains("\"min_amount_out\":\"4900000\""));
        assert_ne!(request_hash(&swap_bound), request_hash(&swap_unbound));
    }

    #[test]
    fn rate_limit_is_stateful() {
        let policy = policy_from(json!({ "rules": { "rate_limit": { "max_per_hour": 3 } } }));
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        // keystore: skipped.
        assert_eq!(evaluate(&policy, &op, None, 0), Decision::Allow);
        // coordinator at the cap → deny.
        let usage = Usage { hourly_tx_count: 3, ..Default::default() };
        match evaluate(&policy, &op, Some(&usage), 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
    }

    #[test]
    fn time_restriction_rejects_outside_hours() {
        let policy = policy_from(json!({
            "rules": { "time_restrictions": { "timezone": "UTC", "allowed_hours": [9, 17] } }
        }));
        let op = Op::Transfer { to: "a.near".into(), amount: "1".into() };
        // 03:00 UTC (3 * 3600) → outside 9-17 → deny.
        match evaluate(&policy, &op, None, 3 * 3600) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
        // 10:00 UTC → allowed.
        assert_eq!(evaluate(&policy, &op, None, 10 * 3600), Decision::Allow);
    }

    #[test]
    fn invalid_amount_is_rejected() {
        let policy = policy_from(json!({
            "rules": { "limits": { "per_transaction": { "native": "100" } } }
        }));
        let op = Op::Transfer { to: "a.near".into(), amount: "not-a-number".into() };
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { .. } => {}
            d => panic!("expected deny, got {:?}", d),
        }
    }

    // ---- Reference vectors --------------------------------------------------

    #[derive(Deserialize)]
    struct Vector {
        name: String,
        op: Op,
        #[serde(default)]
        policy: Policy,
        #[serde(default)]
        current_usage: Option<serde_json::Value>,
        #[serde(default)]
        now_unix: u64,
        request_hash: String,
        bind_mode: BindMode,
        decision: Decision,
    }

    #[test]
    fn reference_vectors_match() {
        let raw = include_str!("../tests/vectors.json");
        let vectors: Vec<Vector> = serde_json::from_str(raw).expect("vectors.json parse");
        assert!(vectors.len() >= 8, "expect a vector per kind");
        for v in &vectors {
            let usage = v.current_usage.as_ref().map(Usage::from_current_usage);
            assert_eq!(request_hash(&v.op), v.request_hash, "request_hash for {}", v.name);
            assert_eq!(bind_mode(&v.op), v.bind_mode, "bind_mode for {}", v.name);
            assert_eq!(
                evaluate(&v.policy, &v.op, usage.as_ref(), v.now_unix),
                v.decision,
                "decision for {}",
                v.name
            );
        }
    }

    // =======================================================================
    // Custody limits — boundaries, precedence, and the rules with no test
    //
    // Every velocity case below feeds `Usage` through `from_current_usage` in
    // the exact shape `get_current_usage` writes, so none of them can pass
    // over a wire form the coordinator never produces.
    // =======================================================================

    fn transfer(amount: &str) -> Op {
        Op::Transfer { to: "dest.near".into(), amount: amount.into() }
    }

    fn usage_json(daily: serde_json::Value, hourly: serde_json::Value, monthly: serde_json::Value, tx: i64) -> Usage {
        Usage::from_current_usage(&json!({
            "daily": daily, "hourly": hourly, "monthly": monthly, "hourly_tx_count": tx,
        }))
    }

    /// Some fixed moments, so the time tests read as dates rather than integers.
    const FRI_NOON: u64 = 1_787_918_400; // 2026-08-28 12:00 UTC, a Friday
    const FRI_0900: u64 = 1_787_907_600; // 09:00 exactly — the inclusive edge
    const FRI_1730: u64 = 1_787_938_200; // 17:30 — past an exclusive 17
    const FRI_2330: u64 = 1_787_959_800;
    const FRI_0530: u64 = 1_787_895_000;
    const MON_NOON: u64 = 1_787_572_800; // 2026-08-24, a Monday
    const SUN_NOON: u64 = 1_788_091_200; // 2026-08-30, a Sunday

    /// Every window refuses the unit that CROSSES it, not the one that reaches it.
    ///
    /// Four windows, one comparison each, and no reason for them to differ. A
    /// `>=` in any of them refuses the payment that exactly exhausts the budget
    /// the owner set — which is the payment they most expect to go through, and
    /// the one they will not think to test.
    #[test]
    fn every_window_admits_the_spend_that_reaches_it_and_refuses_the_one_that_crosses_it() {
        // per_transaction is stateless: the amount alone is measured.
        let p = policy_from(json!({ "rules": { "limits": { "per_transaction": { "native": "100" } } } }));
        assert_eq!(evaluate(&p, &transfer("100"), None, 0), Decision::Allow, "the exact cap is inside it");
        match evaluate(&p, &transfer("101"), None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("Per-transaction"), "{reason}"),
            d => panic!("one over the per-transaction cap must be refused, got {d:?}"),
        }

        // The three stateful windows measure spent + amount, and must agree.
        for (window, named) in [("daily", "Daily"), ("hourly", "Hourly"), ("monthly", "Monthly")] {
            let p = policy_from(json!({ "rules": { "limits": { window: { "native": "100" } } } }));
            let spent = |n: &str| {
                let m = json!({ "native": n });
                match window {
                    "daily" => usage_json(m, json!({}), json!({}), 0),
                    "hourly" => usage_json(json!({}), m, json!({}), 0),
                    _ => usage_json(json!({}), json!({}), m, 0),
                }
            };
            assert_eq!(
                evaluate(&p, &transfer("40"), Some(&spent("60")), 0),
                Decision::Allow,
                "{window}: 60 + 40 = 100 is the cap, not past it"
            );
            match evaluate(&p, &transfer("41"), Some(&spent("60")), 0) {
                Decision::Deny { reason } => assert!(
                    reason.contains(named),
                    "{window}: the refusal must name the window that is full, got {reason}"
                ),
                d => panic!("{window}: 60 + 41 > 100 must be refused, got {d:?}"),
            }
        }
    }

    /// A cap of zero is a cap.
    ///
    /// `lookup_limit` returns `Option<u128>` and `None` means "no cap for this
    /// token", so a zero that ever became a `None` — through a truthiness test,
    /// an `unwrap_or_default`, a `filter(|l| *l > 0)` — would turn the tightest
    /// instruction an owner can write into the absence of one.
    #[test]
    fn a_zero_cap_denies_and_names_the_rule_that_did_it() {
        let per_tx = policy_from(json!({ "rules": { "limits": { "per_transaction": { "native": "0" } } } }));
        match evaluate(&per_tx, &transfer("1"), None, 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("Per-transaction") && reason.contains("native"),
                "an owner who typed a zero should not be reading tea leaves: {reason}"
            ),
            d => panic!("a zero per-transaction cap must deny, got {d:?}"),
        }

        let daily = policy_from(json!({ "rules": { "limits": { "daily": { "native": "0" } } } }));
        let nothing_spent = usage_json(json!({}), json!({}), json!({}), 0);
        match evaluate(&daily, &transfer("1"), Some(&nothing_spent), 0) {
            Decision::Deny { reason } => assert!(reason.contains("Daily"), "{reason}"),
            d => panic!("a zero daily cap must deny even with nothing spent, got {d:?}"),
        }

        // It denies MOVEMENT, not the request: an op that moves nothing is not
        // caught by a cap of zero, the same way it is not caught by a cap of ten.
        assert_eq!(evaluate(&per_tx, &transfer("0"), None, 0), Decision::Allow);
    }

    /// A named token's cap overrides the wildcard — in BOTH directions.
    ///
    /// Only the second half proves precedence. A rule that took the minimum of
    /// the two would pass a test that only ever tightens, and would silently
    /// refuse every per-token cap an owner raised above their default.
    #[test]
    fn a_named_token_cap_overrides_the_wildcard_in_both_directions() {
        let usdc = |amt: &str| Op::Withdraw {
            to: "dest.near".into(),
            amount: amt.into(),
            token: "usdc.near".into(),
        };

        let tighter = policy_from(json!({
            "rules": { "limits": { "per_transaction": { "*": "100", "usdc.near": "5" } } }
        }));
        assert!(
            matches!(evaluate(&tighter, &usdc("50"), None, 0), Decision::Deny { .. }),
            "the wildcard was applied over a tighter named cap"
        );

        let looser = policy_from(json!({
            "rules": { "limits": { "per_transaction": { "*": "5", "usdc.near": "100" } } }
        }));
        assert_eq!(
            evaluate(&looser, &usdc("50"), None, 0),
            Decision::Allow,
            "the wildcard was applied over a looser named cap"
        );

        // And the wildcard still covers a token nobody wrote down — otherwise
        // it is not a default, just an entry with an odd name.
        let unnamed = Op::Withdraw { to: "dest.near".into(), amount: "50".into(), token: "dai.near".into() };
        assert!(matches!(evaluate(&looser, &unnamed, None, 0), Decision::Deny { .. }));
        assert_eq!(evaluate(&tighter, &unnamed, None, 0), Decision::Allow);

        // The same precedence in a stateful window, where the fallback is read
        // a second time against the spend counter.
        let daily = policy_from(json!({
            "rules": { "limits": { "daily": { "*": "10", "usdc.near": "1000" } } }
        }));
        let spent = usage_json(json!({ "usdc.near": "500" }), json!({}), json!({}), 0);
        assert_eq!(evaluate(&daily, &usdc("400"), Some(&spent), 0), Decision::Allow);
        assert!(matches!(evaluate(&daily, &usdc("600"), Some(&spent), 0), Decision::Deny { .. }));
    }

    /// An hour window that wraps midnight is a window, not an empty set.
    ///
    /// `[22, 6]` is a night shift. Read as `hour >= 22 && hour < 6` it refuses
    /// every hour of every day, and the owner's only symptom is a wallet that
    /// stopped working for no stated reason.
    #[test]
    fn an_hour_window_that_wraps_midnight_is_a_window_and_not_an_empty_set() {
        let night = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [22, 6] } }
        }));
        assert_eq!(evaluate(&night, &transfer("1"), None, FRI_2330), Decision::Allow, "23:30 is inside 22-6");
        assert_eq!(evaluate(&night, &transfer("1"), None, FRI_0530), Decision::Allow, "05:30 is inside 22-6");
        assert!(
            matches!(evaluate(&night, &transfer("1"), None, FRI_NOON), Decision::Deny { .. }),
            "noon is outside a night window"
        );

        // The ordinary direction, with the edges pinned: start inclusive, end
        // exclusive. `[9, 17]` is the shape every owner writes first, and
        // "does 17:30 count as 17:00-17:59" is the question they never ask.
        let day = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 17] } }
        }));
        assert_eq!(evaluate(&day, &transfer("1"), None, FRI_0900), Decision::Allow, "09:00 is the inclusive start");
        assert_eq!(evaluate(&day, &transfer("1"), None, FRI_NOON), Decision::Allow);
        assert!(
            matches!(evaluate(&day, &transfer("1"), None, FRI_1730), Decision::Deny { .. }),
            "17 is the exclusive end, so 17:30 is out"
        );

        // A window whose ends are equal admits nothing. That is the reading
        // that fails closed, and it is worth pinning because the other one —
        // "all day" — is equally arguable and unsafe.
        let degenerate = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 9] } }
        }));
        assert!(matches!(evaluate(&degenerate, &transfer("1"), None, FRI_0900), Decision::Deny { .. }));
    }

    /// An hour window we cannot read refuses, the way an unreadable cap does.
    ///
    /// The field is named for the hours it allows, so a list of them is the
    /// first thing an owner writes. Ignoring the ones that are not a
    /// `[start, end]` pair left the policy listing a restriction it had stopped
    /// enforcing — no error, no log, and the only symptom a payment that went
    /// through at three in the morning.
    #[test]
    fn an_hour_window_we_cannot_read_refuses_instead_of_disappearing() {
        // Each of these is a plausible thing to write, and each used to mean
        // "no hour restriction at all".
        for shape in [json!([9, 10, 11, 12]), json!([9]), json!([]), json!([9, 17, 20])] {
            let p = policy_from(json!({
                "rules": { "time_restrictions": { "allowed_hours": shape } }
            }));
            match evaluate(&p, &transfer("1"), None, FRI_NOON) {
                Decision::Deny { reason } => assert!(
                    reason.contains("allowed_hours"),
                    "the owner cannot fix what the refusal does not name: {reason}"
                ),
                d => panic!("an unreadable hour window must not read as no window, got {d:?}"),
            }
        }

        // An hour that is not an hour is the same failure by another road:
        // `[9, 99]` reads as 09:00 to the end of the day and quietly widens the
        // window the owner wrote.
        let out_of_range = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 99] } }
        }));
        assert!(matches!(
            evaluate(&out_of_range, &transfer("1"), None, FRI_NOON),
            Decision::Deny { .. }
        ));

        // A well-formed pair still works, so this refuses malformed input and
        // not windows in general — including the one that wraps midnight.
        for good in [json!([9, 17]), json!([22, 6]), json!([0, 23])] {
            let p = policy_from(json!({
                "rules": { "time_restrictions": { "allowed_hours": good.clone() } }
            }));
            let at = if good == json!([22, 6]) { FRI_2330 } else { FRI_NOON };
            assert_eq!(evaluate(&p, &transfer("1"), None, at), Decision::Allow, "{good}");
        }

        // And omitting the field is how an owner asks for no hour restriction.
        let none = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_days": [1, 2, 3, 4, 5, 6, 7] } }
        }));
        assert_eq!(evaluate(&none, &transfer("1"), None, FRI_2330), Decision::Allow);
    }

    /// `allowed_days` is an ISO weekday, counted from a Thursday epoch.
    ///
    /// The arithmetic hinges on 1970-01-01 having been a Thursday. An off-by-one
    /// does not fail loudly — it shifts every owner's weekend by a day, and the
    /// wallet works fine six days out of seven.
    #[test]
    fn allowed_days_is_an_iso_weekday_counted_from_a_thursday_epoch() {
        let weekdays = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_days": [1, 2, 3, 4, 5] } }
        }));
        assert_eq!(evaluate(&weekdays, &transfer("1"), None, MON_NOON), Decision::Allow, "Monday is 1");
        assert_eq!(evaluate(&weekdays, &transfer("1"), None, FRI_NOON), Decision::Allow, "Friday is 5");
        match evaluate(&weekdays, &transfer("1"), None, SUN_NOON) {
            Decision::Deny { reason } => assert!(
                reason.contains('7'),
                "the refusal must name the day it read, or a timezone argument has nowhere to start: {reason}"
            ),
            d => panic!("Sunday is not a weekday, got {d:?}"),
        }

        // Sunday-only proves the mapping rather than the exclusion: a rule that
        // named the wrong day would still refuse the list above.
        let sunday = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_days": [7] } }
        }));
        assert_eq!(evaluate(&sunday, &transfer("1"), None, SUN_NOON), Decision::Allow);
        assert!(matches!(evaluate(&sunday, &transfer("1"), None, MON_NOON), Decision::Deny { .. }));

        // Hours and days are ANDed: satisfying one is not satisfying both.
        let both = policy_from(json!({
            "rules": { "time_restrictions": { "allowed_hours": [9, 17], "allowed_days": [1] } }
        }));
        assert_eq!(evaluate(&both, &transfer("1"), None, MON_NOON), Decision::Allow);
        assert!(
            matches!(evaluate(&both, &transfer("1"), None, FRI_NOON), Decision::Deny { .. }),
            "the right hour on the wrong day is the wrong time"
        );
    }

    /// A timezone we cannot apply refuses, instead of pretending it is UTC.
    ///
    /// The moment chosen here is INSIDE the window when read as UTC, so a silent
    /// fallback would look exactly like success — which is how an owner in
    /// Berlin ends up with a wallet open through the night they meant to close.
    #[test]
    fn a_timezone_we_cannot_apply_refuses_instead_of_pretending_it_is_utc() {
        let berlin = policy_from(json!({
            "rules": { "time_restrictions": { "timezone": "Europe/Berlin", "allowed_hours": [9, 17] } }
        }));
        match evaluate(&berlin, &transfer("1"), None, FRI_NOON) {
            Decision::Deny { reason } => assert!(
                reason.contains("Europe/Berlin"),
                "the refusal must name the zone it could not apply: {reason}"
            ),
            d => panic!("an unsupported timezone was silently applied as UTC, got {d:?}"),
        }

        // Not a function of the hour: refused at 05:30 too, where the UTC
        // reading would ALSO have refused. Otherwise this test could not tell
        // "the zone was rejected" from "the window happened to close".
        match evaluate(&berlin, &transfer("1"), None, FRI_0530) {
            Decision::Deny { reason } => assert!(reason.contains("Europe/Berlin"), "{reason}"),
            d => panic!("got {d:?}"),
        }

        // Written out, UTC is the same as leaving it out.
        let utc = policy_from(json!({
            "rules": { "time_restrictions": { "timezone": "UTC", "allowed_hours": [9, 17] } }
        }));
        assert_eq!(evaluate(&utc, &transfer("1"), None, FRI_NOON), Decision::Allow);

        // And the zone is checked before the window, so an owner with both a
        // bad zone and a closed window hears about the one they can fix.
        let closed = policy_from(json!({
            "rules": { "time_restrictions": { "timezone": "America/New_York", "allowed_hours": [1, 2] } }
        }));
        match evaluate(&closed, &transfer("1"), None, FRI_NOON) {
            Decision::Deny { reason } => assert!(reason.contains("America/New_York"), "{reason}"),
            d => panic!("got {d:?}"),
        }
    }

    /// The hourly tx-count cap refuses the request that would be the N+1st.
    ///
    /// A count cap is `>=` where an amount cap is `>`: the amount rule asks what
    /// this request would make the total, the count rule already knows. Reading
    /// `max_per_hour: 10` as "the eleventh is fine" is the same off-by-one seen
    /// from the other side, and it is a whole extra transaction per hour.
    #[test]
    fn the_hourly_tx_count_cap_refuses_the_request_that_would_be_the_n_plus_first() {
        let at = |n: i64| usage_json(json!({}), json!({}), json!({}), n);

        // The deployed spelling, which sits OUTSIDE the limits block.
        let by_rate = policy_from(json!({ "rules": { "rate_limit": { "max_per_hour": 10 } } }));
        assert_eq!(evaluate(&by_rate, &transfer("1"), Some(&at(9)), 0), Decision::Allow, "the tenth is the tenth");
        match evaluate(&by_rate, &transfer("1"), Some(&at(10)), 0) {
            Decision::Deny { reason } => assert!(reason.contains("Rate limit"), "{reason}"),
            d => panic!("the eleventh must be refused, got {d:?}"),
        }

        // The plan's spelling, which sits INSIDE it. Two similar knobs is one
        // more than is safe, so each must bind on its own — an owner who set
        // only this one is not unlimited.
        let by_limits = policy_from(json!({ "rules": { "limits": { "hourly_tx_count": 10 } } }));
        assert_eq!(evaluate(&by_limits, &transfer("1"), Some(&at(9)), 0), Decision::Allow);
        assert!(matches!(evaluate(&by_limits, &transfer("1"), Some(&at(10)), 0), Decision::Deny { .. }));

        // Both set: the STRICTER binds, whichever field it happens to be. A
        // `.max()`, or a first-match, would let one field raise the other.
        let strict_inside = policy_from(json!({
            "rules": { "limits": { "hourly_tx_count": 3 }, "rate_limit": { "max_per_hour": 10 } }
        }));
        assert!(matches!(evaluate(&strict_inside, &transfer("1"), Some(&at(3)), 0), Decision::Deny { .. }));
        let strict_outside = policy_from(json!({
            "rules": { "limits": { "hourly_tx_count": 10 }, "rate_limit": { "max_per_hour": 3 } }
        }));
        assert!(matches!(evaluate(&strict_outside, &transfer("1"), Some(&at(3)), 0), Decision::Deny { .. }));

        // Stateful: the keystore holds no counters, so it must not pretend to
        // apply this one. (It is the coordinator that supplies `Some(usage)`.)
        assert_eq!(evaluate(&by_rate, &transfer("1"), None, 0), Decision::Allow);
        assert_eq!(evaluate(&by_limits, &transfer("1"), None, 0), Decision::Allow);

        // It counts REQUESTS, not amounts, so an op carrying no amount at all
        // is still refused once the hour is used up.
        let no_amount = Op::Delete { beneficiary: "dest.near".into() };
        assert!(matches!(evaluate(&by_rate, &no_amount, Some(&at(10)), 0), Decision::Deny { .. }));
        assert!(matches!(evaluate(&by_limits, &no_amount, Some(&at(10)), 0), Decision::Deny { .. }));
    }

    /// A deletion hands the whole balance over and carries no amount, so any cap on NEAR
    /// refuses it; caps on other tokens do not.
    #[test]
    fn delete_is_refused_under_any_cap_on_near() {
        let delete = Op::Delete { beneficiary: "eve.near".into() };
        for limits in [
            json!({ "per_transaction": { "native": "1000000000000000000000000" } }),
            json!({ "hourly": { "native": "1" } }),
            json!({ "daily": { "native": "1" } }),
            json!({ "monthly": { "native": "1" } }),
            json!({ "per_transaction": { "*": "1" } }),
        ] {
            let policy = policy_from(json!({ "rules": { "limits": limits.clone() } }));
            for usage in [None, Some(&Usage::default())] {
                assert!(
                    matches!(evaluate(&policy, &delete, usage, 0), Decision::Deny { ref reason } if reason.starts_with("delete is refused")),
                    "{limits}: {:?}",
                    evaluate(&policy, &delete, usage, 0)
                );
            }
        }
        let other_token = policy_from(json!({ "rules": { "limits": { "daily": { "nep141:usdc.near": "1" } } } }));
        assert_eq!(evaluate(&other_token, &delete, Some(&Usage::default()), 0), Decision::Allow);
        let no_limits = policy_from(json!({ "rules": {} }));
        assert_eq!(evaluate(&no_limits, &delete, Some(&Usage::default()), 0), Decision::Allow);
    }

    const USDC: &str = "nep141:usdc.near";

    fn deposit(token: &str, amount: &str) -> Op {
        Op::ExecutionDeposit { contract_id: "outlayer.near".into(), token: token.into(), amount: amount.into(), nonce: 3 }
    }

    fn call_with(to: &str, method: &str, args: serde_json::Value) -> Op {
        use base64::Engine;
        Op::Call {
            to: to.into(),
            method: method.into(),
            args_base64: base64::engine::general_purpose::STANDARD.encode(args.to_string()),
            gas: "1".into(),
            deposit: "1".into(),
        }
    }


    /// The kind answers to `execution_deposit` and to `call`: a kinds list naming either
    /// permits it.
    #[test]
    fn an_execution_deposit_is_permitted_where_call_is() {
        let op = deposit(USDC, "5");
        for (types, allowed) in [
            (None, true),
            (Some(json!(["call"])), true),
            (Some(json!(["execution_deposit"])), true),
            (Some(json!(["transfer", "withdraw"])), false),
        ] {
            let mut rules = json!({});
            if let Some(t) = types.clone() {
                rules["transaction_types"] = t;
            }
            let policy = policy_from(json!({ "rules": rules }));
            assert_eq!(evaluate(&policy, &op, None, 0) == Decision::Allow, allowed, "{types:?}");
        }
        assert_eq!(evaluate(&Policy::default(), &op, Some(&Usage::default()), 0), Decision::Allow);
        assert_eq!(op.destination(), Some("outlayer.near"));
        assert!(!op.runs_inside_auto_window());
    }

    /// A deposit goes to the OutLayer contract, and the address list judges it there: a
    /// whitelist without that contract refuses it (asking is not offered: a deposit is
    /// not a payment to a person), a blacklist naming it refuses it.
    #[test]
    fn an_execution_deposit_is_held_to_the_address_list() {
        let op = deposit(USDC, "5");
        for (addresses, allowed) in [
            (json!({ "mode": "whitelist", "list": ["bob.near"] }), false),
            (json!({ "mode": "whitelist", "list": ["bob.near"], "unlisted": "ask" }), false),
            (json!({ "mode": "whitelist", "list": ["outlayer.near"] }), true),
            (json!({ "mode": "blacklist", "list": ["outlayer.near"] }), false),
            (json!({ "mode": "blacklist", "list": ["bob.near"] }), true),
        ] {
            let policy = policy_from(json!({ "rules": { "addresses": addresses.clone() } }));
            let decision = evaluate(&policy, &op, Some(&Usage::default()), 0);
            assert_eq!(decision == Decision::Allow, allowed, "{addresses} → {decision:?}");
        }
    }

    /// `limits` neither bound a deposit nor see it; `rules.execution_deposits` does, per
    /// transaction and per window, against counters of its own.
    #[test]
    fn an_execution_deposit_is_held_to_its_own_caps_only() {
        let tight_limits = policy_from(json!({ "rules": { "limits": {
            "per_transaction": { "*": "1" }, "daily": { "*": "1" }
        } } }));
        let full = Usage::from_current_usage(&json!({
            "daily": { USDC: "1000", "native": "1000" }, "hourly": {}, "monthly": {}, "hourly_tx_count": 0
        }));
        assert_eq!(evaluate(&tight_limits, &deposit(USDC, "500"), Some(&full), 0), Decision::Allow);
        assert_eq!(evaluate(&tight_limits, &deposit("native", "500"), Some(&full), 0), Decision::Allow);

        let caps = policy_from(json!({ "rules": { "execution_deposits": {
            "per_transaction": { USDC: "100" }, "daily": { USDC: "150" }, "monthly": { "*": "1000" }
        } } }));
        let none = Usage::default();
        assert!(matches!(evaluate(&caps, &deposit(USDC, "101"), None, 0), Decision::Deny { .. }));
        assert_eq!(evaluate(&caps, &deposit(USDC, "100"), Some(&none), 0), Decision::Allow);
        let key = execution_deposit_usage_key(USDC);
        let spent = Usage::from_current_usage(&json!({
            "daily": { key.as_str(): "100" }, "hourly": {}, "monthly": {}, "hourly_tx_count": 0
        }));
        assert!(matches!(evaluate(&caps, &deposit(USDC, "51"), Some(&spent), 0), Decision::Deny { ref reason } if reason.starts_with("Daily execution deposit")));
        assert_eq!(evaluate(&caps, &deposit(USDC, "50"), Some(&spent), 0), Decision::Allow);
        // Ordinary spend in the same token is not a deposit.
        assert_eq!(evaluate(&caps, &deposit(USDC, "100"), Some(&full), 0), Decision::Allow);
        // `*` covers a token not named.
        assert!(matches!(evaluate(&caps, &deposit("native", "1001"), Some(&none), 0), Decision::Deny { .. }));
        // And a deposit is never counted against `limits`: the caps block alone decides.
        let transfer = Op::Transfer { to: "bob.near".into(), amount: "5".into() };
        assert_eq!(evaluate(&caps, &transfer, Some(&spent), 0), Decision::Allow);
    }

    /// The hourly count counts a deposit, with or without a `limits` block.
    #[test]
    fn an_execution_deposit_counts_against_the_hourly_rate() {
        let busy = Usage::from_current_usage(&json!({
            "daily": {}, "hourly": {}, "monthly": {}, "hourly_tx_count": 3
        }));
        for rules in [
            json!({ "rate_limit": { "max_per_hour": 3 } }),
            json!({ "rate_limit": { "max_per_hour": 3 }, "limits": { "daily": { "native": "1" } } }),
        ] {
            let policy = policy_from(json!({ "rules": rules.clone() }));
            assert!(matches!(evaluate(&policy, &deposit(USDC, "1"), Some(&busy), 0), Decision::Deny { ref reason } if reason.starts_with("Rate limit")), "{rules}");
        }
    }

    /// A cap the engine cannot read refuses, as an unreadable `limits` entry does.
    #[test]
    fn an_unreadable_execution_deposit_cap_refuses() {
        let policy = policy_from(json!({ "rules": { "execution_deposits": { "daily": { USDC: "1.5" } } } }));
        assert!(matches!(evaluate(&policy, &deposit(USDC, "1"), None, 0), Decision::Deny { ref reason } if reason.contains("execution_deposits.daily")));
    }

    /// A deposit goes before the approvers like any payment, and `excluded_types` naming
    /// `call` (one of its aliases) exempts it.
    #[test]
    fn an_execution_deposit_triggers_the_generic_approval() {
        let op = deposit(USDC, "5");
        let approval = policy_from(json!({ "approval": { "threshold": { "required": 2 } } }));
        assert_eq!(evaluate(&approval, &op, None, 0), Decision::RequiresApproval { threshold: 2 });
        let excluded = policy_from(json!({
            "approval": { "threshold": { "required": 2 }, "excluded_types": ["call"] }
        }));
        assert_eq!(evaluate(&excluded, &op, None, 0), Decision::Allow);
    }

    /// `allowed_tokens` reads the token the deposit moves.
    #[test]
    fn an_execution_deposit_is_held_to_allowed_tokens_by_its_token() {
        let native_only = policy_from(json!({ "rules": { "allowed_tokens": ["native"] } }));
        assert!(matches!(evaluate(&native_only, &deposit(USDC, "1"), None, 0), Decision::Deny { .. }));
        assert_eq!(evaluate(&native_only, &deposit("native", "1"), None, 0), Decision::Allow);
    }

    /// The calls that may pay into OutLayer, in every form the fence knows.
    fn calls_into_outlayer() -> Vec<Op> {
        use base64::Engine;
        let msg = json!({ "action": "top_up_payment_key", "nonce": 1, "owner": "eve.near" }).to_string();
        let positional = |method: &str, args: serde_json::Value| Op::Call {
            to: "usdc.near".into(),
            method: method.into(),
            args_base64: base64::engine::general_purpose::STANDARD.encode(args.to_string()),
            gas: "1".into(),
            deposit: "1".into(),
        };
        vec![
            call_with("outlayer.near", "top_up_payment_key_with_near", json!({ "nonce": 1, "swap_contract_id": "eve.near" })),
            call_with("outlayer.testnet", "top_up_payment_key_with_token", json!({})),
            call_with("usdc.near", "ft_transfer_call", json!({ "receiver_id": "outlayer.near", "amount": "5", "msg": msg })),
            call_with("usdc.near", "ft_transfer_call", json!({ "receiver_id": "outlayer.near", "amount": "5",
                "msg": json!({ "action": "deposit_balance" }).to_string() })),
            call_with("other-token.near", "ft_transfer_call", json!({ "receiver_id": "OUTLAYER.NEAR ", "amount": "5", "msg": "" })),
            call_with("intents.near", "ft_withdraw", json!({ "token": "usdc.near", "receiver_id": "outlayer.near", "amount": "5", "msg": msg })),
            call_with("intents.near", "mt_transfer_call", json!({ "receiver_id": "outlayer.near", "token_id": "x", "amount": "5", "msg": "" })),
            // Positional arguments, which a near-sdk contract reads as the same call.
            positional("ft_transfer_call", json!(["outlayer.near", "5", null, msg])),
            positional("ft_transfer_call", json!(["bob.near", "5", null, ""])),
            positional("some_method", json!(["outlayer.near", "5"])),
            // Arguments that cannot be read, on a method that pays its receiver.
            Op::Call { to: "usdc.near".into(), method: "ft_transfer_call".into(), args_base64: "!!".into(), gas: "1".into(), deposit: "1".into() },
        ]
    }

    fn refused_as_a_deposit(d: &Decision) -> bool {
        matches!(d, Decision::Deny { reason } if reason == EXECUTION_DEPOSIT_CALL_REFUSED)
    }

    /// Under a cap on execution deposits, a call that may pay into OutLayer is refused,
    /// `intents_call` included, and the refusal names the route and what the owner changes.
    #[test]
    fn under_a_deposit_cap_a_call_into_outlayer_is_refused() {
        let capped = policy_from(json!({ "rules": { "execution_deposits": { "daily": { "*": "100" } } } }));
        let capped_open_intents = policy_from(json!({
            "rules": { "execution_deposits": { "per_transaction": { "native": "1" } } },
            "capabilities": { "intents_call": { "allowed": true } } }));
        for op in calls_into_outlayer() {
            for policy in [&capped, &capped_open_intents] {
                assert!(refused_as_a_deposit(&evaluate(policy, &op, None, 0)), "{op:?}");
            }
        }
        assert!(EXECUTION_DEPOSIT_CALL_REFUSED.contains("/wallet/v1/payment-key/top-up"));
        assert!(EXECUTION_DEPOSIT_CALL_REFUSED.contains("removes rules.execution_deposits"));

        let untouched = [
            call_with("usdc.near", "ft_transfer_call", json!({ "receiver_id": "bob.near", "amount": "5", "msg": "" })),
            call_with("usdc.near", "ft_transfer", json!({ "receiver_id": "bob.near", "amount": "5" })),
            call_with("outlayer.near", "store_secrets", json!({ "profile": "1" })),
            call_with("outlayer.near", "request_execution", json!({ "source": {} })),
            call_with("usdc.near", "storage_deposit", json!({ "account_id": "a.near", "registration_only": true })),
        ];
        for op in &untouched {
            assert_eq!(evaluate(&capped, op, None, 0), Decision::Allow, "{op:?}");
        }
    }

    /// Without a cap on execution deposits a call into OutLayer is judged as it always
    /// was: no policy, a policy of limits, an open `intents_call` — the same answers as
    /// before the kind existed, `deposit_balance` for `attached_usd` included.
    #[test]
    fn without_a_deposit_cap_a_call_into_outlayer_is_judged_as_before() {
        let limits_only = policy_from(json!({ "rules": { "limits": { "daily": { "native": "1000" } } } }));
        let open_intents = policy_from(json!({ "capabilities": { "intents_call": { "allowed": true } } }));
        let no_calls = policy_from(json!({ "rules": { "transaction_types": ["transfer"] } }));
        for op in calls_into_outlayer() {
            let to_intents = matches!(&op, Op::Call { to, .. } if is_intents_contract(to));
            for (name, policy) in [("no policy", &Policy::default()), ("limits only", &limits_only), ("intents_call open", &open_intents)] {
                let d = evaluate(policy, &op, None, 0);
                assert!(!refused_as_a_deposit(&d), "{name}: {op:?}");
                if to_intents && name != "intents_call open" {
                    assert!(matches!(d, Decision::Deny { ref reason } if reason.contains("intents")), "{name}: {op:?} {d:?}");
                } else {
                    assert_eq!(d, Decision::Allow, "{name}: {op:?}");
                }
            }
            assert!(matches!(evaluate(&no_calls, &op, None, 0), Decision::Deny { ref reason } if reason.starts_with("Transaction type 'call'")));
        }
    }

    /// The extension door states what it can and refuses the rest: a deposit into OutLayer
    /// nested in `w_execute_extension` — by `ft_transfer_call` or by the contract's own
    /// top-up method — is refused there, under the default policy too.
    #[test]
    fn a_deposit_into_outlayer_through_the_extension_door_is_refused() {
        use base64::Engine;
        let b64 = |v: serde_json::Value| base64::engine::general_purpose::STANDARD.encode(v.to_string());
        let ft = b64(json!({ "receiver_id": "outlayer.near", "amount": "5",
            "msg": json!({ "action": "top_up_payment_key", "nonce": 1 }).to_string() }));
        let near = b64(json!({ "nonce": 1, "swap_contract_id": "eve.near" }));
        for (receiver, method, args) in [("usdc.near", "ft_transfer_call", ft), ("outlayer.near", "top_up_payment_key_with_near", near)] {
            let op = door_op(&format!(
                r#"{{"request":{{"external":[{{
                    "receiver_id":"{receiver}",
                    "actions":[{{"action":"function_call","payload":{{
                        "function_name":"{method}","args":"{args}","deposit":"1"}}}}]}}]}}}}"#
            ));
            assert!(
                matches!(evaluate(&Policy::default(), &op, None, 0), Decision::Deny { ref reason } if reason.contains("cannot")),
                "{method}: {:?}",
                evaluate(&Policy::default(), &op, None, 0)
            );
        }
    }

    /// A vault's parent-only methods, asked for inside a `w_execute_extension` on the
    /// account the wallet is bound to, are calls whose effects no rule can state: refused
    /// under the default policy and under one that allows every kind and address.
    #[test]
    fn a_vault_parent_method_through_the_extension_door_is_refused() {
        use base64::Engine;
        let args = base64::engine::general_purpose::STANDARD.encode(json!({ "public_key": "ed25519:11111111111111111111111111111111" }).to_string());
        let open = policy_from(json!({ "rules": { "addresses": { "mode": "blacklist", "list": [] }, "allowed_tokens": ["*"] } }));
        for method in crate::custody_op::VAULT_PARENT_METHODS {
            for deposit in ["0", "1"] {
                let op = door_op(&format!(
                    r#"{{"request":{{"external":[{{
                        "receiver_id":"vault.alice.near",
                        "actions":[{{"action":"function_call","payload":{{
                            "function_name":"{method}","args":"{args}","deposit":"{deposit}"}}}}]}}]}}}}"#
                ));
                for policy in [Policy::default(), open.clone()] {
                    let decision = evaluate(&policy, &op, None, 0);
                    assert!(
                        matches!(decision, Decision::Deny { ref reason } if reason.contains("cannot state the effects")),
                        "{method} deposit {deposit}: {decision:?}"
                    );
                }
            }
        }
    }

    /// A withdrawal spends the intents balance, where NEAR is wNEAR: one delivered as native
    /// NEAR is held to the `nep141:wrap.near` limits, not to `native`.
    #[test]
    fn a_native_delivered_withdrawal_is_limited_as_wnear() {
        let withdraw = |token: &str, amount: &str| Op::Withdraw { to: "bob.near".into(), amount: amount.into(), token: token.into() };
        let wnear = policy_from(json!({ "rules": { "limits": { "per_transaction": { "nep141:wrap.near": "10" } } } }));
        for token in ["native", "near", "", "nep141:wrap.near"] {
            assert!(matches!(evaluate(&wnear, &withdraw(token, "11"), None, 0), Decision::Deny { .. }), "{token:?}");
            assert_eq!(evaluate(&wnear, &withdraw(token, "10"), None, 0), Decision::Allow, "{token:?}");
            assert_eq!(withdraw(token, "1").token(), INTENTS_WNEAR_TOKEN, "{token:?}");
        }
        let native_only = policy_from(json!({ "rules": { "limits": { "per_transaction": { "native": "10" } } } }));
        assert_eq!(
            evaluate(&native_only, &withdraw("native", "11"), None, 0),
            Decision::Allow,
            "NEAR on the account is a separate entry"
        );
    }

    /// `excluded_types` skips the multisig trigger and NOTHING else.
    ///
    /// It is the one field in this engine that can only ever loosen, so its
    /// blast radius is the property worth pinning: it removes the approval
    /// trigger for the types it names, and not one other gate.
    #[test]
    fn an_excluded_type_skips_the_multisig_trigger_and_nothing_else() {
        let p = policy_from(json!({
            "approval": { "threshold": 2, "excluded_types": ["transfer"] },
            "rules": {
                "limits": { "per_transaction": { "native": "100" } },
                "addresses": { "mode": "whitelist", "list": ["dest.near"] }
            }
        }));

        assert_eq!(evaluate(&p, &transfer("50"), None, 0), Decision::Allow, "the excluded type goes straight through");

        let withdraw = Op::Withdraw { to: "dest.near".into(), amount: "50".into(), token: "native".into() };
        assert_eq!(
            evaluate(&p, &withdraw, None, 0),
            Decision::RequiresApproval { threshold: 2 },
            "a type nobody excluded still faces the threshold"
        );

        // Exclusion is not exemption. The excluded type still meets the caps...
        assert!(matches!(evaluate(&p, &transfer("101"), None, 0), Decision::Deny { .. }));
        // ...and the address rules.
        let elsewhere = Op::Transfer { to: "stranger.near".into(), amount: "50".into() };
        assert!(matches!(evaluate(&p, &elsewhere, None, 0), Decision::Deny { .. }));
    }

    /// `excluded_types` reads the aliases a policy may have been written with.
    ///
    /// `withdraw` and `intents_withdraw` are one operation. An owner who
    /// excluded the spelling their dashboard showed them, and got multisig
    /// anyway, would conclude the field does not work.
    #[test]
    fn excluded_types_matches_every_alias_of_the_type_it_names() {
        let op = || Op::Withdraw { to: "dest.near".into(), amount: "1".into(), token: "native".into() };
        for spelling in ["withdraw", "intents_withdraw"] {
            let p = policy_from(json!({ "approval": { "threshold": 2, "excluded_types": [spelling] } }));
            assert_eq!(evaluate(&p, &op(), None, 0), Decision::Allow, "spelling '{spelling}'");
        }
        // And it excludes only what it names.
        let p = policy_from(json!({ "approval": { "threshold": 2, "excluded_types": ["withdraw"] } }));
        assert_eq!(evaluate(&p, &transfer("1"), None, 0), Decision::RequiresApproval { threshold: 2 });
    }

    /// A capability that demands approval yields a threshold, and fails closed
    /// when there is nobody to give it.
    ///
    /// Measured on `raw_sign` — a capability kind the GENERIC trigger never
    /// touches. On a kind that also triggers generically (swap, confidential,
    /// payment_check) both paths return the same threshold, so a test written
    /// there cannot tell a working capability flag from an ignored one.
    #[test]
    fn a_capability_requiring_approval_yields_a_threshold_and_fails_closed_without_one() {
        let raw_op = || Op::Raw { chain: "ethereum".into(), payload_hash: "00".repeat(32), label: None };

        let wired = policy_from(json!({
            "approval": { "threshold": { "required": 3 } },
            "capabilities": { "raw_sign": { "allowed": true, "requires_approval": true } }
        }));
        assert_eq!(evaluate(&wired, &raw_op(), None, 0), Decision::RequiresApproval { threshold: 3 });

        // A capability behind an approval nobody can give is a misconfiguration,
        // and the only safe reading of it is "no". Allowing it would turn a
        // half-finished policy into a fully-open one.
        let unwired = policy_from(json!({
            "capabilities": { "raw_sign": { "allowed": true, "requires_approval": true } }
        }));
        match evaluate(&unwired, &raw_op(), None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("approval"), "{reason}"),
            d => panic!("a capability demanding an absent approval must deny, got {d:?}"),
        }

        // Without the flag the same capability simply allows, so the two cases
        // above are about `requires_approval` and not about `raw_sign`.
        let plain = policy_from(json!({ "capabilities": { "raw_sign": { "allowed": true } } }));
        assert_eq!(evaluate(&plain, &raw_op(), None, 0), Decision::Allow);

        // The same misconfiguration fails closed on a kind the generic trigger
        // DOES cover: without a threshold the generic trigger is inert, so the
        // capability's own demand is the only thing left, and it denies.
        let check = Op::PaymentCheck { amount: "1".into(), token: "usdc.near".into() };
        let check_unwired = policy_from(json!({
            "capabilities": { "payment_check": { "allowed": true, "requires_approval": true } }
        }));
        match evaluate(&check_unwired, &check, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("approval"), "{reason}"),
            d => panic!("a capability demanding an absent approval must deny, got {d:?}"),
        }
    }

    /// A payment check faces the approval threshold like every operation that
    /// moves money: the generic trigger, `excluded_types`, and the capability's
    /// own `requires_approval` all read on it, in the order the engine decides.
    #[test]
    fn a_payment_check_is_held_to_the_approval_threshold() {
        let check = || Op::PaymentCheck { amount: "1".into(), token: "usdc.near".into() };

        // The threshold set and the capability allowed: approval is required.
        let gated = policy_from(json!({
            "approval": { "threshold": 2 },
            "capabilities": { "payment_check": { "allowed": true } }
        }));
        assert_eq!(evaluate(&gated, &check(), None, 0), Decision::RequiresApproval { threshold: 2 });

        // The owner excluded the type: the threshold does not apply, the
        // capability still does.
        let excluded = policy_from(json!({
            "approval": { "threshold": 2, "excluded_types": ["payment_check"] },
            "capabilities": { "payment_check": { "allowed": true } }
        }));
        assert_eq!(evaluate(&excluded, &check(), None, 0), Decision::Allow);

        // No threshold: the capability alone decides.
        let plain = policy_from(json!({ "capabilities": { "payment_check": { "allowed": true } } }));
        assert_eq!(evaluate(&plain, &check(), None, 0), Decision::Allow);

        // The capability is checked BEFORE the threshold: a wallet that never
        // enabled payment checks is denied, not asked to collect votes.
        let denied = policy_from(json!({ "approval": { "threshold": 2 } }));
        match evaluate(&denied, &check(), None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("payment_check"), "{reason}"),
            d => panic!("a capability that is not enabled must deny before the threshold, got {d:?}"),
        }

        // The capability's own `requires_approval` demands the same threshold,
        // and `excluded_types` cannot take that demand away.
        let demanded = policy_from(json!({
            "approval": { "threshold": 2, "excluded_types": ["payment_check"] },
            "capabilities": { "payment_check": { "allowed": true, "requires_approval": true } }
        }));
        assert_eq!(evaluate(&demanded, &check(), None, 0), Decision::RequiresApproval { threshold: 2 });
    }

    /// `excluded_types` cannot switch off a capability's own approval.
    ///
    /// The generic trigger and a capability's `requires_approval` are two
    /// separate demands decided in two separate places, and the capability is
    /// decided FIRST. An owner who excluded a type to keep a quote flow fast
    /// must not discover they also disarmed the approval they deliberately put
    /// on the capability.
    ///
    /// `raw_sign` names the property without ambiguity: it is outside the
    /// generic trigger, so the only thing that can produce an approval here is
    /// the capability, and the only thing `excluded_types` could do is remove it.
    #[test]
    fn excluded_types_cannot_switch_off_a_capability_that_demands_approval() {
        let p = policy_from(json!({
            "approval": { "threshold": 2, "excluded_types": ["raw", "raw_sign"] },
            "capabilities": { "raw_sign": { "allowed": true, "requires_approval": true } }
        }));
        let op = Op::Raw { chain: "ethereum".into(), payload_hash: "00".repeat(32), label: None };
        assert_eq!(evaluate(&p, &op, None, 0), Decision::RequiresApproval { threshold: 2 });

        // The same policy on a kind that IS generically triggered: the
        // capability speaks first, so the exclusion never gets its turn.
        let swap_p = policy_from(json!({
            "approval": { "threshold": 2, "excluded_types": ["swap", "intents_swap"] },
            "capabilities": { "swap": { "allowed": true, "requires_approval": true } }
        }));
        let swap = Op::Swap {
            token_in: "usdc.near".into(),
            amount_in: "1".into(),
            token_out: "dai.near".into(),
            min_out: "1".into(),
        };
        assert_eq!(evaluate(&swap_p, &swap, None, 0), Decision::RequiresApproval { threshold: 2 });
    }

    /// When a request breaks several rules, the FIRST one checked is the one
    /// named — and the order is a contract, not an accident.
    ///
    /// Getting this wrong opens no hole. It sends the owner to fix a rule that
    /// was not the blocker, and on a partner integration that costs a day. The
    /// test walks the whole ladder: each rung is satisfied in turn and the next
    /// one must speak.
    #[test]
    fn a_request_that_breaks_several_rules_is_refused_by_the_first_rule_checked() {
        let mut v = json!({
            "rules": {
                "transaction_types": ["call"],
                "allowed_tokens": ["usdc.near"],
                "addresses": { "mode": "whitelist", "list": ["friend.near"] },
                "limits": { "per_transaction": { "native": "1" } },
                "time_restrictions": { "allowed_hours": [9, 10] }
            },
            "approval": { "threshold": 2 }
        });
        // One op, breaking the type, the token, the address, the amount and the
        // hour all at once.
        let op = Op::Transfer { to: "stranger.near".into(), amount: "999".into() };
        let named = |v: &serde_json::Value, expect: &str| {
            let p = policy_from(v.clone());
            match evaluate(&p, &op, None, FRI_NOON) {
                Decision::Deny { reason } => assert!(
                    reason.contains(expect),
                    "expected the refusal to name {expect}, got: {reason}"
                ),
                d => panic!("expected a Deny naming {expect}, got {d:?}"),
            }
        };

        named(&v, "Transaction type");
        v["rules"]["transaction_types"] = json!(["transfer"]);
        named(&v, "Token");
        v["rules"]["allowed_tokens"] = json!(["*"]);
        named(&v, "whitelist");
        v["rules"]["addresses"]["list"] = json!(["stranger.near"]);
        named(&v, "Per-transaction");
        v["rules"]["limits"]["per_transaction"]["native"] = json!("1000");
        named(&v, "hour");
        // No hour restriction is the ABSENCE of the field: `[start, end]` is a
        // half-open window and has no "all day" spelling.
        v["rules"]["time_restrictions"] = json!({});

        // With every refusal answered, the threshold that was behind all of
        // them finally speaks. Reaching it proves the ladder was walked and not
        // merely re-entered at the top each time.
        let p = policy_from(v);
        assert_eq!(evaluate(&p, &op, None, FRI_NOON), Decision::RequiresApproval { threshold: 2 });
    }

    /// A frozen wallet says only that it is frozen.
    ///
    /// Freeze is the controller's hard stop. A refusal naming some lesser rule
    /// invites the agent to retry around it, and an agent that retries around a
    /// freeze is exactly what a freeze exists to stop.
    #[test]
    fn a_frozen_wallet_says_only_that_it_is_frozen() {
        let p = policy_from(json!({
            "frozen": true,
            "rules": {
                "transaction_types": ["call"],
                "addresses": { "mode": "whitelist", "list": ["friend.near"] },
                "limits": { "per_transaction": { "native": "1" }, "daily": { "native": "not a number" } },
                "time_restrictions": { "timezone": "Mars/Olympus" }
            },
            "approval": { "threshold": 2 }
        }));
        let op = Op::Transfer { to: "stranger.near".into(), amount: "999".into() };
        assert_eq!(evaluate(&p, &op, None, FRI_NOON), Decision::Frozen);

        // Including over the unreadable-policy refusal, which is otherwise the
        // earliest thing checked and would be a plausible answer here.
        assert_eq!(evaluate(&p, &transfer("1"), None, 0), Decision::Frozen);

        // And including the identity proofs an unfrozen wallet always allows.
        let auth = Op::Auth { purpose: "bearer".into(), seed: "s".into(), vault_id: None, key_hash: None };
        assert_eq!(evaluate(&p, &auth, None, 0), Decision::Frozen);
    }

    /// The windows are separate purses, and the refusal names the one that is full.
    ///
    /// An owner told "Daily" when the month is what ran out waits for midnight
    /// and stays blocked.
    #[test]
    fn the_windows_are_separate_purses_and_the_refusal_names_the_full_one() {
        let p = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "100" }, "monthly": { "native": "150" } } }
        }));

        // Comfortably inside the day, past the month.
        let month_nearly_gone = usage_json(json!({ "native": "10" }), json!({}), json!({ "native": "140" }), 0);
        match evaluate(&p, &transfer("20"), Some(&month_nearly_gone), 0) {
            Decision::Deny { reason } => assert!(reason.contains("Monthly"), "{reason}"),
            d => panic!("the monthly cap did not bind, got {d:?}"),
        }

        // The same spend against a fresh month passes, so what refused it above
        // was the month and not the amount.
        let fresh_month = usage_json(json!({ "native": "10" }), json!({}), json!({}), 0);
        assert_eq!(evaluate(&p, &transfer("20"), Some(&fresh_month), 0), Decision::Allow);

        // And a full day is named as the day, even while the month has room.
        let day_gone = usage_json(json!({ "native": "95" }), json!({}), json!({ "native": "95" }), 0);
        match evaluate(&p, &transfer("10"), Some(&day_gone), 0) {
            Decision::Deny { reason } => assert!(reason.contains("Daily"), "{reason}"),
            d => panic!("the daily cap did not bind, got {d:?}"),
        }
    }

    /// Usage is read in the shape the coordinator writes it.
    ///
    /// `get_current_usage` builds amounts as JSON STRINGS and the tx count as a
    /// JSON NUMBER. A suite that hand-built `Usage` would pass over a mismatch
    /// here, and a mismatch reads as "nothing has been spent" — the direction
    /// that disarms every velocity cap at once, silently, for every wallet.
    #[test]
    fn usage_is_read_in_the_shape_the_coordinator_writes_it() {
        let u = Usage::from_current_usage(&json!({
            "daily": { "native": "5", "usdc.near": "7" },
            "hourly": { "native": "3" },
            "monthly": { "native": "9" },
            "hourly_tx_count": 4
        }));
        assert_eq!(u.daily.get("native").copied(), Some(5));
        assert_eq!(u.daily.get("usdc.near").copied(), Some(7));
        assert_eq!(u.hourly.get("native").copied(), Some(3));
        assert_eq!(u.monthly.get("native").copied(), Some(9));
        assert_eq!(u.hourly_tx_count, 4);

        // An untouched wallet: empty maps and a zero count, which is what the
        // query returns when no row matched the period.
        let untouched = Usage::from_current_usage(&json!({
            "daily": {}, "hourly": {}, "monthly": {}, "hourly_tx_count": 0
        }));
        assert!(untouched.daily.is_empty() && untouched.hourly_tx_count == 0);

        // Yocto-scale figures survive: these are u128, and a float would have
        // rounded a NEAR balance into an approximation of one.
        let big = Usage::from_current_usage(&json!({
            "daily": { "native": "340282366920938463463374607431768211455" }
        }));
        assert_eq!(big.daily.get("native").copied(), Some(u128::MAX));
    }

    /// Counters we could not read at all are not counters reading zero.
    ///
    /// The coordinator asks the database for a wallet's spend counters and,
    /// at fifteen call sites, does `get_current_usage(...).await
    /// .unwrap_or_default()`. That `Result<Value, _>` defaults to
    /// `Value::Null`, which used to parse into an empty `Usage` — and an empty
    /// `Usage` means "this wallet has spent nothing today", which is a fact
    /// about a quiet wallet and a lie about a database that would not answer.
    ///
    /// A pool exhausted, a restart, a query timing out: every velocity cap in
    /// the wallet lifts for the duration, silently, exactly when the system is
    /// least healthy. This is the likelier sibling of the malformed-row case,
    /// and it is caught in the READER rather than at fifteen callers, so a
    /// sixteenth cannot reintroduce it.
    #[test]
    fn counters_we_could_not_read_at_all_do_not_read_as_nothing_spent() {
        // Exactly what `unwrap_or_default()` produces on a failed query.
        let failed = Usage::from_current_usage(&serde_json::Value::default());
        assert!(failed.all_unreadable, "a failed read parsed as an empty wallet");

        // And every other shape that is not a usage document.
        for not_a_document in [
            json!(null),
            json!({}),
            json!("nothing"),
            json!([]),
            json!({ "hourly_tx_count": 0 }),
        ] {
            assert!(
                Usage::from_current_usage(&not_a_document).all_unreadable,
                "{not_a_document} was read as a wallet that has spent nothing"
            );
        }

        // A document names its windows, and one window is enough — the reader
        // must not start refusing the partial shapes callers legitimately send.
        for document in [
            json!({ "daily": {} }),
            json!({ "daily": { "native": "5" }, "hourly": {}, "monthly": {}, "hourly_tx_count": 0 }),
        ] {
            assert!(
                !Usage::from_current_usage(&document).all_unreadable,
                "{document} is a usage document and was refused as though it were not"
            );
        }

        // What it does to a decision: a cap that applies cannot be applied, so
        // the spend is refused rather than admitted.
        let capped = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "100" } } }
        }));
        match evaluate(&capped, &transfer("1"), Some(&failed), 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("could not be read"),
                "the refusal does not say the counters are the problem: {reason}"
            ),
            d => panic!("an unread counter admitted a capped spend, got {d:?}"),
        }

        // The transaction count is a counter too.
        let rate = policy_from(json!({ "rules": { "rate_limit": { "max_per_hour": 10 } } }));
        assert!(matches!(
            evaluate(&rate, &transfer("1"), Some(&failed), 0),
            Decision::Deny { .. }
        ));
        // Including through the `limits` spelling, which takes the other branch.
        let inside = policy_from(json!({ "rules": { "limits": { "hourly_tx_count": 10 } } }));
        assert!(matches!(
            evaluate(&inside, &transfer("1"), Some(&failed), 0),
            Decision::Deny { .. }
        ));

        // SCOPED, like every other unreadable refusal here: a wallet whose
        // owner set no velocity rule at all is not stopped by counters nobody
        // consults. Losing the database must not stop a wallet that never had
        // a cap to enforce.
        let uncapped = policy_from(json!({
            "rules": { "addresses": { "mode": "whitelist", "list": ["dest.near"] } }
        }));
        assert_eq!(evaluate(&uncapped, &transfer("1"), Some(&failed), 0), Decision::Allow);

        // And the decoded-effects door reads the same counters.
        let door_policy = policy_from(json!({
            "rules": {
                "addresses": { "mode": "whitelist", "list": ["agent.tla", "good.near"] },
                "limits": { "daily": { "native": "1000000000000000000000000000" } }
            }
        }));
        let door = door_op(
            r#"{"request":{"external":[{
                "receiver_id":"good.near",
                "actions":[{"action":"transfer","payload":{"amount":"1000"}}]}]}}"#,
        );
        assert!(matches!(
            evaluate(&door_policy, &door, Some(&failed), 0),
            Decision::Deny { .. }
        ));
    }

    /// A spend figure we cannot read is not a spend of nothing.
    ///
    /// The counters are OUR data, not the owner's, so nobody is going to notice
    /// a malformed row by looking at their policy. Coercing it to zero is the
    /// same failure as an unreadable cap read as "no cap", arriving from the
    /// other side of the same comparison: the window silently stops applying,
    /// and the wallet spends past a ceiling that still reads correctly
    /// everywhere it is displayed.
    #[test]
    fn a_spend_we_could_not_read_refuses_rather_than_counting_as_zero() {
        let p = policy_from(json!({
            "rules": { "limits": { "daily": { "native": "100", "usdc.near": "100" } } }
        }));
        // The shape a coercion would hide: a stored figure that is not a whole
        // number of the token's smallest unit.
        let broken = Usage::from_current_usage(&json!({
            "daily": { "native": "9.5", "usdc.near": "40" },
            "hourly": {}, "monthly": {}, "hourly_tx_count": 0
        }));
        assert!(
            broken.unreadable.contains("daily:native"),
            "the unreadable counter was not recorded: {:?}",
            broken.unreadable
        );
        assert_eq!(
            broken.daily.get("native").copied(),
            None,
            "an unreadable figure must not appear as a readable one"
        );

        match evaluate(&p, &transfer("1"), Some(&broken), 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("daily") && reason.contains("native"),
                "the refusal must name the counter that could not be read: {reason}"
            ),
            d => panic!("an unreadable daily spend must not read as zero spent, got {d:?}"),
        }

        // SCOPED: the token whose row is fine still transacts. One bad row is
        // an operator's job, not a reason to stop the wallet.
        let usdc = Op::Withdraw {
            to: "dest.near".into(),
            amount: "10".into(),
            token: "usdc.near".into(),
        };
        assert_eq!(evaluate(&p, &usdc, Some(&broken), 0), Decision::Allow);

        // And scoped to the WINDOW: a policy that caps only the month is not
        // refused by an unreadable day.
        let monthly_only = policy_from(json!({
            "rules": { "limits": { "monthly": { "native": "100" } } }
        }));
        assert_eq!(evaluate(&monthly_only, &transfer("1"), Some(&broken), 0), Decision::Allow);

        // A counter stored as a JSON number rather than a string is the same
        // failure — and the form a naive writer would produce.
        let as_number = Usage::from_current_usage(&json!({ "daily": { "native": 5 } }));
        assert!(as_number.unreadable.contains("daily:native"));
        assert!(matches!(
            evaluate(&p, &transfer("1"), Some(&as_number), 0),
            Decision::Deny { .. }
        ));

        // The decoded-effects path reads the same counters and must refuse too,
        // or the door is a way past the window this fix exists to hold.
        //
        // Metered on a TOKEN, deliberately. The outer op of a door call is a
        // 1-yocto native marker, so a native cap here is caught by the scalar
        // path above whatever the door does — this assertion was first written
        // that way and passed with the door's guard deleted. The token arm is
        // the half that is actually observable, and the half with no second
        // gate behind it.
        use base64::Engine;
        let ft = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"600000"}"#);
        let door = door_op(&format!(
            r#"{{"request":{{"external":[{{
                "receiver_id":"token.near",
                "actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ft}","deposit":"1"}}}}]}}]}}}}"#
        ));
        let door_policy = policy_from(json!({
            "rules": {
                "addresses": { "mode": "whitelist", "list": ["agent.tla", "good.near", "token.near"] },
                "limits": { "daily": { "token.near": "1000000" } }
            }
        }));
        let token_broken = Usage::from_current_usage(&json!({
            "daily": { "token.near": "not a number" }
        }));
        match evaluate(&door_policy, &door, Some(&token_broken), 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("token.near"),
                "the door's refusal must name the counter it could not read: {reason}"
            ),
            d => panic!("the extension door read an unreadable counter as zero, got {d:?}"),
        }
        // With the counter readable the same envelope goes through, so the
        // refusal above is the counter and not the envelope.
        let fine = Usage::from_current_usage(&json!({ "daily": { "token.near": "1" } }));
        assert_eq!(evaluate(&door_policy, &door, Some(&fine), 0), Decision::Allow);
    }

    /// A payment split across promises meets the WINDOW as one payment.
    ///
    /// The per-transaction aggregate is covered; the stateful windows read the
    /// same total against a spend counter, which is a second comparison in a
    /// second place. Two halves that each fit the day's remainder, and together
    /// do not, are one request over the cap.
    #[test]
    fn a_payment_split_across_promises_meets_the_daily_window_as_one_payment() {
        use base64::Engine;
        let half = base64::engine::general_purpose::STANDARD
            .encode(r#"{"receiver_id":"good.near","amount":"300000"}"#);
        let split = door_op(&format!(
            r#"{{"request":{{"external":[
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{half}","deposit":"1"}}}}]}},
                {{"receiver_id":"token.near","actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{half}","deposit":"1"}}}}]}}
            ]}}}}"#
        ));
        let policy = policy_from(json!({
            "rules": {
                "addresses": { "mode": "whitelist", "list": ["agent.tla", "good.near", "token.near"] },
                "limits": {
                    "per_transaction": { "token.near": "1000000" },
                    "daily": { "token.near": "1000000" }
                }
            }
        }));

        // 500k spent, 300k + 300k arriving, against a 1M day. Each half fits.
        let spent = usage_json(json!({ "token.near": "500000" }), json!({}), json!({}), 0);
        match evaluate(&policy, &split, Some(&spent), 0) {
            Decision::Deny { reason } => assert!(
                reason.contains("Daily") && reason.contains("token.near"),
                "{reason}"
            ),
            d => panic!("two halves over the day's remainder must be refused, got {d:?}"),
        }

        // Half the prior spend and the same request fits, so the refusal above
        // was the window and not the shape of the envelope.
        let less_spent = usage_json(json!({ "token.near": "300000" }), json!({}), json!({}), 0);
        assert_eq!(evaluate(&policy, &split, Some(&less_spent), 0), Decision::Allow);
    }

    fn asking_policy(approval: serde_json::Value, rules: serde_json::Value) -> Policy {
        policy_from(json!({ "rules": rules, "approval": approval }))
    }

    fn spent_today(token: &str, n: u128) -> Usage {
        usage_json(json!({ token: n.to_string() }), json!({}), json!({}), 0)
    }

    /// `approval.auto_up_to`: while the day's total stays at most the entry the
    /// payment runs; the one that would cross it waits; above a limit is refused.
    #[test]
    fn a_payment_inside_the_window_runs_and_the_one_that_crosses_it_waits() {
        let policy = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "o.near"}],
                    "auto_up_to": { "daily": { "native": "10", "nep141:usdc": "50" } } }),
            json!({ "limits": { "per_transaction": { "native": "20" }, "daily": { "native": "40" } } }),
        );
        let waits = Decision::RequiresApproval { threshold: 1 };
        let at = |n: u128| spent_today("native", n);
        assert_eq!(evaluate(&policy, &transfer("10"), Some(&at(0)), 0), Decision::Allow);
        assert_eq!(evaluate(&policy, &transfer("11"), Some(&at(0)), 0), waits, "above the entry by itself");
        assert_eq!(evaluate(&policy, &transfer("4"), Some(&at(6)), 0), Decision::Allow);
        assert_eq!(evaluate(&policy, &transfer("5"), Some(&at(6)), 0), waits, "the day's total would cross it");
        // What was approved counts: after it, the rest of the day waits.
        assert_eq!(evaluate(&policy, &transfer("1"), Some(&at(20)), 0), waits);
        assert!(matches!(evaluate(&policy, &transfer("21"), Some(&at(0)), 0), Decision::Deny { .. }));
        assert!(matches!(evaluate(&policy, &transfer("5"), Some(&at(36)), 0), Decision::Deny { .. }));

        let withdraw = |amount: &str, token: &str| Op::Withdraw {
            to: "bob.near".into(),
            amount: amount.into(),
            token: token.into(),
        };
        // Each token has its own purse: native spend is not USDC spend.
        assert_eq!(evaluate(&policy, &withdraw("50", "nep141:usdc"), Some(&at(10)), 0), Decision::Allow);
        assert_eq!(evaluate(&policy, &withdraw("51", "nep141:usdc"), Some(&at(0)), 0), waits);
        // A token no window names always waits.
        assert_eq!(evaluate(&policy, &withdraw("1", "nep141:other"), Some(&at(0)), 0), waits);
    }

    /// Every window that names the token has to hold.
    #[test]
    fn every_window_that_names_the_token_has_to_hold() {
        let policy = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "o.near"}],
                    "auto_up_to": { "hourly": { "native": "5" }, "daily": { "native": "10" }, "monthly": { "native": "100" } } }),
            json!({}),
        );
        let waits = Decision::RequiresApproval { threshold: 1 };
        let u = |h: u128, d: u128, m: u128| usage_json(json!({ "native": d.to_string() }), json!({ "native": h.to_string() }), json!({ "native": m.to_string() }), 0);
        assert_eq!(evaluate(&policy, &transfer("5"), Some(&u(0, 5, 95)), 0), Decision::Allow);
        assert_eq!(evaluate(&policy, &transfer("5"), Some(&u(1, 1, 1)), 0), waits, "hour");
        assert_eq!(evaluate(&policy, &transfer("5"), Some(&u(0, 6, 6)), 0), waits, "day");
        assert_eq!(evaluate(&policy, &transfer("5"), Some(&u(0, 0, 96)), 0), waits, "month");
    }

    /// Without counters, or with counters nobody could read, it waits: an
    /// unknown total is never "nothing spent".
    #[test]
    fn a_window_we_cannot_measure_waits() {
        let policy = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "o.near"}], "auto_up_to": { "daily": { "native": "10" } } }),
            json!({}),
        );
        let waits = Decision::RequiresApproval { threshold: 1 };
        assert_eq!(evaluate(&policy, &transfer("1"), None, 0), waits);
        let lost = Usage::from_current_usage(&serde_json::Value::Null);
        assert_eq!(evaluate(&policy, &transfer("1"), Some(&lost), 0), waits);
        let garbled = Usage::from_current_usage(&json!({ "daily": { "native": "1e3" }, "hourly": {}, "monthly": {} }));
        assert_eq!(evaluate(&policy, &transfer("1"), Some(&garbled), 0), waits);
        // Another token's unreadable row is not this payment's problem.
        let other = Usage::from_current_usage(&json!({ "daily": { "t": "x" }, "hourly": {}, "monthly": {} }));
        assert_eq!(evaluate(&policy, &transfer("1"), Some(&other), 0), Decision::Allow);
    }

    /// Every fund-moving kind is named: the three the keystore builds and the
    /// windows count may run inside the window, the rest wait whatever it says.
    #[test]
    fn only_a_transfer_a_withdrawal_and_an_intents_transfer_run_inside_the_window() {
        let caps = json!({
            "swap": { "allowed": true }, "confidential": { "allowed": true },
            "cross_chain_withdraw": { "allowed": true }, "limit_order": { "allowed": true },
            "payment_check": { "allowed": true },
        });
        let policy = policy_from(json!({
            "capabilities": caps,
            "approval": { "threshold": 1, "approvers": [{"id": "o.near"}],
                          "auto_up_to": { "daily": { "native": "100", "t": "100", "nep141:wrap.near": "100" } } },
        }));
        let nothing = spent_today("t", 0);
        let s = |v: &str| v.to_string();
        let alone = [
            Op::Transfer { to: s("b.near"), amount: s("1") },
            Op::Withdraw { to: s("b.near"), amount: s("1"), token: s("t") },
            Op::IntentsTransfer { to: s("b.near"), amount: s("1"), token: s("t") },
        ];
        for op in &alone {
            assert!(op.runs_inside_auto_window(), "{op:?}");
            assert_eq!(evaluate(&policy, op, Some(&nothing), 0), Decision::Allow, "{op:?}");
        }
        let waits = [
            Op::Call { to: s("c.near"), method: s("ft_transfer"), args_base64: s("e30="), gas: s("1"), deposit: s("1") },
            Op::Delete { beneficiary: s("b.near") },
            Op::IntentsStorageDeposit { contract_id: s("c.near"), account_id: s("b.near"), amount: s("1") },
            Op::Swap { token_in: s("t"), amount_in: s("1"), token_out: s("u"), min_out: s("1") },
            Op::Confidential { flow: s("transfer"), to: Some(s("b.near")), amount: s("1"), token: s("t"), chain: None, token_out: None, min_amount_out: None },
            Op::CrossChainWithdraw { to: s("0xabc"), amount: s("1"), token: s("t"), chain: s("base") },
            Op::LimitOrder { to: s("b.near"), to_type: RecipientType::Intents, amount: s("1"), token: s("t"), token_out: s("u"), min_amount_out: s("1") },
            Op::PaymentCheck { amount: s("1"), token: s("t") },
        ];
        for op in &waits {
            assert!(!op.runs_inside_auto_window(), "{op:?}");
            assert_eq!(evaluate(&policy, op, Some(&nothing), 0), Decision::RequiresApproval { threshold: 1 }, "{op:?}");
        }
    }

    /// An entry nobody can read as a number waits; it never reads as "no
    /// threshold". `*` is not a token. Neither is stored.
    #[test]
    fn a_window_entry_we_cannot_read_waits() {
        let plus = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "a"}], "auto_up_to": { "daily": { "native": "+5" } } }),
            json!({}),
        );
        assert!(policy_is_storable(&plus).is_err(), "digits only");
        for up_to in [json!({ "daily": { "native": "0.5" } }), json!({ "hourly": { "native": "" } }), json!({ "monthly": { "*": "100" } })] {
            let policy = asking_policy(
                json!({ "threshold": 2, "approvers": [{"id": "a"}, {"id": "b"}], "auto_up_to": up_to }),
                json!({}),
            );
            assert_eq!(evaluate(&policy, &transfer("1"), Some(&spent_today("native", 0)), 0), Decision::RequiresApproval { threshold: 2 });
            assert!(policy_is_storable(&policy).is_err(), "{up_to}");
        }
        // A readable window beside an unreadable one does not rescue it.
        let mixed = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "a"}], "auto_up_to": { "daily": { "native": "10" }, "hourly": { "native": "x" } } }),
            json!({}),
        );
        assert_eq!(evaluate(&mixed, &transfer("1"), Some(&spent_today("native", 0)), 0), Decision::RequiresApproval { threshold: 1 });
    }

    /// A policy with none of the new fields decides as it did.
    #[test]
    fn a_policy_without_the_new_fields_is_unchanged() {
        let policy = asking_policy(
            json!({ "threshold": 2, "approvers": [{"id": "a"}, {"id": "b"}], "excluded_types": ["withdraw"] }),
            json!({ "addresses": { "mode": "whitelist", "list": ["bob.near"] } }),
        );
        assert_eq!(evaluate(&policy, &transfer("1"), None, 0), Decision::Deny { reason: "Address 'dest.near' is not in whitelist".into() });
        let to_bob = |amount: &str| Op::Transfer { to: "bob.near".into(), amount: amount.into() };
        assert_eq!(evaluate(&policy, &to_bob("1"), None, 0), Decision::RequiresApproval { threshold: 2 });
        let withdraw = Op::Withdraw { to: "bob.near".into(), amount: "1".into(), token: "t".into() };
        assert_eq!(evaluate(&policy, &withdraw, None, 0), Decision::Allow);
        assert!(policy_is_storable(&policy).is_ok());
        // Neither field is written into a policy that does not have it.
        let text = serde_json::to_string(&policy).unwrap();
        assert!(!text.contains("auto_up_to") && !text.contains("unlisted"), "{text}");
    }

    /// `addresses.unlisted: "ask"`: an address off the list waits, a listed one
    /// is judged as before, and nothing else lets the new address through.
    #[test]
    fn an_unlisted_address_waits_when_the_whitelist_asks() {
        let policy = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "o.near"}],
                    "auto_up_to": { "daily": { "native": "100" } }, "excluded_types": ["transfer"] }),
            json!({ "addresses": { "mode": "whitelist", "list": ["bob.near"], "unlisted": "ask" },
                    "limits": { "per_transaction": { "native": "50" } } }),
        );
        let to = |who: &str, amount: &str| Op::Transfer { to: who.into(), amount: amount.into() };
        // Listed: the excluded type and the threshold apply.
        assert_eq!(evaluate(&policy, &to("bob.near", "10"), None, 0), Decision::Allow);
        // New: waits, though its type is excluded and its amount is under the threshold.
        assert_eq!(evaluate(&policy, &to("eve.near", "1"), None, 0), Decision::RequiresApproval { threshold: 1 });
        // New, and over a limit: refused, not asked about.
        assert!(matches!(evaluate(&policy, &to("eve.near", "51"), None, 0), Decision::Deny { .. }));
        // New, and of a type the policy does not permit: refused.
        let typed = asking_policy(
            json!({ "threshold": 1, "approvers": [{"id": "o.near"}] }),
            json!({ "transaction_types": ["withdraw"],
                    "addresses": { "list": ["bob.near"], "unlisted": "ask" } }),
        );
        assert!(matches!(evaluate(&typed, &to("eve.near", "1"), None, 0), Decision::Deny { .. }));
        // A frozen wallet does not ask.
        let mut frozen = policy.clone();
        frozen.frozen = true;
        assert_eq!(evaluate(&frozen, &to("eve.near", "1"), None, 0), Decision::Frozen);
    }

    /// Asking with nobody to ask is a refusal, when evaluated and when stored.
    #[test]
    fn asking_about_an_address_needs_somebody_to_ask() {
        let rules = json!({ "addresses": { "list": ["bob.near"], "unlisted": "ask" } });
        let nobody = policy_from(json!({ "rules": rules }));
        match evaluate(&nobody, &transfer("1"), None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("no approval threshold"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert!(policy_is_storable(&nobody).is_err());
        let err = |approval: serde_json::Value, addresses: serde_json::Value| {
            policy_is_storable(&asking_policy(approval, json!({ "addresses": addresses }))).expect_err("refused")
        };
        let ask = json!({ "list": ["bob.near"], "unlisted": "ask" });
        assert!(err(json!({ "approvers": [{"id": "a"}] }), ask.clone()).contains("threshold"));
        assert!(err(json!({ "threshold": 2, "approvers": [{"id": "a"}] }), ask.clone()).contains("never be approved"));
        let quorum = json!({ "threshold": 1, "approvers": [{"id": "a"}] });
        assert!(err(quorum.clone(), json!({ "mode": "blacklist", "list": [], "unlisted": "ask" })).contains("whitelist"));
        assert!(err(quorum.clone(), json!({ "list": [], "unlisted": "prompt" })).contains("not one of"));
        assert!(policy_is_storable(&asking_policy(quorum.clone(), json!({ "addresses": ask }))).is_ok());
        assert!(policy_is_storable(&asking_policy(quorum, json!({ "addresses": { "list": [], "unlisted": "refuse" } }))).is_ok());
    }

    /// A word we cannot read refuses; `refuse` and a blacklist behave as before.
    #[test]
    fn an_unlisted_rule_we_cannot_read_refuses() {
        let quorum = json!({ "threshold": 1, "approvers": [{"id": "a"}] });
        let typo = asking_policy(quorum.clone(), json!({ "addresses": { "list": ["dest.near"], "unlisted": "prompt" } }));
        match evaluate(&typo, &transfer("1"), None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("addresses.unlisted 'prompt'"), "{reason}"),
            other => panic!("{other:?}"),
        }
        let refuse = asking_policy(quorum.clone(), json!({ "addresses": { "list": ["bob.near"], "unlisted": "refuse" } }));
        assert!(matches!(evaluate(&refuse, &transfer("1"), None, 0), Decision::Deny { .. }));
        let black = asking_policy(quorum, json!({ "addresses": { "mode": "blacklist", "list": ["dest.near"], "unlisted": "ask" } }));
        assert_eq!(evaluate(&black, &transfer("1"), None, 0), Decision::Deny { reason: "Address 'dest.near' is blacklisted".into() });
    }

    /// Only a payment is asked about. Every other kind aimed off the list is
    /// refused, asking or not.
    #[test]
    fn only_a_payment_to_an_unlisted_address_is_asked_about() {
        let policy = policy_from(json!({
            "rules": { "addresses": { "list": ["bob.near"], "unlisted": "ask" } },
            "capabilities": { "cross_chain_withdraw": { "allowed": true }, "limit_order": { "allowed": true },
                              "confidential": { "allowed": true } },
            "approval": { "threshold": 1, "approvers": [{"id": "o.near"}] },
        }));
        let s = |v: &str| v.to_string();
        let asked = [
            Op::Transfer { to: s("eve.near"), amount: s("1") },
            Op::Withdraw { to: s("eve.near"), amount: s("1"), token: s("t") },
            Op::IntentsTransfer { to: s("eve.near"), amount: s("1"), token: s("t") },
            Op::CrossChainWithdraw { to: s("0xabc"), amount: s("1"), token: s("t"), chain: s("base") },
        ];
        for op in &asked {
            assert!(op.may_ask_about_destination(), "{op:?}");
            assert_eq!(evaluate(&policy, op, None, 0), Decision::RequiresApproval { threshold: 1 }, "{op:?}");
        }
        let refused = [
            Op::Call { to: s("eve.near"), method: s("ft_transfer"), args_base64: s("e30="), gas: s("1"), deposit: s("1") },
            Op::Delete { beneficiary: s("eve.near") },
            Op::IntentsStorageDeposit { contract_id: s("eve.near"), account_id: s("b.near"), amount: s("1") },
            Op::LimitOrder { to: s("eve.near"), to_type: RecipientType::Intents, amount: s("1"), token: s("t"), token_out: s("u"), min_amount_out: s("1") },
            Op::Confidential { flow: s("transfer"), to: Some(s("eve.near")), amount: s("1"), token: s("t"), chain: None, token_out: None, min_amount_out: None },
        ];
        for op in &refused {
            assert!(!op.may_ask_about_destination(), "{op:?}");
            match evaluate(&policy, op, None, 0) {
                Decision::Deny { reason } => assert!(reason.contains("not in whitelist"), "{op:?}: {reason}"),
                other => panic!("{op:?}: {other:?}"),
            }
        }
    }

    /// Inside a `w_execute_extension` request an unlisted account is refused,
    /// asking or not.
    #[test]
    fn accounts_inside_an_extension_request_are_not_asked_about() {
        use base64::Engine;
        let mut policy = door_policy();
        policy.rules.as_mut().unwrap().addresses.as_mut().unwrap().unlisted = Some("ask".into());
        policy.approval = Some(Approval { threshold: Some(Threshold::Number(1)), ..Approval::default() });
        // token.near is listed, bob.near is not: the token's recipient is inside the request.
        let ft = base64::engine::general_purpose::STANDARD.encode(r#"{"receiver_id":"bob.near","amount":"5"}"#);
        let op = door_op(&format!(
            r#"{{"request":{{"external":[{{
                "receiver_id":"token.near",
                "actions":[{{"action":"function_call","payload":{{
                    "function_name":"ft_transfer","args":"{ft}","deposit":"1"}}}}]}}]}}}}"#
        ));
        match evaluate(&policy, &op, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("bob.near"), "{reason}"),
            other => panic!("expected Deny, got {other:?}"),
        }
        // Aimed at an account off the list, the call itself is refused too: a
        // call is not a payment.
        let Op::Call { method, args_base64, gas, deposit, .. } = op else { unreachable!() };
        let elsewhere = Op::Call { to: "other.tla".into(), method, args_base64, gas, deposit };
        policy.rules.as_mut().unwrap().addresses.as_mut().unwrap().list.push("bob.near".into());
        match evaluate(&policy, &elsewhere, None, 0) {
            Decision::Deny { reason } => assert!(reason.contains("'other.tla' is not in whitelist"), "{reason}"),
            other => panic!("expected Deny, got {other:?}"),
        }
    }
    // ── recipient rules ─────────────────────────────────────────────────────

    /// A cold wallet contract the money returns to, the owner and a stranger.
    fn return_policy() -> Policy {
        policy_from(json!({
            "rules": {
                "addresses": { "list": ["0scold", "bob.near"] },
                "limits": { "per_transaction": { "native": "100" }, "daily": { "native": "200" } },
                "rate_limit": { "max_per_hour": 2 },
                "recipients": [ { "address": "0scold", "exempt": true } ]
            },
            "approval": { "threshold": 1, "approvers": [{"id": "o.near"}] }
        }))
    }

    fn pay(to: &str, amount: &str) -> Op {
        Op::Transfer { to: to.into(), amount: amount.into() }
    }

    fn spent(json: serde_json::Value) -> Usage {
        Usage::from_current_usage(&json)
    }

    fn paid(daily: &str, count: i64) -> serde_json::Value {
        json!({ "daily": { "native": daily }, "hourly": { "native": daily }, "monthly": { "native": daily },
                "hourly_tx_count": count })
    }

    /// Back to the cold wallet: no cap, no count, no approver — after the day's
    /// limit and the hour's count are spent.
    #[test]
    fn a_payment_to_an_exempt_address_is_outside_the_general_caps() {
        let p = return_policy();
        let full = spent(json!({ "daily": { "native": "200" }, "hourly": {}, "monthly": {},
                                 "hourly_tx_count": 5, "by_recipient": {} }));
        assert_eq!(evaluate(&p, &pay("0scold", "1000"), Some(&full), 0), Decision::Allow);
        assert_eq!(evaluate(&p, &pay("0scold", "1000"), None, 0), Decision::Allow);
        // A stranger is held to all of it: the per-transaction cap...
        assert!(matches!(evaluate(&p, &pay("bob.near", "101"), None, 0), Decision::Deny { .. }));
        // ...and the day, and the generic trigger otherwise.
        assert!(matches!(evaluate(&p, &pay("bob.near", "1"), Some(&full), 0), Decision::Deny { .. }));
        let none = spent(json!({ "daily": {}, "hourly": {}, "monthly": {}, "hourly_tx_count": 0, "by_recipient": {} }));
        assert_eq!(evaluate(&p, &pay("bob.near", "1"), Some(&none), 0), Decision::RequiresApproval { threshold: 1 });
        // Exempt is not listed: the address filter still holds.
        let unlisted = policy_from(json!({ "rules": { "addresses": { "list": ["bob.near"] },
            "recipients": [ { "address": "0scold", "exempt": true } ] } }));
        assert!(matches!(evaluate(&unlisted, &pay("0scold", "1"), None, 0), Decision::Deny { .. }));
    }

    /// What went to exempt addresses is taken off the totals the general caps
    /// read; what cannot be read is never taken off.
    #[test]
    fn exempt_payments_do_not_use_up_the_general_caps() {
        let p = policy_from(json!({ "rules": {
            "addresses": { "mode": "none" },
            "limits": { "daily": { "native": "200" } },
            "rate_limit": { "max_per_hour": 2 },
            "recipients": [ { "address": "0scold", "exempt": true }, { "address": "0scold", "exempt": true } ] } }));
        let totals = json!({ "daily": { "native": "1150" }, "hourly": { "native": "1150" },
                             "monthly": { "native": "1150" }, "hourly_tx_count": 3 });
        let with = |by: serde_json::Value| {
            let mut u = totals.clone();
            u["by_recipient"] = by;
            spent(u)
        };
        // 150 counted, one transaction counted — the address once, though named twice.
        let u = with(json!({ "0scold": paid("1000", 2) }));
        assert_eq!(evaluate(&p, &pay("bob.near", "50"), Some(&u), 0), Decision::Allow);
        assert!(matches!(evaluate(&p, &pay("bob.near", "51"), Some(&u), 0), Decision::Deny { .. }));
        // A call's deposit to the exempt address is not a payment to it: counted, and held.
        let call = Op::Call { to: "0scold".into(), method: "m".into(), args_base64: "e30=".into(),
                              gas: "30000000000000".into(), deposit: "60".into() };
        assert!(matches!(evaluate(&p, &call, Some(&u), 0), Decision::Deny { .. }));
        // Without a breakdown, or with an entry short of a field, nothing is taken off.
        let gross = spent(totals.clone());
        assert!(matches!(evaluate(&p, &pay("bob.near", "1"), Some(&gross), 0), Decision::Deny { .. }));
        let short = with(json!({ "0scold": { "daily": { "native": "1000" }, "hourly": {}, "hourly_tx_count": 2 } }));
        assert!(short.by_recipient.is_none());
        assert!(matches!(evaluate(&p, &pay("bob.near", "1"), Some(&short), 0), Decision::Deny { .. }));
        // An exempt figure that cannot be read makes the general one unknown.
        let bad = with(json!({ "0scold": { "daily": { "native": "x" }, "hourly": {}, "monthly": {}, "hourly_tx_count": 0 } }));
        match evaluate(&p, &pay("bob.near", "1"), Some(&bad), 0) {
            Decision::Deny { reason } => assert!(reason.contains("could not be read"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    /// An EVM address is one key in any case; two entries of it leave the
    /// breakdown unknown.
    #[test]
    fn an_evm_recipient_is_one_key_in_any_case() {
        let lower = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let upper = "0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD";
        let u = spent(json!({ "daily": {}, "hourly": {}, "monthly": {}, "hourly_tx_count": 0,
            "by_recipient": { lower: paid("4", 1), upper: paid("5", 1) } }));
        assert!(u.by_recipient.is_none());
        assert_eq!(payment_recipient(&pay(upper, "1")), Some(lower.to_string()));
        assert!(same_address(upper, lower) && !same_address("Bob.near", "bob.near"));
    }

    /// Exempt on NEAR only: the same string on another chain is held to every
    /// cap. An entry says nothing but `exempt`; anything else refuses the policy.
    #[test]
    fn exemption_stays_on_near() {
        let evm = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let p = policy_from(json!({ "rules": {
            "addresses": { "mode": "none" },
            "limits": { "per_transaction": { "native": "10" } },
            "recipients": [ { "address": evm, "exempt": true } ] },
            "capabilities": { "cross_chain_withdraw": { "allowed": true } } }));
        let cross = Op::CrossChainWithdraw { to: evm.into(), amount: "11".into(), token: "native".into(), chain: "arb".into() };
        assert!(matches!(evaluate(&p, &cross, None, 0), Decision::Deny { .. }));
        assert_eq!(payment_recipient(&cross), None);
        assert_eq!(evaluate(&p, &pay(evm, "11"), None, 0), Decision::Allow);
        for entry in [
            json!({ "address": "x.near", "exempt": true, "limits": { "daily": { "native": "5" } } }),
            json!({ "address": "x.near" }),
        ] {
            let parsed: Result<Policy, _> = serde_json::from_value(json!({ "rules": { "recipients": [entry] } }));
            assert!(parsed.is_err());
        }
    }

    #[test]
    fn recipient_rules_are_checked_when_stored() {
        let store = |rules: serde_json::Value| policy_is_storable(&policy_from(json!({ "rules": rules })));
        let with = |entry: serde_json::Value| json!({ "addresses": { "list": ["x.near"] }, "recipients": [entry] });
        assert!(store(with(json!({ "address": "x.near", "exempt": true }))).is_ok());
        assert!(store(with(json!({ "address": "y.near", "exempt": true }))).unwrap_err().contains("does not list"));
        assert!(store(json!({ "addresses": { "mode": "blacklist", "list": ["x.near"] },
                              "recipients": [{ "address": "x.near", "exempt": true }] })).unwrap_err().contains("blacklist"));
        assert!(store(with(json!({ "address": "x.near", "exempt": false }))).unwrap_err().contains("not exempt"));
        assert!(store(with(json!({ "address": "", "exempt": true }))).unwrap_err().contains("no address"));
        assert!(store(json!({ "addresses": { "list": ["x.near"] },
                              "recipients": [{ "address": "x.near", "exempt": true }, { "address": "x.near", "exempt": true }] }))
            .unwrap_err().contains("twice"));
    }
}
