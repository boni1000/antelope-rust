//! Spring-compatible local-policy transaction filter lists and resource greylist
//! (`libraries/chain/controller.cpp`, `libraries/chain/resource_limits.cpp`).
//!
//! ## Consensus Safety Invariant
//!
//! Filter lists (`actor_whitelist`, `actor_blacklist`, `contract_whitelist`, `contract_blacklist`,
//! `action_blacklist`, `key_blacklist`) and resource greylisting (`resource_greylist`,
//! `greylist_limit`) are **strictly local node policies**:
//! - They apply **only** to speculative signed transaction admission (HTTP RPC
//!   `push_transaction` / `send_transaction` / `send_transaction2` / `push_transactions` /
//!   `compute_transaction`, P2P gossiped transactions) and local block production.
//! - They MUST **never** apply to peer-received blocks during block validation, fork switches,
//!   or block-log replay, nor to implicit `eosio::onblock`, nor to read-only transactions
//!   (`send_read_only_transaction`) or `/v1/chain/*` state queries.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use antelope_crypto::{format_any_public_key, parse_any_public_key_str};
use antelope_primitives::{Name, WirePublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::controller::ChainError;

/// Minimum valid Spring `greylist_limit` (`1` = 1x objective block limit, zero elastic burst).
pub const MIN_GREYLIST_LIMIT: u32 = 1;

/// Maximum and default Spring `greylist_limit` (`config::maximum_elastic_resource_multiplier = 1000`).
pub const MAX_GREYLIST_LIMIT: u32 = 1_000;

/// Default Spring `greylist_limit` (no greylist throttling).
pub const DEFAULT_GREYLIST_LIMIT: u32 = MAX_GREYLIST_LIMIT;

/// Exact Spring whitelist/blacklist exception category (`libraries/chain/include/eosio/chain/exceptions.hpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FilterListViolation {
    /// `3130001` (`actor_whitelist_exception`) — authorizing actor is not on the actor whitelist.
    ActorWhitelist,
    /// `3130002` (`actor_blacklist_exception`) — authorizing actor is on the actor blacklist.
    ActorBlacklist,
    /// `3130003` (`contract_whitelist_exception`) — contract to execute is not on the contract whitelist.
    ContractWhitelist,
    /// `3130004` (`contract_blacklist_exception`) — contract to execute is on the contract blacklist.
    ContractBlacklist,
    /// `3130005` (`action_blacklist_exception`) — action to execute is on the action blacklist.
    ActionBlacklist,
    /// `3130006` (`key_blacklist_exception`) — public key in authority is on the key blacklist.
    KeyBlacklist,
}

impl FilterListViolation {
    /// Returns Spring's exact numeric FC exception code (`3130001..=3130006`).
    #[must_use]
    pub const fn spring_code(self) -> i64 {
        match self {
            Self::ActorWhitelist => 3_130_001,
            Self::ActorBlacklist => 3_130_002,
            Self::ContractWhitelist => 3_130_003,
            Self::ContractBlacklist => 3_130_004,
            Self::ActionBlacklist => 3_130_005,
            Self::KeyBlacklist => 3_130_006,
        }
    }

    /// Returns Spring's exact symbolic exception name.
    #[must_use]
    pub const fn spring_name(self) -> &'static str {
        match self {
            Self::ActorWhitelist => "actor_whitelist_exception",
            Self::ActorBlacklist => "actor_blacklist_exception",
            Self::ContractWhitelist => "contract_whitelist_exception",
            Self::ContractBlacklist => "contract_blacklist_exception",
            Self::ActionBlacklist => "action_blacklist_exception",
            Self::KeyBlacklist => "key_blacklist_exception",
        }
    }
}

impl fmt::Display for FilterListViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spring_name())
    }
}

/// Configuration or live-update validation error for filter lists or resource greylist.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FilterListError {
    /// Both `actor_whitelist` and `actor_blacklist` are simultaneously non-empty.
    #[error("actor_whitelist and actor_blacklist cannot both be non-empty")]
    ConflictingActorLists,
    /// Both `contract_whitelist` and `contract_blacklist` are simultaneously non-empty.
    #[error("contract_whitelist and contract_blacklist cannot both be non-empty")]
    ConflictingContractLists,
    /// Invalid Antelope account/action name.
    #[error("invalid Antelope name '{value}' in {field}: {detail}")]
    InvalidName {
        /// Config/API field name.
        field: &'static str,
        /// Offending input string.
        value: String,
        /// Parse error detail.
        detail: String,
    },
    /// Invalid `"contract::action"` entry for `action_blacklist`.
    #[error("invalid action_blacklist entry '{value}': {detail}")]
    InvalidActionSpec {
        /// Offending input string.
        value: String,
        /// Diagnostic detail.
        detail: String,
    },
    /// Invalid public key string for `key_blacklist`.
    #[error("invalid public key '{value}' in key_blacklist: {detail}")]
    InvalidPublicKey {
        /// Offending input string.
        value: String,
        /// Parse error detail.
        detail: String,
    },
    /// Out-of-range `greylist_limit` (must be in `1..=1000`).
    #[error(
        "greylist_limit {value} out of range (must be in {MIN_GREYLIST_LIMIT}..={MAX_GREYLIST_LIMIT})"
    )]
    InvalidGreylistLimit {
        /// Invalid limit value supplied.
        value: u32,
    },
}

/// Spring-compatible local-policy actor/contract/action/key filter lists.
///
/// Mirrors Spring `controller::config` (`actor_whitelist`, `actor_blacklist`, `contract_whitelist`,
/// `contract_blacklist`, `action_blacklist`, `key_blacklist`).
///
/// Public keys are stored as canonical [`WirePublicKey`] values so legacy `EOS...` and modern
/// `PUB_K1_...` encodings of the same secp256k1 key compare identically.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransactionFilterLists {
    /// When non-empty, only authorizing actors in this set are permitted.
    pub actor_whitelist: BTreeSet<Name>,
    /// Authorizing actors denied during speculative admission and local production.
    pub actor_blacklist: BTreeSet<Name>,
    /// When non-empty, only contracts/receivers in this set may execute.
    pub contract_whitelist: BTreeSet<Name>,
    /// Contracts/receivers denied during speculative admission and local production.
    pub contract_blacklist: BTreeSet<Name>,
    /// Specific `(contract, action)` pairs denied during speculative admission and local production.
    pub action_blacklist: BTreeSet<(Name, Name)>,
    /// Canonical public keys denied during authority/key verification.
    pub key_blacklist: BTreeSet<WirePublicKey>,
}

/// Partial update for [`TransactionFilterLists`] matching Spring `producer_plugin::whitelist_and_blacklist`.
///
/// `None` fields remain unchanged; `Some(set)` replaces that list atomically after validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WhitelistBlacklistUpdate {
    /// Replacement `actor_whitelist` (`None` = keep existing).
    pub actor_whitelist: Option<BTreeSet<Name>>,
    /// Replacement `actor_blacklist` (`None` = keep existing).
    pub actor_blacklist: Option<BTreeSet<Name>>,
    /// Replacement `contract_whitelist` (`None` = keep existing).
    pub contract_whitelist: Option<BTreeSet<Name>>,
    /// Replacement `contract_blacklist` (`None` = keep existing).
    pub contract_blacklist: Option<BTreeSet<Name>>,
    /// Replacement `action_blacklist` (`None` = keep existing).
    pub action_blacklist: Option<BTreeSet<(Name, Name)>>,
    /// Replacement `key_blacklist` (`None` = keep existing).
    pub key_blacklist: Option<BTreeSet<WirePublicKey>>,
}

impl TransactionFilterLists {
    /// Returns `true` when all six filter lists are empty (zero-overhead fast path).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actor_whitelist.is_empty()
            && self.actor_blacklist.is_empty()
            && self.contract_whitelist.is_empty()
            && self.contract_blacklist.is_empty()
            && self.action_blacklist.is_empty()
            && self.key_blacklist.is_empty()
    }

    /// Validates Spring's mutual-exclusion invariants:
    /// - `actor_whitelist` and `actor_blacklist` cannot both be non-empty.
    /// - `contract_whitelist` and `contract_blacklist` cannot both be non-empty.
    pub fn validate(&self) -> Result<(), FilterListError> {
        if !self.actor_whitelist.is_empty() && !self.actor_blacklist.is_empty() {
            return Err(FilterListError::ConflictingActorLists);
        }
        if !self.contract_whitelist.is_empty() && !self.contract_blacklist.is_empty() {
            return Err(FilterListError::ConflictingContractLists);
        }
        Ok(())
    }

    /// Applies `update` atomically: either the resulting lists pass [`Self::validate`] and are
    /// committed together, or `self` is left completely untouched.
    pub fn apply_update(
        &mut self,
        update: WhitelistBlacklistUpdate,
    ) -> Result<(), FilterListError> {
        let mut next = self.clone();
        if let Some(v) = update.actor_whitelist {
            next.actor_whitelist = v;
        }
        if let Some(v) = update.actor_blacklist {
            next.actor_blacklist = v;
        }
        if let Some(v) = update.contract_whitelist {
            next.contract_whitelist = v;
        }
        if let Some(v) = update.contract_blacklist {
            next.contract_blacklist = v;
        }
        if let Some(v) = update.action_blacklist {
            next.action_blacklist = v;
        }
        if let Some(v) = update.key_blacklist {
            next.key_blacklist = v;
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Enforces Spring `controller::check_actor_list` for a single authorizing actor.
    #[inline]
    pub fn check_actor_list(&self, actor: Name, block_num: u32) -> Result<(), ChainError> {
        if !self.actor_whitelist.is_empty() {
            if !self.actor_whitelist.contains(&actor) {
                return Err(ChainError::FilterListRejected {
                    block_num,
                    kind: FilterListViolation::ActorWhitelist,
                    detail: format!("authorizing actor '{actor}' is not on the actor whitelist"),
                });
            }
        } else if !self.actor_blacklist.is_empty() && self.actor_blacklist.contains(&actor) {
            return Err(ChainError::FilterListRejected {
                block_num,
                kind: FilterListViolation::ActorBlacklist,
                detail: format!("authorizing actor '{actor}' is on the actor blacklist"),
            });
        }
        Ok(())
    }

    /// Enforces Spring `controller::check_actor_list` over an iterator of authorizing actors.
    #[inline]
    pub fn check_actors_list(
        &self,
        actors: impl IntoIterator<Item = Name>,
        block_num: u32,
    ) -> Result<(), ChainError> {
        if self.actor_whitelist.is_empty() && self.actor_blacklist.is_empty() {
            return Ok(());
        }
        for actor in actors {
            self.check_actor_list(actor, block_num)?;
        }
        Ok(())
    }

    /// Enforces Spring `controller::check_contract_list` for a contract/receiver account.
    #[inline]
    pub fn check_contract_list(&self, code: Name, block_num: u32) -> Result<(), ChainError> {
        if !self.contract_whitelist.is_empty() {
            if !self.contract_whitelist.contains(&code) {
                return Err(ChainError::FilterListRejected {
                    block_num,
                    kind: FilterListViolation::ContractWhitelist,
                    detail: format!("contract '{code}' is not on the contract whitelist"),
                });
            }
        } else if !self.contract_blacklist.is_empty() && self.contract_blacklist.contains(&code) {
            return Err(ChainError::FilterListRejected {
                block_num,
                kind: FilterListViolation::ContractBlacklist,
                detail: format!("contract '{code}' is on the contract blacklist"),
            });
        }
        Ok(())
    }

    /// Enforces Spring `controller::check_action_list` for `(code, action)`.
    #[inline]
    pub fn check_action_list(
        &self,
        code: Name,
        action: Name,
        block_num: u32,
    ) -> Result<(), ChainError> {
        if !self.action_blacklist.is_empty() && self.action_blacklist.contains(&(code, action)) {
            return Err(ChainError::FilterListRejected {
                block_num,
                kind: FilterListViolation::ActionBlacklist,
                detail: format!("action '{code}::{action}' is on the action blacklist"),
            });
        }
        Ok(())
    }

    /// Enforces Spring `controller::check_key_list` for a recovered/provided public key.
    #[inline]
    pub fn check_key_list(&self, key: &WirePublicKey, block_num: u32) -> Result<(), ChainError> {
        if !self.key_blacklist.is_empty() && self.key_blacklist.contains(key) {
            let formatted =
                format_any_public_key(key).unwrap_or_else(|_| format!("{:?}", key.key_type_name()));
            return Err(ChainError::FilterListRejected {
                block_num,
                kind: FilterListViolation::KeyBlacklist,
                detail: format!("public key '{formatted}' is on the key blacklist"),
            });
        }
        Ok(())
    }
}

/// Spring-compatible local-policy resource greylist and `greylist_limit` (`1..=1000`).
///
/// When `limit < 1000` and a billed account is present in `accounts`, its effective virtual block
/// CPU/NET limit during speculative admission and local block production is capped at
/// `min(virtual_limit, max_block_limit * limit)` (Spring `resource_limits.cpp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceGreylist {
    /// Accounts subject to greylist virtual-limit capping.
    pub accounts: BTreeSet<Name>,
    /// Elastic resource multiplier cap for greylisted accounts (`1..=1000`, default `1000`).
    pub limit: u32,
}

impl Default for ResourceGreylist {
    fn default() -> Self {
        Self {
            accounts: BTreeSet::new(),
            limit: DEFAULT_GREYLIST_LIMIT,
        }
    }
}

impl ResourceGreylist {
    /// Creates a validated [`ResourceGreylist`].
    pub fn new(accounts: BTreeSet<Name>, limit: u32) -> Result<Self, FilterListError> {
        validate_greylist_limit(limit)?;
        Ok(Self { accounts, limit })
    }

    /// Validates that `self.limit` is within `1..=1000`.
    pub fn validate(&self) -> Result<(), FilterListError> {
        validate_greylist_limit(self.limit)
    }

    /// Returns `true` when greylist throttling can actually cap at least one account
    /// (`limit < 1000 && !accounts.is_empty()`).
    #[inline]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.limit < MAX_GREYLIST_LIMIT && !self.accounts.is_empty()
    }

    /// Returns `true` if `account` is in the greylist set.
    #[inline]
    #[must_use]
    pub fn contains(&self, account: Name) -> bool {
        self.accounts.contains(&account)
    }

    /// Returns the effective greylist multiplier (`self.limit` when greylisted, `1000` otherwise).
    #[inline]
    #[must_use]
    pub fn effective_limit_for(&self, account: Name) -> u32 {
        if self.accounts.contains(&account) {
            self.limit
        } else {
            MAX_GREYLIST_LIMIT
        }
    }

    /// Updates `greylist_limit` after validating `1..=1000`.
    pub fn set_limit(&mut self, limit: u32) -> Result<(), FilterListError> {
        validate_greylist_limit(limit)?;
        self.limit = limit;
        Ok(())
    }

    /// Adds accounts to the resource greylist set.
    pub fn add_accounts(&mut self, accounts: impl IntoIterator<Item = Name>) {
        self.accounts.extend(accounts);
    }

    /// Removes accounts from the resource greylist set.
    pub fn remove_accounts(&mut self, accounts: impl IntoIterator<Item = Name>) {
        for acct in accounts {
            self.accounts.remove(&acct);
        }
    }
}

/// Validates Spring's `greylist_limit` bounds (`1..=1000`).
pub fn validate_greylist_limit(limit: u32) -> Result<(), FilterListError> {
    if !(MIN_GREYLIST_LIMIT..=MAX_GREYLIST_LIMIT).contains(&limit) {
        return Err(FilterListError::InvalidGreylistLimit { value: limit });
    }
    Ok(())
}

/// Parses a non-empty Antelope account/action [`Name`] for a named filter-list field.
pub fn parse_filter_name(field: &'static str, raw: &str) -> Result<Name, FilterListError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FilterListError::InvalidName {
            field,
            value: raw.to_owned(),
            detail: "account/action name must not be empty".into(),
        });
    }
    Name::from_str(trimmed).map_err(|e| FilterListError::InvalidName {
        field,
        value: raw.to_owned(),
        detail: e.to_string(),
    })
}

/// Parses a Spring `"contract::action"` pair for `action_blacklist`.
pub fn parse_action_blacklist_entry(raw: &str) -> Result<(Name, Name), FilterListError> {
    let trimmed = raw.trim();
    let Some((code_str, act_str)) = trimmed.split_once("::") else {
        return Err(FilterListError::InvalidActionSpec {
            value: raw.to_owned(),
            detail: "expected 'contract::action' format".into(),
        });
    };
    if act_str.contains("::") {
        return Err(FilterListError::InvalidActionSpec {
            value: raw.to_owned(),
            detail: "expected exactly one '::' separator".into(),
        });
    }
    if code_str.is_empty() || act_str.is_empty() {
        return Err(FilterListError::InvalidActionSpec {
            value: raw.to_owned(),
            detail: "both contract and action names must be non-empty".into(),
        });
    }
    let code = Name::from_str(code_str).map_err(|e| FilterListError::InvalidActionSpec {
        value: raw.to_owned(),
        detail: format!("invalid contract name '{code_str}': {e}"),
    })?;
    let action = Name::from_str(act_str).map_err(|e| FilterListError::InvalidActionSpec {
        value: raw.to_owned(),
        detail: format!("invalid action name '{act_str}': {e}"),
    })?;
    Ok((code, action))
}

/// Parses any Antelope public key string (`EOS...`, `PUB_K1_...`, `PUB_R1_...`, `PUB_WA_...`,
/// `PUB_EM_...`, `PUB_ED_...`, or PQ `PUB_*_...`) into its canonical [`WirePublicKey`].
pub fn parse_filter_public_key(raw: &str) -> Result<WirePublicKey, FilterListError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FilterListError::InvalidPublicKey {
            value: raw.to_owned(),
            detail: "public key must not be empty".into(),
        });
    }
    parse_any_public_key_str(trimmed).map_err(|e| FilterListError::InvalidPublicKey {
        value: raw.to_owned(),
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::{PrivateKey, format_webauthn_public_key};
    use antelope_primitives::WireWebAuthnPublicKey;

    #[test]
    fn conflict_validation_rejects_simultaneous_whitelist_and_blacklist() {
        let mut lists = TransactionFilterLists::default();
        lists
            .actor_whitelist
            .insert(Name::from_str("alice").unwrap());
        lists.actor_blacklist.insert(Name::from_str("bob").unwrap());
        assert_eq!(
            lists.validate(),
            Err(FilterListError::ConflictingActorLists)
        );

        let mut lists = TransactionFilterLists::default();
        lists
            .contract_whitelist
            .insert(Name::from_str("eosio.token").unwrap());
        lists
            .contract_blacklist
            .insert(Name::from_str("badcontract").unwrap());
        assert_eq!(
            lists.validate(),
            Err(FilterListError::ConflictingContractLists)
        );
    }

    #[test]
    fn atomic_partial_update_preserves_previous_state_on_conflict() {
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let mut lists = TransactionFilterLists::default();
        lists.actor_whitelist.insert(alice);

        let err = lists
            .apply_update(WhitelistBlacklistUpdate {
                actor_blacklist: Some(BTreeSet::from([bob])),
                contract_blacklist: Some(BTreeSet::from([bob])),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err, FilterListError::ConflictingActorLists);
        // Neither actor_blacklist nor contract_blacklist was mutated.
        assert_eq!(lists.actor_whitelist, BTreeSet::from([alice]));
        assert!(lists.actor_blacklist.is_empty());
        assert!(lists.contract_blacklist.is_empty());

        // Clearing actor_whitelist while setting actor_blacklist in the same update succeeds atomically.
        lists
            .apply_update(WhitelistBlacklistUpdate {
                actor_whitelist: Some(BTreeSet::new()),
                actor_blacklist: Some(BTreeSet::from([bob])),
                ..Default::default()
            })
            .unwrap();
        assert!(lists.actor_whitelist.is_empty());
        assert_eq!(lists.actor_blacklist, BTreeSet::from([bob]));
    }

    #[test]
    fn legacy_eos_and_pub_k1_canonicalize_to_same_key() {
        let sk = PrivateKey::K1([7u8; 32]);
        let wire_pk = sk.public_key();
        let pub_k1 = format_any_public_key(&wire_pk).unwrap();
        assert!(pub_k1.starts_with("PUB_K1_"));

        // Manually construct legacy EOS... string for the same 33-byte K1 key.
        let WirePublicKey::K1(raw) = wire_pk else {
            panic!("expected K1");
        };
        // Parse PUB_K1_ and verify known EOS... vector roundtrip.
        let parsed_k1 = parse_filter_public_key(&pub_k1).unwrap();
        assert_eq!(parsed_k1, wire_pk);

        // Known Antelope genesis key in both EOS and PUB_K1 forms.
        let eos_str = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV";
        let parsed_eos = parse_filter_public_key(eos_str).unwrap();
        let canonical_pub_k1 = format_any_public_key(&parsed_eos).unwrap();
        assert!(canonical_pub_k1.starts_with("PUB_K1_"));
        let parsed_pub_k1 = parse_filter_public_key(&canonical_pub_k1).unwrap();
        assert_eq!(parsed_eos, parsed_pub_k1);

        let mut lists = TransactionFilterLists::default();
        lists.key_blacklist.insert(parsed_eos);
        let err = lists.check_key_list(&parsed_pub_k1, 10).unwrap_err();
        assert!(matches!(
            err,
            ChainError::FilterListRejected {
                kind: FilterListViolation::KeyBlacklist,
                ..
            }
        ));
        let _ = raw;
    }

    #[test]
    fn supports_r1_webauthn_and_fork_key_types() {
        let r1_pk = PrivateKey::R1([9u8; 32]).public_key();
        let r1_str = format_any_public_key(&r1_pk).unwrap();
        assert!(r1_str.starts_with("PUB_R1_"));
        assert_eq!(parse_filter_public_key(&r1_str).unwrap(), r1_pk);

        let WirePublicKey::R1(r1_bytes) = r1_pk else {
            panic!("expected R1");
        };
        let wa = WireWebAuthnPublicKey {
            key_data: r1_bytes,
            user_verification_type: 1,
            rpid: b"example.com".to_vec(),
        };
        let wa_str = format_webauthn_public_key(&wa).unwrap();
        assert!(wa_str.starts_with("PUB_WA_"));
        assert_eq!(
            parse_filter_public_key(&wa_str).unwrap(),
            WirePublicKey::WebAuthn(wa)
        );

        let k1_bytes = match PrivateKey::K1([3u8; 32]).public_key() {
            WirePublicKey::K1(b) => b,
            _ => unreachable!(),
        };
        let em_pk = WirePublicKey::Em(k1_bytes);
        let em_str = format_any_public_key(&em_pk).unwrap();
        assert!(em_str.starts_with("PUB_EM_"));
        assert_eq!(parse_filter_public_key(&em_str).unwrap(), em_pk);

        let ed_pk = WirePublicKey::Ed(antelope_crypto::ed25519_public_key_from_seed(&[5u8; 32]));
        let ed_str = format_any_public_key(&ed_pk).unwrap();
        assert!(ed_str.starts_with("PUB_ED_"));
        assert_eq!(parse_filter_public_key(&ed_str).unwrap(), ed_pk);
    }

    #[test]
    fn action_blacklist_parser_rejects_malformed_inputs() {
        let (code, act) = parse_action_blacklist_entry("eosio.token::transfer").unwrap();
        assert_eq!(code, Name::from_str("eosio.token").unwrap());
        assert_eq!(act, Name::from_str("transfer").unwrap());

        assert!(parse_action_blacklist_entry("eosio.token").is_err());
        assert!(parse_action_blacklist_entry("eosio.token::").is_err());
        assert!(parse_action_blacklist_entry("::transfer").is_err());
        assert!(parse_action_blacklist_entry("a::b::c").is_err());
        assert!(parse_action_blacklist_entry("INVALID!::transfer").is_err());
    }

    #[test]
    fn greylist_limit_bounds_and_account_ops() {
        assert!(validate_greylist_limit(0).is_err());
        assert!(validate_greylist_limit(1).is_ok());
        assert!(validate_greylist_limit(1000).is_ok());
        assert!(validate_greylist_limit(1001).is_err());

        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let mut gl = ResourceGreylist::default();
        assert!(!gl.is_active());
        gl.add_accounts([alice]);
        // At default limit=1000, greylist is still inactive.
        assert!(!gl.is_active());
        assert_eq!(gl.effective_limit_for(alice), 1_000);

        gl.set_limit(5).unwrap();
        assert!(gl.is_active());
        assert_eq!(gl.effective_limit_for(alice), 5);
        assert_eq!(gl.effective_limit_for(bob), 1_000);

        gl.remove_accounts([alice]);
        assert!(!gl.is_active());
        assert_eq!(gl.effective_limit_for(alice), 1_000);
    }
}
