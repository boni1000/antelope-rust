//! Pre-dispatch action admission and length-bounded, domain-separated receipt extension hooks
//! for compiled-in protocol profile modules.
//!
//! # Invariants
//! - **Zero cost on built-in `"spring"`:** [`ActionAdmissionRegistry::spring`] stores `None` for
//!   both hook function pointers (`Option<fn(...)>`). Per-action execution performs a single
//!   null-pointer test with zero dynamic call, zero closure, zero slot-map lookup, and zero heap
//!   allocation.
//! - **Admission only restricts:** Every core check still runs before and after admission; a hook
//!   returns allow (`Ok(())`) or deterministic refusal (`Err(ActionAdmissionError::Refused(_))`)
//!   and can never admit what core refuses or skip an action and continue.
//! - **Deterministic refusal:** Refusal fails the enclosing transaction deterministically with
//!   [`ChainError::ActionAdmissionRefused`] carrying a structured numeric code. A refused
//!   implicit `onblock` rolls back identically to a failed `onblock` without stopping block
//!   production or validation.
//! - **Strictly read-only profile-scoped state:** Both hooks receive strictly deterministic
//!   consensus inputs (never wall clock, node config, filter lists, or speculative/dry-run flags)
//!   plus a [`ModuleTableReadView`] restricted strictly to the active profile's own module tables
//!   resolved through [`SlotMap::resolve`]. Core tables, retired slots, other profiles' tables,
//!   and any mutation are statically or fail-closed forbidden.
//! - **Panic isolation & total/bounded hooks:** A panic inside either hook is caught via
//!   [`std::panic::catch_unwind`] and surfaced as [`ChainError::LocalFault`] so the node stops
//!   cleanly as a local fault (never downgraded into a soft tx failure, failed `onblock`, or
//!   consensus invalid block). Hooks MUST be **total and bounded** by design: any panic reachable
//!   from action data halts every node executing that transaction (including API nodes running it
//!   speculatively), and [`ModuleTableReadView::for_each_row`] performs no deadline check so module
//!   reads must be bounded in size.
//! - **Single refusal point & additive, bounded receipt extension:** Only [`ActionAdmissionHook`]
//!   may refuse an action; [`ActionReceiptExtensionHook`] has no rejection variant and can only
//!   emit optional bytes (`<= MAX_RECEIPT_EXTENSION_BYTES`) or propagate storage errors. Receipt
//!   extensions never remove, reorder, or rewrite core [`ActionReceipt`] fields. Core stamps the
//!   owning `profile_id` as the domain, rejects oversized payloads deterministically with
//!   [`ChainError::ActionReceiptExtensionTooLarge`] (code [`ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE`]),
//!   and delegates leaf hashing and SHiP encoding to the single canonical implementation in
//!   `antelope-primitives`.

use std::collections::BTreeMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use antelope_primitives::{
    Action, ActionReceipt, ActionReceiptExtension, BlockSlot, Checksum256,
    MAX_RECEIPT_EXTENSION_BYTES, Name, SPRING_MODULE_VERSION, SPRING_PROFILE_ID,
    validate_profile_id,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::state::ChainState;
use antelope_state::{ResolvedSlot, SlotMap, StateError};
use thiserror::Error;

use crate::authority::SystemAccounts;
use crate::controller::{ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE, ChainError};
use crate::features::{ProtocolFeatureRegistry, RuleFlags};

/// Deterministic classification of where an action execution originated.
///
/// Covers every action entry point in the chain execution engine. Speculative `read_only` and
/// `dry_run` input transactions intentionally map to [`Self::Input`] / [`Self::ContextFree`] so
/// consensus admission hooks observe identical deterministic inputs across production, validation,
/// replay, speculative, read-only, and dry-run paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionEntryKind {
    /// Top-level action in a signed input transaction (including speculative, read-only, dry-run).
    Input,
    /// Top-level context-free action in a signed input transaction.
    ContextFree,
    /// Inline action queued by a contract via `send_inline`.
    Inline,
    /// Context-free inline action queued by a contract via `send_context_free_inline`.
    ContextFreeInline,
    /// Notification recipient queued via `require_recipient`.
    Notification,
    /// Top-level action of a retired deferred (`generated_transaction`) transaction.
    Deferred,
    /// Implicit `<system>::onerror` handler delivered after a deferred transaction fails.
    OnError,
    /// Implicit `<system>::onblock` action executed at the start of every block.
    OnBlock,
}

impl ActionEntryKind {
    /// Stable compact tag byte for deterministic policy keys and diagnostics.
    #[inline]
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Input => 0,
            Self::ContextFree => 1,
            Self::Inline => 2,
            Self::ContextFreeInline => 3,
            Self::Notification => 4,
            Self::Deferred => 5,
            Self::OnError => 6,
            Self::OnBlock => 7,
        }
    }

    /// Canonical lowercase label for diagnostics.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::ContextFree => "context_free",
            Self::Inline => "inline",
            Self::ContextFreeInline => "context_free_inline",
            Self::Notification => "notification",
            Self::Deferred => "deferred",
            Self::OnError => "onerror",
            Self::OnBlock => "onblock",
        }
    }
}

/// Callback signature used by [`ModuleTableReadView::for_each_row`].
pub type ModuleTableRowVisitor<'a> = dyn FnMut(&[u8], &[u8]) -> Result<(), StateError> + 'a;

/// Strictly read-only view of the active profile module's own storage tables resolved through the
/// active [`SlotMap`].
///
/// # Isolation & Determinism Invariants
/// - **Read-only:** zero write, put, or delete methods exist on this trait.
/// - **Profile-scoped via [`SlotMap::resolve`]:** core slots (`0..=33`), permanently retired slots
///   (`34`, `35`), reserved core slots (`36..=63`), unassigned module slots, and tables belonging
///   to any other profile are unconditionally refused with [`StateError::InvalidOperation`].
pub trait ModuleTableReadView {
    /// Returns the active profile's validated [`SlotMap`].
    fn slot_map(&self) -> &SlotMap;

    /// Reads one `(key -> value)` row from the active profile's module table `table`
    /// (resolved strictly through [`SlotMap::resolve`]).
    fn get_row(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;

    /// Reads one `(key -> value)` row from the active profile's module slot `slot_id` (`>= 64`,
    /// resolved strictly through [`SlotMap::resolve`]).
    fn get_row_by_slot(&self, slot_id: u8, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;

    /// Visits every `(key, value)` row of the active profile's module table `table` in ascending
    /// key order (resolved strictly through [`SlotMap::resolve`]).
    fn for_each_row(
        &self,
        table: &str,
        f: &mut ModuleTableRowVisitor<'_>,
    ) -> Result<(), StateError>;
}

/// Read-only scoped adapter binding `ChainState<B>` strictly to one profile's validated [`SlotMap`].
pub struct ScopedModuleTableView<'a, B: FinalizedBackend> {
    state: &'a ChainState<B>,
    profile_slot_map: &'a SlotMap,
}

impl<'a, B: FinalizedBackend> ScopedModuleTableView<'a, B> {
    /// Creates a read-only view over `state` scoped strictly to `profile_slot_map`.
    #[inline]
    #[must_use]
    pub const fn new(state: &'a ChainState<B>, profile_slot_map: &'a SlotMap) -> Self {
        Self {
            state,
            profile_slot_map,
        }
    }

    fn resolve_owned_module_slot_by_name(&self, table: &str) -> Result<u8, StateError> {
        let Some(ResolvedSlot::Module(entry)) = self.profile_slot_map.resolve_by_name(table) else {
            return Err(StateError::InvalidOperation(format!(
                "table '{table}' is not an owned module table of this profile's SlotMap"
            )));
        };
        let slot_id = entry.slot_id;
        match self.profile_slot_map.resolve(slot_id) {
            Ok(ResolvedSlot::Module(resolved)) if resolved.table_name == table => {}
            _ => {
                return Err(StateError::InvalidOperation(format!(
                    "table '{table}' failed profile SlotMap::resolve validation"
                )));
            }
        }
        match self.state.slot_map().resolve(slot_id) {
            Ok(ResolvedSlot::Module(state_entry)) if state_entry.table_name == table => Ok(slot_id),
            _ => Err(StateError::InvalidOperation(format!(
                "table '{table}' (slot {slot_id}) is not active in state SlotMap"
            ))),
        }
    }

    fn resolve_owned_module_slot_by_id(&self, slot_id: u8) -> Result<u8, StateError> {
        let entry = match self.profile_slot_map.resolve(slot_id) {
            Ok(ResolvedSlot::Module(entry)) => entry,
            Ok(ResolvedSlot::Core(_)) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} is a core table and cannot be read from a profile hook"
                )));
            }
            Err(err) => {
                return Err(StateError::InvalidOperation(format!(
                    "slot {slot_id} is not an owned module slot in profile SlotMap: {err}"
                )));
            }
        };
        match self.state.slot_map().resolve(slot_id) {
            Ok(ResolvedSlot::Module(state_entry)) if state_entry.table_name == entry.table_name => {
                Ok(slot_id)
            }
            _ => Err(StateError::InvalidOperation(format!(
                "slot {slot_id} ('{}') does not match active state SlotMap",
                entry.table_name
            ))),
        }
    }
}

impl<B: FinalizedBackend> ModuleTableReadView for ScopedModuleTableView<'_, B> {
    fn slot_map(&self) -> &SlotMap {
        self.profile_slot_map
    }

    fn get_row(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let slot_id = self.resolve_owned_module_slot_by_name(table)?;
        self.state.get_module_table_row_by_slot(slot_id, key)
    }

    fn get_row_by_slot(&self, slot_id: u8, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let slot_id = self.resolve_owned_module_slot_by_id(slot_id)?;
        self.state.get_module_table_row_by_slot(slot_id, key)
    }

    fn for_each_row(
        &self,
        table: &str,
        f: &mut ModuleTableRowVisitor<'_>,
    ) -> Result<(), StateError> {
        let slot_id = self.resolve_owned_module_slot_by_name(table)?;
        self.state
            .for_each_module_table_row_by_slot(slot_id, |k, v| f(k, v))
    }
}

/// Strictly deterministic, read-only context passed to a profile module's pre-dispatch
/// [`ActionAdmissionHook`].
///
/// Exposes zero wall-clock time, zero node configuration, zero speculative/dry-run flags, zero
/// core tables, and zero write access.
pub struct ActionAdmissionContext<'a> {
    action: &'a Action,
    receiver: Name,
    sender: Name,
    entry_kind: ActionEntryKind,
    context_free: bool,
    action_ordinal: u32,
    creator_action_ordinal: u32,
    recurse_depth: u16,
    trx_id: Checksum256,
    block_num: u32,
    pending_block_slot: BlockSlot,
    pending_block_time_us: i64,
    rule_flags: RuleFlags,
    feature_registry: &'a ProtocolFeatureRegistry,
    system_accounts: SystemAccounts,
    tables: &'a dyn ModuleTableReadView,
}

impl<'a> ActionAdmissionContext<'a> {
    /// Action payload being dispatched (`account`, `name`, `authorization`, `data`).
    #[inline]
    #[must_use]
    pub const fn action(&self) -> &'a Action {
        self.action
    }

    /// Account receiving this execution (differs from `action().account` on notifications).
    #[inline]
    #[must_use]
    pub const fn receiver(&self) -> Name {
        self.receiver
    }

    /// Sender account that queued this action (`Name::EMPTY` for top-level actions).
    #[inline]
    #[must_use]
    pub const fn sender(&self) -> Name {
        self.sender
    }

    /// Deterministic origin classification of this action execution.
    #[inline]
    #[must_use]
    pub const fn entry_kind(&self) -> ActionEntryKind {
        self.entry_kind
    }

    /// `true` iff this action is executing as a context-free action.
    #[inline]
    #[must_use]
    pub const fn context_free(&self) -> bool {
        self.context_free
    }

    /// 1-based execution ordinal inside the enclosing transaction.
    #[inline]
    #[must_use]
    pub const fn action_ordinal(&self) -> u32 {
        self.action_ordinal
    }

    /// 1-based ordinal of the action that scheduled this action (`0` for top-level).
    #[inline]
    #[must_use]
    pub const fn creator_action_ordinal(&self) -> u32 {
        self.creator_action_ordinal
    }

    /// Inline recursion depth (`0` for top-level actions).
    #[inline]
    #[must_use]
    pub const fn recurse_depth(&self) -> u16 {
        self.recurse_depth
    }

    /// Enclosing transaction ID.
    #[inline]
    #[must_use]
    pub const fn trx_id(&self) -> Checksum256 {
        self.trx_id
    }

    /// Block height being executed.
    #[inline]
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Block wire timestamp slot being executed.
    #[inline]
    #[must_use]
    pub const fn pending_block_slot(&self) -> BlockSlot {
        self.pending_block_slot
    }

    /// Deterministic pending block timestamp in microseconds since Unix epoch.
    #[inline]
    #[must_use]
    pub const fn pending_block_time_us(&self) -> i64 {
        self.pending_block_time_us
    }

    /// Per-block [`RuleFlags`] computed from the fork parent plus verified header activations.
    #[inline]
    #[must_use]
    pub const fn rule_flags(&self) -> RuleFlags {
        self.rule_flags
    }

    /// Returns `true` iff protocol feature `digest` (core or profile-registered) is activated in
    /// this block's [`RuleFlags`].
    #[inline]
    #[must_use]
    pub fn is_feature_digest_active(&self, digest: &Checksum256) -> bool {
        self.rule_flags
            .is_digest_active(digest, self.feature_registry)
    }

    /// Resolved system account names for the active chain spec.
    #[inline]
    #[must_use]
    pub const fn system_accounts(&self) -> SystemAccounts {
        self.system_accounts
    }

    /// Strictly read-only view of this profile's own module tables through [`SlotMap::resolve`].
    #[inline]
    #[must_use]
    pub fn tables(&self) -> &'a dyn ModuleTableReadView {
        self.tables
    }
}

/// Deterministic pre-dispatch action refusal returned by an [`ActionAdmissionHook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionAdmissionRefusal {
    /// Deterministic numeric refusal code surfaced in [`ChainError::ActionAdmissionRefused::code`].
    pub code: u64,
    /// Deterministic human-readable refusal reason.
    pub reason: String,
}

impl ActionAdmissionRefusal {
    /// Constructs a deterministic refusal carrying `code` and `reason`.
    #[must_use]
    pub fn new(code: u64, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

/// Error returned by an [`ActionAdmissionHook`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ActionAdmissionError {
    /// Deterministic consensus refusal with structured code and reason.
    #[error("action admission refused (code {}): {}", .0.code, .0.reason)]
    Refused(ActionAdmissionRefusal),
    /// State store error (backend I/O failure or illegal table/slot access).
    #[error("action admission state error: {0}")]
    State(#[from] StateError),
}

impl From<ActionAdmissionRefusal> for ActionAdmissionError {
    fn from(refusal: ActionAdmissionRefusal) -> Self {
        Self::Refused(refusal)
    }
}

/// Stateless plain function pointer implementing a profile module's pre-dispatch action admission
/// hook.
///
/// - Returning `Ok(())` lets core dispatch proceed (all core checks still run).
/// - Returning `Err(ActionAdmissionError::Refused(_))` deterministically fails the enclosing
///   transaction with [`ChainError::ActionAdmissionRefused`] (never skips the action).
/// - Panicking is caught via [`std::panic::catch_unwind`] and stops the node as
///   [`ChainError::LocalFault`].
pub type ActionAdmissionHook = fn(&ActionAdmissionContext<'_>) -> Result<(), ActionAdmissionError>;

/// Strictly deterministic, read-only context passed to a profile module's
/// [`ActionReceiptExtensionHook`] after core computes the action's [`ActionReceipt`].
///
/// Exposes zero wall-clock time, zero node configuration, zero non-consensus trace telemetry
/// (`console`, `elapsed_us`), zero `&mut` access to [`ActionReceipt`] or core tables, and a
/// strictly read-only [`ModuleTableReadView`] of the profile's own module tables.
pub struct ActionReceiptExtensionContext<'a> {
    action: &'a Action,
    receiver: Name,
    sender: Name,
    entry_kind: ActionEntryKind,
    context_free: bool,
    action_ordinal: u32,
    creator_action_ordinal: u32,
    recurse_depth: u16,
    trx_id: Checksum256,
    block_num: u32,
    pending_block_slot: BlockSlot,
    pending_block_time_us: i64,
    rule_flags: RuleFlags,
    feature_registry: &'a ProtocolFeatureRegistry,
    system_accounts: SystemAccounts,
    receipt: &'a ActionReceipt,
    return_value: &'a [u8],
    account_ram_deltas: &'a BTreeMap<Name, i64>,
    tables: &'a dyn ModuleTableReadView,
}

impl<'a> ActionReceiptExtensionContext<'a> {
    /// Executed action payload.
    #[inline]
    #[must_use]
    pub const fn action(&self) -> &'a Action {
        self.action
    }

    /// Account whose handler executed.
    #[inline]
    #[must_use]
    pub const fn receiver(&self) -> Name {
        self.receiver
    }

    /// Sender account that queued this action (`Name::EMPTY` for top-level).
    #[inline]
    #[must_use]
    pub const fn sender(&self) -> Name {
        self.sender
    }

    /// Deterministic origin classification of this action execution.
    #[inline]
    #[must_use]
    pub const fn entry_kind(&self) -> ActionEntryKind {
        self.entry_kind
    }

    /// `true` iff executed as a context-free action.
    #[inline]
    #[must_use]
    pub const fn context_free(&self) -> bool {
        self.context_free
    }

    /// 1-based execution ordinal inside the enclosing transaction.
    #[inline]
    #[must_use]
    pub const fn action_ordinal(&self) -> u32 {
        self.action_ordinal
    }

    /// 1-based ordinal of the action that scheduled this action (`0` for top-level).
    #[inline]
    #[must_use]
    pub const fn creator_action_ordinal(&self) -> u32 {
        self.creator_action_ordinal
    }

    /// Inline recursion depth (`0` for top-level).
    #[inline]
    #[must_use]
    pub const fn recurse_depth(&self) -> u16 {
        self.recurse_depth
    }

    /// Enclosing transaction ID.
    #[inline]
    #[must_use]
    pub const fn trx_id(&self) -> Checksum256 {
        self.trx_id
    }

    /// Block height being executed.
    #[inline]
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Block wire timestamp slot being executed.
    #[inline]
    #[must_use]
    pub const fn pending_block_slot(&self) -> BlockSlot {
        self.pending_block_slot
    }

    /// Deterministic pending block timestamp in microseconds since Unix epoch.
    #[inline]
    #[must_use]
    pub const fn pending_block_time_us(&self) -> i64 {
        self.pending_block_time_us
    }

    /// Per-block [`RuleFlags`] computed from the fork parent plus verified header activations.
    #[inline]
    #[must_use]
    pub const fn rule_flags(&self) -> RuleFlags {
        self.rule_flags
    }

    /// Returns `true` iff protocol feature `digest` is activated in this block's [`RuleFlags`].
    #[inline]
    #[must_use]
    pub fn is_feature_digest_active(&self, digest: &Checksum256) -> bool {
        self.rule_flags
            .is_digest_active(digest, self.feature_registry)
    }

    /// Resolved system account names for the active chain spec.
    #[inline]
    #[must_use]
    pub const fn system_accounts(&self) -> SystemAccounts {
        self.system_accounts
    }

    /// Read-only core [`ActionReceipt`] produced by core execution (cannot be modified).
    #[inline]
    #[must_use]
    pub const fn receipt(&self) -> &'a ActionReceipt {
        self.receipt
    }

    /// Deterministic action return value bytes produced via `set_action_return_value`.
    #[inline]
    #[must_use]
    pub const fn return_value(&self) -> &'a [u8] {
        self.return_value
    }

    /// Deterministic per-account RAM deltas produced by this action execution.
    #[inline]
    #[must_use]
    pub const fn account_ram_deltas(&self) -> &'a BTreeMap<Name, i64> {
        self.account_ram_deltas
    }

    /// Strictly read-only view of this profile's own module tables through [`SlotMap::resolve`].
    #[inline]
    #[must_use]
    pub fn tables(&self) -> &'a dyn ModuleTableReadView {
        self.tables
    }
}

/// Error returned by an [`ActionReceiptExtensionHook`].
///
/// Deliberately exposes **no** business rejection variant: profile modules have a single refusal
/// point (pre-dispatch [`ActionAdmissionHook`]). Receipt extension hooks may only propagate state
/// store errors from [`ModuleTableReadView`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ActionReceiptExtensionError {
    /// State store error (backend I/O failure -> non-deterministic `ChainError::State`, or illegal
    /// table/slot access `StateError::InvalidOperation` -> `ChainError::LocalFault`).
    #[error("action receipt extension state error: {0}")]
    State(#[from] StateError),
}

/// Stateless plain function pointer computing a profile module's optional bounded receipt
/// extension payload for a completed action execution.
///
/// - Returning `Ok(None)` (or `Ok(Some(vec![]))`) attaches no extension, keeping receipt bytes,
///   `act_digest`, `action_mroot` leaf, and SHiP `action_receipt_v0` byte-identical to Spring.
/// - Returning `Ok(Some(bytes))` with `1..=MAX_RECEIPT_EXTENSION_BYTES` attaches one
///   domain-separated [`ActionReceiptExtension`] stamped by core with the active profile's ID.
/// - Returning `Ok(Some(bytes))` with `bytes.len() > MAX_RECEIPT_EXTENSION_BYTES` fails the
///   enclosing transaction deterministically with [`ChainError::ActionReceiptExtensionTooLarge`]
///   (code [`ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE`]; rolls back `onblock` cleanly without
///   stopping block production or validation).
/// - Panicking is caught via [`std::panic::catch_unwind`] and stops the node as
///   [`ChainError::LocalFault`].
/// - Hooks MUST be total and bounded: any panic reachable from action data halts every node
///   executing the transaction (including API nodes running it speculatively), and
///   [`ModuleTableReadView::for_each_row`] has no deadline check.
pub type ActionReceiptExtensionHook =
    fn(&ActionReceiptExtensionContext<'_>) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError>;

/// Static pre-dispatch action admission and receipt extension hooks declared by a profile module.
#[derive(Clone, Copy, Default)]
pub struct ProfileActionHooks {
    /// Optional pre-dispatch action admission hook (`None` on built-in `"spring"`).
    pub admission: Option<ActionAdmissionHook>,
    /// Optional post-execution receipt extension hook (`None` on built-in `"spring"`).
    pub receipt_extension: Option<ActionReceiptExtensionHook>,
}

impl ProfileActionHooks {
    /// Zero action hooks (built-in `"spring"` fast path).
    pub const NONE: Self = Self {
        admission: None,
        receipt_extension: None,
    };

    /// Returns `true` iff neither an admission hook nor a receipt extension hook is registered.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.admission.is_none() && self.receipt_extension.is_none()
    }

    /// Returns `true` iff a receipt extension hook is registered.
    #[inline]
    #[must_use]
    pub const fn has_receipt_extension(&self) -> bool {
        self.receipt_extension.is_some()
    }
}

impl fmt::Debug for ProfileActionHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileActionHooks")
            .field("has_admission", &self.admission.is_some())
            .field("has_receipt_extension", &self.receipt_extension.is_some())
            .finish()
    }
}

impl PartialEq for ProfileActionHooks {
    fn eq(&self, other: &Self) -> bool {
        let adm_eq = match (self.admission, other.admission) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::fn_addr_eq(a, b),
            _ => false,
        };
        let rcpt_eq = match (self.receipt_extension, other.receipt_extension) {
            (None, None) => true,
            (Some(a), Some(b)) => std::ptr::fn_addr_eq(a, b),
            _ => false,
        };
        adm_eq && rcpt_eq
    }
}

impl Eq for ProfileActionHooks {}

/// Startup validation error raised while building an [`ActionAdmissionRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ActionAdmissionRegistryError {
    /// Built-in `"spring"` profile attempted to register an action admission or receipt extension hook.
    #[error(
        "built-in 'spring' profile may not register action admission or receipt extension hooks"
    )]
    SpringHooksForbidden,
    /// Owning `profile_id` failed strict profile identifier validation.
    #[error("invalid profile_id '{profile_id}' for action admission registry")]
    InvalidProfileId {
        /// Raw invalid profile ID.
        profile_id: &'static str,
    },
}

/// Immutable startup registry holding the active profile's optional pre-dispatch action admission
/// hook, optional receipt extension hook, and validated [`SlotMap`] for read-only module table
/// scoping.
#[derive(Clone)]
pub struct ActionAdmissionRegistry {
    profile_id: &'static str,
    module_version: &'static str,
    admission: Option<ActionAdmissionHook>,
    receipt_extension: Option<ActionReceiptExtensionHook>,
    slot_map: SlotMap,
}

impl fmt::Debug for ActionAdmissionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionAdmissionRegistry")
            .field("profile_id", &self.profile_id)
            .field("module_version", &self.module_version)
            .field("has_admission", &self.admission.is_some())
            .field("has_receipt_extension", &self.receipt_extension.is_some())
            .field("module_slot_count", &self.slot_map.module_slot_count())
            .finish()
    }
}

impl ActionAdmissionRegistry {
    /// Core's built-in `"spring"` registry with zero hooks.
    #[must_use]
    pub const fn spring() -> Self {
        Self {
            profile_id: SPRING_PROFILE_ID,
            module_version: SPRING_MODULE_VERSION,
            admission: None,
            receipt_extension: None,
            slot_map: SlotMap::spring(),
        }
    }

    /// Shared immutable singleton for core's built-in `"spring"` registry.
    #[must_use]
    pub fn spring_shared() -> Arc<Self> {
        static SPRING: OnceLock<Arc<ActionAdmissionRegistry>> = OnceLock::new();
        Arc::clone(SPRING.get_or_init(|| Arc::new(Self::spring())))
    }

    /// Static reference to core's built-in `"spring"` registry.
    #[must_use]
    pub fn spring_ref() -> &'static Self {
        static SPRING: OnceLock<ActionAdmissionRegistry> = OnceLock::new();
        SPRING.get_or_init(Self::spring)
    }

    /// Validates and constructs an immutable [`ActionAdmissionRegistry`] for a profile module.
    ///
    /// Fails closed if `"spring"` attempts to register any hook or if `profile_id` is invalid.
    pub fn from_profile_hooks(
        profile_id: &'static str,
        module_version: &'static str,
        slot_map: SlotMap,
        hooks: ProfileActionHooks,
    ) -> Result<Self, ActionAdmissionRegistryError> {
        if validate_profile_id(profile_id).is_err() {
            return Err(ActionAdmissionRegistryError::InvalidProfileId { profile_id });
        }
        if profile_id == SPRING_PROFILE_ID && !hooks.is_empty() {
            return Err(ActionAdmissionRegistryError::SpringHooksForbidden);
        }
        Ok(Self {
            profile_id,
            module_version,
            admission: hooks.admission,
            receipt_extension: hooks.receipt_extension,
            slot_map,
        })
    }

    /// Owning profile identifier.
    #[inline]
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.profile_id
    }

    /// Owning module version string stamped on diagnostics and local faults.
    #[inline]
    #[must_use]
    pub const fn module_version(&self) -> &'static str {
        self.module_version
    }

    /// Active profile's validated [`SlotMap`].
    #[inline]
    #[must_use]
    pub const fn slot_map(&self) -> &SlotMap {
        &self.slot_map
    }

    /// Fast-path accessor for the pre-dispatch admission hook (`None` on Spring — compiles to a
    /// single null-pointer test with zero dynamic dispatch).
    #[inline(always)]
    #[must_use]
    pub const fn admission_hook(&self) -> Option<ActionAdmissionHook> {
        self.admission
    }

    /// Fast-path accessor for the receipt extension hook (`None` on Spring — compiles to a single
    /// null-pointer test with zero dynamic dispatch).
    #[inline(always)]
    #[must_use]
    pub const fn receipt_extension_hook(&self) -> Option<ActionReceiptExtensionHook> {
        self.receipt_extension
    }

    /// Returns `true` iff either hook is registered.
    #[inline(always)]
    #[must_use]
    pub const fn has_any_hook(&self) -> bool {
        self.admission.is_some() || self.receipt_extension.is_some()
    }

    /// Verifies strictly that this registry's owning profile matches `spec_profile` (used on
    /// controller setup).
    pub fn verify_matches_spec_profile(&self, spec_profile: &str) -> Result<(), ChainError> {
        if self.profile_id != spec_profile {
            return Err(ChainError::Spec(format!(
                "action admission registry for profile '{}' cannot be used with chain spec profile '{spec_profile}'",
                self.profile_id
            )));
        }
        Ok(())
    }

    /// Fail-closed runtime verification that this registry matches `spec_profile`, returning
    /// [`ChainError::LocalFault`] on mismatch so miswired controllers stop cleanly instead of
    /// silently falling back to Spring or rejecting peer blocks.
    #[inline]
    pub fn verify_dispatch_allowed_for_spec_at(
        &self,
        spec_profile: &str,
        block_num: u32,
    ) -> Result<(), ChainError> {
        if self.profile_id != spec_profile {
            return Err(ChainError::LocalFault {
                block_num,
                component: format!("action_admission_registry({})", self.profile_id),
                reason: format!(
                    "action admission registry for profile '{}' cannot be used with chain spec profile '{spec_profile}'",
                    self.profile_id
                ),
            });
        }
        Ok(())
    }

    /// Executes `hook` inside [`std::panic::catch_unwind`] with strictly deterministic inputs and
    /// a read-only [`ScopedModuleTableView`]. Outlined (`#[inline(never)]`) so Spring's unhooked
    /// per-action fast path pays zero stack or code-size overhead.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn run_admission<B: FinalizedBackend>(
        &self,
        hook: ActionAdmissionHook,
        state: &ChainState<B>,
        action: &Action,
        receiver: Name,
        sender: Name,
        entry_kind: ActionEntryKind,
        context_free: bool,
        action_ordinal: u32,
        creator_action_ordinal: u32,
        recurse_depth: u16,
        trx_id: Checksum256,
        block_num: u32,
        pending_block_slot: BlockSlot,
        pending_block_time_us: i64,
        rule_flags: RuleFlags,
        feature_registry: &ProtocolFeatureRegistry,
        system_accounts: SystemAccounts,
    ) -> Result<(), ChainError> {
        let tables = ScopedModuleTableView::new(state, &self.slot_map);
        let ctx = ActionAdmissionContext {
            action,
            receiver,
            sender,
            entry_kind,
            context_free,
            action_ordinal,
            creator_action_ordinal,
            recurse_depth,
            trx_id,
            block_num,
            pending_block_slot,
            pending_block_time_us,
            rule_flags,
            feature_registry,
            system_accounts,
            tables: &tables,
        };
        match catch_unwind(AssertUnwindSafe(|| hook(&ctx))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(ActionAdmissionError::Refused(refusal))) => {
                Err(ChainError::ActionAdmissionRefused {
                    block_num,
                    code: refusal.code,
                    reason: refusal.reason,
                })
            }
            Ok(Err(ActionAdmissionError::State(StateError::InvalidOperation(reason)))) => {
                Err(ChainError::LocalFault {
                    block_num,
                    component: format!(
                        "action_admission_hook({} v{})",
                        self.profile_id, self.module_version
                    ),
                    reason,
                })
            }
            Ok(Err(ActionAdmissionError::State(state_err))) => Err(ChainError::State(state_err)),
            Err(payload) => Err(ChainError::LocalFault {
                block_num,
                component: format!(
                    "action_admission_hook({} v{})",
                    self.profile_id, self.module_version
                ),
                reason: format!("panic: {}", format_panic_payload(payload.as_ref())),
            }),
        }
    }

    /// Executes `hook` inside [`std::panic::catch_unwind`] with strictly deterministic inputs,
    /// read-only core [`ActionReceipt`], and a read-only [`ScopedModuleTableView`], validating
    /// domain separation and `MAX_RECEIPT_EXTENSION_BYTES` deterministically. Outlined
    /// (`#[inline(never)]`) so Spring's unhooked per-action fast path pays zero overhead.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn run_receipt_extension<B: FinalizedBackend>(
        &self,
        hook: ActionReceiptExtensionHook,
        state: &ChainState<B>,
        action: &Action,
        receiver: Name,
        sender: Name,
        entry_kind: ActionEntryKind,
        context_free: bool,
        action_ordinal: u32,
        creator_action_ordinal: u32,
        recurse_depth: u16,
        trx_id: Checksum256,
        block_num: u32,
        pending_block_slot: BlockSlot,
        pending_block_time_us: i64,
        rule_flags: RuleFlags,
        feature_registry: &ProtocolFeatureRegistry,
        system_accounts: SystemAccounts,
        receipt: &ActionReceipt,
        return_value: &[u8],
        account_ram_deltas: &BTreeMap<Name, i64>,
    ) -> Result<Option<ActionReceiptExtension>, ChainError> {
        let tables = ScopedModuleTableView::new(state, &self.slot_map);
        let ctx = ActionReceiptExtensionContext {
            action,
            receiver,
            sender,
            entry_kind,
            context_free,
            action_ordinal,
            creator_action_ordinal,
            recurse_depth,
            trx_id,
            block_num,
            pending_block_slot,
            pending_block_time_us,
            rule_flags,
            feature_registry,
            system_accounts,
            receipt,
            return_value,
            account_ram_deltas,
            tables: &tables,
        };
        let raw = match catch_unwind(AssertUnwindSafe(|| hook(&ctx))) {
            Ok(Ok(opt)) => opt,
            Ok(Err(ActionReceiptExtensionError::State(StateError::InvalidOperation(reason)))) => {
                return Err(ChainError::LocalFault {
                    block_num,
                    component: format!(
                        "action_receipt_extension_hook({} v{})",
                        self.profile_id, self.module_version
                    ),
                    reason,
                });
            }
            Ok(Err(ActionReceiptExtensionError::State(state_err))) => {
                return Err(ChainError::State(state_err));
            }
            Err(payload) => {
                return Err(ChainError::LocalFault {
                    block_num,
                    component: format!(
                        "action_receipt_extension_hook({} v{})",
                        self.profile_id, self.module_version
                    ),
                    reason: format!("panic: {}", format_panic_payload(payload.as_ref())),
                });
            }
        };
        let Some(payload) = raw else {
            return Ok(None);
        };
        if payload.is_empty() {
            return Ok(None);
        }
        if payload.len() > MAX_RECEIPT_EXTENSION_BYTES {
            return Err(ChainError::ActionReceiptExtensionTooLarge {
                block_num,
                code: ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE,
                profile_id: self.profile_id.to_owned(),
                actual_bytes: payload.len(),
                max_bytes: MAX_RECEIPT_EXTENSION_BYTES,
            });
        }
        let ext = ActionReceiptExtension::new(self.profile_id, payload).map_err(|e| {
            ChainError::LocalFault {
                block_num,
                component: format!(
                    "action_receipt_extension_hook({} v{})",
                    self.profile_id, self.module_version
                ),
                reason: format!("internal invariant violation constructing receipt extension: {e}"),
            }
        })?;
        Ok(Some(ext))
    }
}

fn format_panic_payload(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}
