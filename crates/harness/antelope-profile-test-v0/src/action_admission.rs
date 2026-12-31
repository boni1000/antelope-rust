//! Dev-only pre-dispatch action admission and receipt extension hooks for the `"test_v0"`
//! protocol profile module.
//!
//! Exercises the immutable startup [`ActionAdmissionRegistry`](antelope_chain::ActionAdmissionRegistry):
//! - Runs **only** when `"test_v0"` is the active profile; under `"spring"` (even with `test_v0`
//!   compiled in), zero hooks run and Spring receipt bytes, `act_digest`, `action_mroot` leaves,
//!   and SHiP traces remain bit-for-bit identical.
//! - Reads `"test_v0"`'s own module storage table (`test_v0_state`, slot `64`) strictly through
//!   the read-only [`ModuleTableReadView`](antelope_chain::ModuleTableReadView) backed by
//!   `SlotMap::resolve`.
//! - Demonstrates deterministic refusal with structured codes across all action entry kinds
//!   (including `onblock`), `RuleFlags` feature-gated admission, and bounded domain-separated
//!   receipt extensions.

use antelope_chain::{
    ActionAdmissionContext, ActionAdmissionError, ActionAdmissionRefusal, ActionEntryKind,
    ActionReceiptExtensionContext, ActionReceiptExtensionError, ProfileActionHooks,
};
use antelope_primitives::Name;

use crate::features::test_v0_sample_feature_digest;
use crate::slot_map::TEST_V0_STATE_TABLE_NAME;

/// Deterministic refusal code when an action payload matches [`TEST_V0_ADMISSION_FORBIDDEN_PREFIX`].
pub const TEST_V0_ADMISSION_FORBIDDEN_CODE: u64 = 3_090_001;

/// Deterministic refusal code when a feature-gated action payload matches
/// [`TEST_V0_ADMISSION_FEATURE_FORBIDDEN_PREFIX`] while `test_v0_sample_feature_digest` is active.
pub const TEST_V0_ADMISSION_FEATURE_REFUSAL_CODE: u64 = 3_090_002;

/// Default deterministic refusal code when a module-table policy row denies an action.
pub const TEST_V0_ADMISSION_TABLE_REFUSAL_CODE: u64 = 3_090_003;

/// Sentinel action-data prefix unconditionally refused by `"test_v0"`'s admission hook.
pub const TEST_V0_ADMISSION_FORBIDDEN_PREFIX: &[u8] = b"TEST_V0_DENY_ACT";

/// Sentinel action-data prefix refused by `"test_v0"`'s admission hook once
/// [`test_v0_sample_feature_digest`] is active in the block's `RuleFlags`.
pub const TEST_V0_ADMISSION_FEATURE_FORBIDDEN_PREFIX: &[u8] = b"TEST_V0_FEAT_DENY";

/// Sentinel action-data prefix that causes `"test_v0"`'s receipt extension hook to emit a
/// deterministic bounded receipt extension payload.
pub const TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX: &[u8] = b"TEST_V0_EXT_RCPT";

/// Module table (`test_v0_state`, slot `64`) key prefix blocking a specific action name.
/// Full key: `b"deny_action:" || action_name.as_u64().to_le_bytes()`.
pub const TEST_V0_DENY_ACTION_KEY_PREFIX: &[u8] = b"deny_action:";

/// Module table (`test_v0_state`, slot `64`) key prefix blocking a specific [`ActionEntryKind`].
/// Full key: `b"deny_entry:" || [entry_kind.tag()]`.
pub const TEST_V0_DENY_ENTRY_KEY_PREFIX: &[u8] = b"deny_entry:";

/// Module table (`test_v0_state`, slot `64`) key prefix blocking a specific receiver account.
/// Full key: `b"deny_receiver:" || receiver.as_u64().to_le_bytes()`.
pub const TEST_V0_DENY_RECEIVER_KEY_PREFIX: &[u8] = b"deny_receiver:";

/// Module table (`test_v0_state`, slot `64`) key supplying a dynamic receipt extension payload
/// for every executed action (used to test table-driven receipt extensions and deterministic
/// rejection of oversized payloads).
pub const TEST_V0_RECEIPT_TAG_KEY: &[u8] = b"receipt_tag";

/// Encodes the `test_v0_state` policy key that denies actions named `action_name`.
#[must_use]
pub fn deny_action_policy_key(action_name: Name) -> Vec<u8> {
    let mut key = Vec::with_capacity(TEST_V0_DENY_ACTION_KEY_PREFIX.len() + 8);
    key.extend_from_slice(TEST_V0_DENY_ACTION_KEY_PREFIX);
    key.extend_from_slice(&action_name.as_u64().to_le_bytes());
    key
}

/// Encodes the `test_v0_state` policy key that denies actions originating from `kind`.
#[must_use]
pub fn deny_entry_policy_key(kind: ActionEntryKind) -> Vec<u8> {
    let mut key = Vec::with_capacity(TEST_V0_DENY_ENTRY_KEY_PREFIX.len() + 1);
    key.extend_from_slice(TEST_V0_DENY_ENTRY_KEY_PREFIX);
    key.push(kind.tag());
    key
}

/// Encodes the `test_v0_state` policy key that denies actions targeting `receiver`.
#[must_use]
pub fn deny_receiver_policy_key(receiver: Name) -> Vec<u8> {
    let mut key = Vec::with_capacity(TEST_V0_DENY_RECEIVER_KEY_PREFIX.len() + 8);
    key.extend_from_slice(TEST_V0_DENY_RECEIVER_KEY_PREFIX);
    key.extend_from_slice(&receiver.as_u64().to_le_bytes());
    key
}

fn decode_policy_refusal_code(raw: &[u8]) -> u64 {
    if raw.len() >= 8 {
        u64::from_le_bytes(raw[..8].try_into().expect("8 bytes"))
    } else {
        TEST_V0_ADMISSION_TABLE_REFUSAL_CODE
    }
}

fn admit_test_v0_action(ctx: &ActionAdmissionContext<'_>) -> Result<(), ActionAdmissionError> {
    let act = ctx.action();

    // 1. Deterministic sentinel payload checks (works even with empty module tables).
    if act.data.starts_with(TEST_V0_ADMISSION_FORBIDDEN_PREFIX) {
        return Err(ActionAdmissionRefusal::new(
            TEST_V0_ADMISSION_FORBIDDEN_CODE,
            format!(
                "test_v0 admission refused forbidden payload on {} <= {}::{} ({})",
                ctx.receiver(),
                act.account,
                act.name,
                ctx.entry_kind().as_str()
            ),
        )
        .into());
    }
    if ctx.is_feature_digest_active(&test_v0_sample_feature_digest())
        && act
            .data
            .starts_with(TEST_V0_ADMISSION_FEATURE_FORBIDDEN_PREFIX)
    {
        return Err(ActionAdmissionRefusal::new(
            TEST_V0_ADMISSION_FEATURE_REFUSAL_CODE,
            format!(
                "test_v0 admission refused feature-gated payload on {} <= {}::{}",
                ctx.receiver(),
                act.account,
                act.name
            ),
        )
        .into());
    }

    // 2. Read-only module-table policy checks through `SlotMap` (`test_v0_state`, slot 64).
    //    Only run when `test_v0_state` is active in the profile's slot map.
    let tables = ctx.tables();
    if tables
        .slot_map()
        .resolve_by_name(TEST_V0_STATE_TABLE_NAME)
        .is_some()
    {
        let entry_key = deny_entry_policy_key(ctx.entry_kind());
        if let Some(raw) = tables.get_row(TEST_V0_STATE_TABLE_NAME, &entry_key)? {
            return Err(ActionAdmissionRefusal::new(
                decode_policy_refusal_code(&raw),
                format!(
                    "test_v0 policy table denied entry_kind={}",
                    ctx.entry_kind().as_str()
                ),
            )
            .into());
        }

        let action_key = deny_action_policy_key(act.name);
        if let Some(raw) = tables.get_row(TEST_V0_STATE_TABLE_NAME, &action_key)? {
            return Err(ActionAdmissionRefusal::new(
                decode_policy_refusal_code(&raw),
                format!("test_v0 policy table denied action {}", act.name),
            )
            .into());
        }

        let receiver_key = deny_receiver_policy_key(ctx.receiver());
        if let Some(raw) = tables.get_row(TEST_V0_STATE_TABLE_NAME, &receiver_key)? {
            return Err(ActionAdmissionRefusal::new(
                decode_policy_refusal_code(&raw),
                format!("test_v0 policy table denied receiver {}", ctx.receiver()),
            )
            .into());
        }
    }

    Ok(())
}

fn extend_test_v0_receipt(
    ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    let tables = ctx.tables();
    if tables
        .slot_map()
        .resolve_by_name(TEST_V0_STATE_TABLE_NAME)
        .is_some()
        && let Some(tag) = tables.get_row(TEST_V0_STATE_TABLE_NAME, TEST_V0_RECEIPT_TAG_KEY)?
    {
        return Ok(Some(tag));
    }

    if ctx
        .action()
        .data
        .starts_with(TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX)
    {
        let mut payload = Vec::with_capacity(26);
        payload.extend_from_slice(b"tv0_rcpt:");
        payload.extend_from_slice(&ctx.block_num().to_le_bytes());
        payload.extend_from_slice(&ctx.action_ordinal().to_le_bytes());
        payload.extend_from_slice(&ctx.receiver().as_u64().to_le_bytes());
        payload.push(ctx.entry_kind().tag());
        return Ok(Some(payload));
    }

    Ok(None)
}

/// Static pre-dispatch action admission and receipt extension hooks declared by `"test_v0"`.
pub const TEST_V0_ACTION_HOOKS: ProfileActionHooks = ProfileActionHooks {
    admission: Some(admit_test_v0_action),
    receipt_extension: Some(extend_test_v0_receipt),
};
