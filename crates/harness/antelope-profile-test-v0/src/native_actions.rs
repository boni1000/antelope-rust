//! Dev-only declared native action override (`setabi`) for the `"test_v0"` profile module.
//!
//! Exercises the immutable startup [`NativeActionRegistry`](antelope_chain::NativeActionRegistry):
//! - Declares `"setabi"` in [`TEST_V0_NATIVE_ACTION_OVERRIDES`] with a plain stateless function
//!   pointer ([`NativeActionHandler`](antelope_chain::NativeActionHandler)).
//! - Runs **only** when `"test_v0"` is the active profile; under `"spring"` (even with `test_v0`
//!   compiled in), core's static `setabi` handler runs unmodified.
//! - Reads protocol rule activation strictly from the block's `RuleFlags` (via
//!   [`NativeActionContext::is_feature_digest_active`]) and delegates valid payloads to
//!   [`NativeActionContext::invoke_core_handler`] so state writes and RAM accounting flow through
//!   core's exact code path.

use antelope_chain::{
    ChainError, NativeActionContext, NativeActionOutput, NativeActionOverride,
    ProfileNativeActionOverrides,
};
use antelope_primitives::{Action, FcDecode, FcReader, Name};

use crate::features::test_v0_sample_feature_digest;

/// Core native action name overridden by `"test_v0"`.
pub const TEST_V0_OVERRIDDEN_NATIVE_ACTION: &str = "setabi";

/// Sentinel ABI byte prefix rejected unconditionally by `"test_v0"`'s `setabi` override
/// (accepted by stock Spring).
pub const TEST_V0_FORBIDDEN_ABI_PREFIX: &[u8] = b"TEST_V0_FORBIDDEN_ABI";

/// Sentinel ABI byte prefix rejected by `"test_v0"`'s `setabi` override once
/// [`test_v0_sample_feature_digest`] is activated in the block's `RuleFlags`.
pub const TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX: &[u8] = b"TEST_V0_FEATURE_FORBIDDEN_ABI";

/// Static declaration list of core native actions overridden by `"test_v0"`.
pub const TEST_V0_DECLARED_NATIVE_OVERRIDES: &[&str] = &[TEST_V0_OVERRIDDEN_NATIVE_ACTION];

fn handle_test_v0_setabi(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| ChainError::ValidationFailed {
        block_num: ctx.block_num(),
        reason: format!("failed decoding native eosio::setabi payload: {e}"),
    })?;
    let abi = Vec::<u8>::fc_decode(&mut r).map_err(|e| ChainError::ValidationFailed {
        block_num: ctx.block_num(),
        reason: format!("failed decoding native eosio::setabi payload: {e}"),
    })?;

    ctx.require_actor_auth(act, account)?;

    if abi.starts_with(TEST_V0_FORBIDDEN_ABI_PREFIX) {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num(),
            reason: "test_v0 setabi override rejected forbidden ABI prefix".into(),
        });
    }
    if ctx.is_feature_digest_active(&test_v0_sample_feature_digest())
        && abi.starts_with(TEST_V0_FEATURE_FORBIDDEN_ABI_PREFIX)
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num(),
            reason: "test_v0 setabi override rejected feature-gated forbidden ABI prefix".into(),
        });
    }

    ctx.invoke_core_handler(act)
}

/// Static native action override table declared by `"test_v0"`.
pub const TEST_V0_NATIVE_ACTION_OVERRIDES: ProfileNativeActionOverrides =
    ProfileNativeActionOverrides {
        declared_overrides: TEST_V0_DECLARED_NATIVE_OVERRIDES,
        overrides: &[NativeActionOverride::new(
            TEST_V0_OVERRIDDEN_NATIVE_ACTION,
            handle_test_v0_setabi,
        )],
    };
