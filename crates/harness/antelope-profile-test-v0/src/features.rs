//! Dev-only protocol-feature registrations and explicit `custom_features` ownership policy
//! for the `"test_v0"` profile module.
//!
//! All features are registered strictly by their 32-byte consensus digest (`Checksum256`);
//! numeric feature IDs remain strictly internal to [`ProtocolFeatureRegistry`].

use antelope_chain::{
    ChainError, CustomFeaturePolicy, FeatureActivationState, FeatureRegistryError,
    ProtocolFeatureRegistration, ProtocolFeatureRegistryBuilder,
};
use antelope_primitives::{Checksum256, FcSha256Writer};

/// Declared custom feature name explicitly owned by `"test_v0"`.
pub const TEST_V0_CUSTOM_FEATURE: &str = "test_v0_custom_feature";

/// Declared custom feature gate unlocking [`test_v0_gated_feature_digest`] under `"test_v0"`.
pub const TEST_V0_GATED_CUSTOM_FEATURE: &str = "test_v0_gated_feature";

/// Deterministic intrinsic name added to `protocol_state_object.whitelisted_intrinsics` by
/// [`test_v0_sample_feature_digest`]'s registered activation effect.
pub const TEST_V0_SAMPLE_INTRINSIC: &str = "test_v0_sample_intrinsic";

fn digest_from_tag(tag: &[u8]) -> Checksum256 {
    let mut h = FcSha256Writer::new();
    h.write_raw(tag);
    h.finalize()
}

/// Non-Spring `"test_v0"` protocol feature digest (requires prior `preactivate_feature`;
/// registered with a state-mutating activation effect updating `whitelisted_intrinsics`).
#[must_use]
pub fn test_v0_sample_feature_digest() -> Checksum256 {
    digest_from_tag(b"TEST_V0_SAMPLE_PROTOCOL_FEATURE_V1")
}

/// Non-Spring `"test_v0"` bootstrap-style protocol feature digest (`preactivation_required = false`;
/// registered with an activation effect bumping `num_supported_key_types` to at least `4`).
#[must_use]
pub fn test_v0_bootstrap_feature_digest() -> Checksum256 {
    digest_from_tag(b"TEST_V0_BOOTSTRAP_PROTOCOL_FEATURE_V1")
}

/// Non-Spring `"test_v0"` gated protocol feature digest (requires [`TEST_V0_GATED_CUSTOM_FEATURE`]
/// in `ChainSpec::extensions.custom_features` and depends on [`test_v0_sample_feature_digest`]).
#[must_use]
pub fn test_v0_gated_feature_digest() -> Checksum256 {
    digest_from_tag(b"TEST_V0_GATED_PROTOCOL_FEATURE_V1")
}

fn activate_test_v0_sample_feature(ctx: &mut dyn FeatureActivationState) -> Result<(), ChainError> {
    ctx.add_whitelisted_intrinsic_preserving_defaults(TEST_V0_SAMPLE_INTRINSIC);
    Ok(())
}

fn activate_test_v0_bootstrap_feature(
    ctx: &mut dyn FeatureActivationState,
) -> Result<(), ChainError> {
    let ps = ctx.protocol_state_mut();
    ps.num_supported_key_types = ps.num_supported_key_types.max(4);
    Ok(())
}

/// Registers all `"test_v0"` non-Spring protocol features on `registry` keyed strictly by digest.
pub fn register_test_v0_features(
    registry: &mut ProtocolFeatureRegistryBuilder,
) -> Result<(), FeatureRegistryError> {
    let sample_digest = test_v0_sample_feature_digest();
    let mut sample = ProtocolFeatureRegistration::new(sample_digest, "TEST_V0_SAMPLE_FEATURE");
    sample.description_digest = digest_from_tag(b"TEST_V0_SAMPLE_DESCRIPTION_V1");
    sample.activation_effect = Some(activate_test_v0_sample_feature);
    registry.register(sample)?;

    let bootstrap_digest = test_v0_bootstrap_feature_digest();
    let mut bootstrap =
        ProtocolFeatureRegistration::new(bootstrap_digest, "TEST_V0_BOOTSTRAP_FEATURE");
    bootstrap.description_digest = digest_from_tag(b"TEST_V0_BOOTSTRAP_DESCRIPTION_V1");
    bootstrap.preactivation_required = false;
    bootstrap.activation_effect = Some(activate_test_v0_bootstrap_feature);
    registry.register(bootstrap)?;

    let gated_digest = test_v0_gated_feature_digest();
    let mut gated = ProtocolFeatureRegistration::new(gated_digest, "TEST_V0_GATED_FEATURE");
    gated.description_digest = digest_from_tag(b"TEST_V0_GATED_DESCRIPTION_V1");
    gated.dependencies = vec![sample_digest];
    gated.custom_feature_gate = Some(TEST_V0_GATED_CUSTOM_FEATURE.to_owned());
    registry.register(gated)?;

    Ok(())
}

/// Explicit `ChainSpec::extensions.custom_features` ownership policy for `"test_v0"`.
///
/// Permits only `test_v0`-owned custom feature names and refuses any undeclared name fail-closed
/// at startup.
#[must_use]
pub fn test_v0_custom_feature_policy() -> CustomFeaturePolicy {
    CustomFeaturePolicy::allow_only([TEST_V0_CUSTOM_FEATURE, TEST_V0_GATED_CUSTOM_FEATURE])
}
