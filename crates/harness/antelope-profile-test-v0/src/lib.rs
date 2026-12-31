//! Dev-only minimal protocol profile module (`test_v0`) used strictly for testing the startup
//! [`ProfileRegistry`](antelope_node::ProfileRegistry), `antelope_node::run(cli, modules)`,
//! store persisted-identity isolation, and dual-lane Spring refactor gates.
//!
//! This crate is **never** a dependency of the stock `antelope-node` binary (`publish = false`).
//! It registers no consensus, execution, or storage hooks — only its constant descriptor and
//! read-only spec/node-config validation hooks.

pub mod action_admission;
pub mod features;
pub mod host_registry;
pub mod native_actions;
pub mod ship;
pub mod slot_map;
pub mod snapshot;

use antelope_chain::{CustomFeaturePolicy, FeatureRegistryError, ProtocolFeatureRegistryBuilder};
use antelope_node::config::ConfigBackend;
use antelope_node::{
    NodeProfileConfigView, ProfileModule, ProfileModuleDescriptor, ProfileSnapshotSchema,
    ProfileStorageSchema, ProfileValidationError, reject_unclaimed_extension_keys,
};
use antelope_primitives::{ChainSpec, PROFILE_INTERFACE_VERSION};

pub mod http_routes;

/// Profile identifier registered by the dev-only test module.
pub const TEST_V0_PROFILE_ID: &str = "test_v0";

/// Module name stamped into `PersistedIdentity` for `test_v0`.
pub const TEST_V0_MODULE_NAME: &str = "antelope-profile-test-v0";

/// Module schema/identity version stamped into `PersistedIdentity` for `test_v0`.
pub const TEST_V0_MODULE_VERSION: &str = "0.1.0";

/// Storage schema version stamped into `PersistedIdentity` for `test_v0`.
pub const TEST_V0_STORAGE_SCHEMA_VERSION: u32 = 1;

/// Optional `[extensions]` key accepted by `test_v0`: a non-empty string tag.
pub const TEST_V0_TAG_KEY: &str = "test_v0_tag";

/// Optional `[extensions]` key accepted by `test_v0`: boolean requiring a persistent (non-`mem`)
/// finalized state backend during node configuration validation.
pub const TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY: &str = "test_v0_require_non_mem_backend";

const CLAIMED_EXTENSION_KEYS: &[&str] = &[TEST_V0_TAG_KEY, TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY];

/// Constant registration descriptor for the dev-only `test_v0` profile module.
pub const TEST_V0_DESCRIPTOR: ProfileModuleDescriptor = ProfileModuleDescriptor {
    profile_id: TEST_V0_PROFILE_ID,
    module_name: TEST_V0_MODULE_NAME,
    module_version: TEST_V0_MODULE_VERSION,
    interface_version: PROFILE_INTERFACE_VERSION,
    storage_schema_version: TEST_V0_STORAGE_SCHEMA_VERSION,
};

/// Minimal dev-only [`ProfileModule`] implementing descriptor registration and read-only
/// spec/node-config validation hooks for `"test_v0"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestV0ProfileModule;

/// Shared static instance of [`TestV0ProfileModule`] suitable for passing to
/// `antelope_node::run(cli, &[&TEST_V0_MODULE])` and `ProfileRegistry::new(&[&TEST_V0_MODULE])`.
pub static TEST_V0_MODULE: TestV0ProfileModule = TestV0ProfileModule;

impl ProfileModule for TestV0ProfileModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        TEST_V0_DESCRIPTOR
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        slot_map::TEST_V0_STORAGE_SCHEMA
    }

    fn snapshot_schema(&self) -> ProfileSnapshotSchema {
        snapshot::TEST_V0_SNAPSHOT_SCHEMA
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(TEST_V0_PROFILE_ID, spec, CLAIMED_EXTENSION_KEYS)?;

        if let Some(tag_val) = spec.extensions.profile_extensions.get(TEST_V0_TAG_KEY) {
            match tag_val.as_str() {
                Some(s) if !s.trim().is_empty() => {}
                Some(_) => {
                    return Err(ProfileValidationError::InvalidSpec {
                        profile_id: TEST_V0_PROFILE_ID,
                        reason: format!("extensions.{TEST_V0_TAG_KEY} must not be empty"),
                    });
                }
                None => {
                    return Err(ProfileValidationError::InvalidSpec {
                        profile_id: TEST_V0_PROFILE_ID,
                        reason: format!("extensions.{TEST_V0_TAG_KEY} must be a string"),
                    });
                }
            }
        }

        if let Some(flag_val) = spec
            .extensions
            .profile_extensions
            .get(TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY)
            && !flag_val.is_bool()
        {
            return Err(ProfileValidationError::InvalidSpec {
                profile_id: TEST_V0_PROFILE_ID,
                reason: format!(
                    "extensions.{TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY} must be a boolean"
                ),
            });
        }

        Ok(())
    }

    fn validate_node_config(
        &self,
        spec: &ChainSpec,
        config: &NodeProfileConfigView<'_>,
    ) -> Result<(), ProfileValidationError> {
        let require_non_mem = spec
            .extensions
            .profile_extensions
            .get(TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY)
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        if require_non_mem && config.backend() == ConfigBackend::Mem {
            return Err(ProfileValidationError::InvalidNodeConfig {
                profile_id: TEST_V0_PROFILE_ID,
                reason: format!(
                    "extensions.{TEST_V0_REQUIRE_NON_MEM_BACKEND_KEY}=true forbids backend='mem'"
                ),
            });
        }
        if config.has_genesis_block_log() {
            return Err(ProfileValidationError::InvalidNodeConfig {
                profile_id: TEST_V0_PROFILE_ID,
                reason: "test_v0 does not support --genesis-block-log".to_owned(),
            });
        }
        Ok(())
    }

    fn register_protocol_features(
        &self,
        registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        crate::features::register_test_v0_features(registry)
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        crate::features::test_v0_custom_feature_policy()
    }

    fn ship_tables(&self) -> antelope_node::ProfileShipTables {
        ship::TEST_V0_SHIP_TABLES
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        native_actions::TEST_V0_NATIVE_ACTION_OVERRIDES
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        action_admission::TEST_V0_ACTION_HOOKS
    }

    fn http_routes(&self) -> antelope_node::http_routes::ProfileHttpRoutes {
        http_routes::TEST_V0_HTTP_ROUTES
    }
}
