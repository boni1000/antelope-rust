//! Immutable startup profile registry and profile module descriptor/validation interfaces.
//!
//! # Invariants
//! - Built **once** at node startup (`ProfileRegistry::new(modules)`) before any directory is
//!   created, any store is opened or stamped, or any network listener is bound. Immutable
//!   thereafter — no global registry, no runtime registration, no dynamic loading.
//! - Profile selection comes **solely** from the chain specification (`[extensions].profile`),
//!   defaulting to core's reserved built-in `"spring"` profile when omitted.
//! - Profile identifiers are validated using exact byte comparison against `^[a-z][a-z0-9_]*$`
//!   (`1..=64` bytes, no trimming, no case folding) on both module registration and chain specs.
//! - Resolving a spec produces a compact [`ResolvedProfile`] handle (`Copy`, `u16` index +
//!   `is_spring` bool + constant descriptor) passed once into runtime components, avoiding string
//!   lookups on any per-block or per-transaction hot path.
//! - [`PersistedIdentity`] is constructed solely from [`ResolvedProfile::persisted_identity`].

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use antelope_chain::{
    ActionAdmissionRegistry, ActionAdmissionRegistryError, CodeCacheBinding, CodeCacheBindingError,
    CustomFeaturePolicy, FeatureRegistryError, NativeActionRegistry, NativeActionRegistryError,
    ProfileActionHooks, ProfileNativeActionOverrides, ProfileShipTables, ProtocolFeatureRegistry,
    ProtocolFeatureRegistryBuilder, ShipRegistryError,
};
use antelope_primitives::{
    ChainSpec, Checksum256, MAX_PERSISTED_IDENTITY_STRING_LEN, PROFILE_INTERFACE_VERSION,
    PersistedIdentity, ProfileIdError, SPRING_MODULE_NAME, SPRING_MODULE_VERSION,
    SPRING_PROFILE_ID, SPRING_STORAGE_SCHEMA_VERSION, SpecError, validate_profile_id,
};
use antelope_state::{
    MdbxOptions, ModuleTableDeclaration, ProfileSnapshotSchema, ProfileStorageOptions,
    ProfileStorageSchema, SlotMap, SlotMapError, SnapshotRegistryError, SnapshotSectionRegistry,
    StateError,
};
use thiserror::Error;

use crate::config::{ConfigBackend, ConfigEngine, ResolvedRunOptions};
use crate::ship_registry::ShipRegistry;

/// Canonical registration descriptor for core's built-in `"spring"` profile.
///
/// Uses the exact Step 3 PR 1a constants (`"spring"`, `"spring"`, `"1"`,
/// `PROFILE_INTERFACE_VERSION = 1`, `SPRING_STORAGE_SCHEMA_VERSION = 1`) so Spring
/// [`PersistedIdentity`] encodings stay byte-identical across releases.
pub const SPRING_MODULE_DESCRIPTOR: ProfileModuleDescriptor = ProfileModuleDescriptor {
    profile_id: SPRING_PROFILE_ID,
    module_name: SPRING_MODULE_NAME,
    module_version: SPRING_MODULE_VERSION,
    interface_version: PROFILE_INTERFACE_VERSION,
    storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
};

/// Constant metadata supplied by a compiled-in [`ProfileModule`] at startup registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfileModuleDescriptor {
    /// Strict profile identifier (`^[a-z][a-z0-9_]*$`, `1..=64` bytes).
    pub profile_id: &'static str,
    /// Stable module name stamped into [`PersistedIdentity::module_name`].
    pub module_name: &'static str,
    /// Stable schema/consensus module version stamped into [`PersistedIdentity::module_version`].
    pub module_version: &'static str,
    /// Profile module interface version (must equal [`PROFILE_INTERFACE_VERSION`]).
    pub interface_version: u32,
    /// Storage schema version (must be `>= 1`).
    pub storage_schema_version: u32,
}

impl fmt::Display for ProfileModuleDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({} v{})",
            self.profile_id, self.module_name, self.module_version
        )
    }
}

/// Errors returned by a [`ProfileModule`]'s read-only spec or node-config validation hooks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileValidationError {
    /// Chain spec `[extensions]` contained key(s) not claimed by the resolved profile module.
    #[error(
        "unclaimed [extensions] key(s) for profile '{profile_id}': {}",
        keys.join(", ")
    )]
    UnclaimedExtensionKeys {
        /// Profile identifier whose validation hook rejected the keys.
        profile_id: &'static str,
        /// Sorted unclaimed `[extensions]` key names.
        keys: Vec<String>,
    },
    /// Chain spec violated a profile-specific invariant.
    #[error("invalid chain spec for profile '{profile_id}': {reason}")]
    InvalidSpec {
        /// Profile identifier whose validation hook rejected the spec.
        profile_id: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Node configuration violated a profile-specific invariant.
    #[error("invalid node configuration for profile '{profile_id}': {reason}")]
    InvalidNodeConfig {
        /// Profile identifier whose validation hook rejected the node configuration.
        profile_id: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },
}

/// Helper for [`ProfileModule::validate_spec`] implementations: refuses any key in
/// `spec.extensions.profile_extensions` that is not explicitly listed in `claimed_keys`.
pub fn reject_unclaimed_extension_keys(
    profile_id: &'static str,
    spec: &ChainSpec,
    claimed_keys: &[&str],
) -> Result<(), ProfileValidationError> {
    let unclaimed: Vec<String> = spec
        .extensions
        .profile_extensions
        .keys()
        .filter(|key| !claimed_keys.iter().any(|claimed| claimed == key))
        .cloned()
        .collect();
    if !unclaimed.is_empty() {
        return Err(ProfileValidationError::UnclaimedExtensionKeys {
            profile_id,
            keys: unclaimed,
        });
    }
    Ok(())
}

/// Read-only view of curated, non-secret node startup options passed to
/// [`ProfileModule::validate_node_config`].
///
/// Exposes strictly shared references to safe operational settings so profile validation hooks can
/// inspect core node configuration after core validation succeeds without mutating any core field
/// or accessing signing/secret material (such as signature providers, API tokens, or TLS keys).
#[derive(Clone, Copy)]
pub struct NodeProfileConfigView<'a> {
    options: &'a ResolvedRunOptions,
}

impl fmt::Debug for NodeProfileConfigView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeProfileConfigView")
            .field("backend", &self.backend())
            .field("engine", &self.engine())
            .field("data_dir", &self.data_dir())
            .field("chain_id_override", &self.chain_id_override())
            .field("has_snapshot", &self.has_snapshot())
            .field("has_genesis_json", &self.has_genesis_json())
            .field("has_genesis_block_log", &self.has_genesis_block_log())
            .field("producer_names", &self.producer_names())
            .field("p2p_listen", &self.p2p_listen())
            .field("http_listen", &self.http_listen())
            .field("ship_listen", &self.ship_listen())
            .finish()
    }
}

impl<'a> NodeProfileConfigView<'a> {
    /// Wraps already-validated [`ResolvedRunOptions`] in a read-only profile validation view.
    #[must_use]
    pub const fn new(options: &'a ResolvedRunOptions) -> Self {
        Self { options }
    }

    /// Configured finalized state backend (`mem`, `redb`, or `mdbx`).
    #[must_use]
    pub const fn backend(&self) -> ConfigBackend {
        self.options.backend
    }

    /// Configured WASM execution engine tier.
    #[must_use]
    pub const fn engine(&self) -> ConfigEngine {
        self.options.engine
    }

    /// Root node data directory path.
    #[must_use]
    pub fn data_dir(&self) -> &'a Path {
        &self.options.data_dir
    }

    /// Optional explicit `--chain-id` override string.
    #[must_use]
    pub fn chain_id_override(&self) -> Option<&'a str> {
        self.options.chain_id.as_deref()
    }

    /// Returns `true` iff a snapshot source is configured.
    #[must_use]
    pub const fn has_snapshot(&self) -> bool {
        self.options.snapshot.is_some()
    }

    /// Returns `true` iff a `genesis.json` source is configured.
    #[must_use]
    pub const fn has_genesis_json(&self) -> bool {
        self.options.genesis_json.is_some()
    }

    /// Returns `true` iff a `--genesis-block-log` source is configured.
    #[must_use]
    pub const fn has_genesis_block_log(&self) -> bool {
        self.options.genesis_block_log.is_some()
    }

    /// Configured local block producer account names.
    #[must_use]
    pub fn producer_names(&self) -> &'a [String] {
        &self.options.producer_names
    }

    /// Configured P2P listener address, if any.
    #[must_use]
    pub const fn p2p_listen(&self) -> Option<SocketAddr> {
        self.options.p2p_listen
    }

    /// Configured HTTP Chain API listener address, if any.
    #[must_use]
    pub const fn http_listen(&self) -> Option<SocketAddr> {
        self.options.http_listen
    }

    /// Configured SHiP WebSocket listener address, if any.
    #[must_use]
    pub const fn ship_listen(&self) -> Option<SocketAddr> {
        self.options.ship_listen
    }
}

/// Compiled-in protocol profile module registered into [`ProfileRegistry`] at startup.
pub trait ProfileModule: Send + Sync {
    /// Constant registration metadata for this profile module.
    fn descriptor(&self) -> ProfileModuleDescriptor;

    /// Required static storage schema declaration for this profile module: module-owned physical
    /// tables (assigned slot IDs `>= 64` by the core startup registry) and profile-specific
    /// database creation/open storage options.
    ///
    /// Intentionally a required method (never a default silently falling back to Spring) so
    /// every compiled-in profile module explicitly declares its storage schema.
    fn storage_schema(&self) -> ProfileStorageSchema;

    /// Required static snapshot schema declaration for this profile module: module-owned
    /// snapshot sections (read and written strictly while this profile is active) and
    /// profile-scoped meta-key suffixes under `module/<profile_id>/`.
    ///
    /// Storage/snapshot hook: MUST be implemented explicitly by every compiled-in profile
    /// module (no silent default fallback to Spring). Validated fail closed during
    /// [`ProfileRegistry::new`] before any store, directory, or listener opens.
    fn snapshot_schema(&self) -> ProfileSnapshotSchema;

    /// Read-only chain specification validation hook invoked strictly AFTER core
    /// [`ChainSpec::validate`] succeeds.
    ///
    /// Implementations MUST explicitly claim any profile-specific keys under
    /// `spec.extensions.profile_extensions` and refuse any unclaimed key.
    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError>;

    /// Read-only node configuration validation hook invoked strictly AFTER core node
    /// configuration resolution and spec validation succeed.
    fn validate_node_config(
        &self,
        spec: &ChainSpec,
        config: &NodeProfileConfigView<'_>,
    ) -> Result<(), ProfileValidationError> {
        let _ = (spec, config);
        Ok(())
    }

    /// Registers this profile's protocol-feature definitions (keyed strictly by 32-byte digest)
    /// into the startup [`ProtocolFeatureRegistryBuilder`].
    ///
    /// Consensus-affecting hook: MUST be implemented explicitly by every profile module (no
    /// silent default fallback to Spring). Invoked during [`ProfileRegistry::new`] so any attempt
    /// to register or redefine a core-owned digest fails closed at startup before any store or
    /// listener opens.
    fn register_protocol_features(
        &self,
        registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError>;

    /// Declares this profile's explicit ownership policy for `ChainSpec::extensions.custom_features`.
    ///
    /// Consensus-affecting hook: MUST be implemented explicitly by every profile module (no
    /// silent default fallback to Spring).
    fn custom_feature_policy(&self) -> CustomFeaturePolicy;

    /// Declares this profile's module SHiP tables: each binds one of the profile's module storage
    /// slots (`>= 64`, resolved through [`SlotMap::resolve`]) to a pure, bounded row encoder and
    /// an ABI definition. They are appended strictly after Spring's 19 core SHiP tables, served
    /// only while this profile is selected, and validated fail closed in
    /// [`ProfileRegistry::new`] (core name/slot collisions, unresolvable slots, invalid ABI).
    ///
    /// Intentionally a required method (no silent default fallback to Spring): every profile
    /// module explicitly declares its SHiP surface, [`ProfileShipTables::NONE`] for none.
    fn ship_tables(&self) -> ProfileShipTables;

    /// Declares this profile's native system action overrides (static list of declared core
    /// native action names plus matching stateless function pointers).
    ///
    /// Consensus-affecting hook: MUST be implemented explicitly by every profile module
    /// ([`ProfileNativeActionOverrides::NONE`] for none; no silent default fallback to Spring).
    /// Validated fail closed during [`ProfileRegistry::new`] before any store, directory, or
    /// listener opens.
    fn native_action_overrides(&self) -> ProfileNativeActionOverrides;

    /// Declares this profile's optional pre-dispatch action admission hook and post-execution
    /// length-bounded, domain-separated receipt extension hook.
    ///
    /// Consensus-affecting hook: MUST be implemented explicitly by every profile module
    /// ([`ProfileActionHooks::NONE`] for none; no silent default fallback to Spring). Validated
    /// fail closed during [`ProfileRegistry::new`] before any store, directory, or listener opens.
    fn action_hooks(&self) -> ProfileActionHooks;

    /// Chain HTTP routes (new routes and explicitly declared core `/v1/chain/*` overrides) and
    /// chain validation error rules served only while this profile is selected. Validated fail
    /// closed at startup by [`crate::http_routes::ChainRouteRegistry::build`]. Default: none.
    fn http_routes(&self) -> crate::http_routes::ProfileHttpRoutes {
        crate::http_routes::ProfileHttpRoutes::NONE
    }
}

/// Core's built-in `"spring"` profile module, always registered at index `0`.
struct BuiltinSpringProfileModule;

static BUILTIN_SPRING_MODULE: BuiltinSpringProfileModule = BuiltinSpringProfileModule;

impl ProfileModule for BuiltinSpringProfileModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        SPRING_MODULE_DESCRIPTOR
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        ProfileStorageSchema::SPRING
    }

    fn snapshot_schema(&self) -> ProfileSnapshotSchema {
        ProfileSnapshotSchema::SPRING
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(SPRING_PROFILE_ID, spec, &[])?;
        if spec.identity.system_account.to_string() != "eosio"
            || spec.identity.system_account_prefix != "eosio."
        {
            return Err(ProfileValidationError::InvalidSpec {
                profile_id: SPRING_PROFILE_ID,
                reason: format!(
                    "built-in 'spring' profile requires system_account='eosio' and system_account_prefix='eosio.', got '{}' / '{}'",
                    spec.identity.system_account, spec.identity.system_account_prefix
                ),
            });
        }
        Ok(())
    }

    fn register_protocol_features(
        &self,
        _registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        // Core Spring features are pre-registered and owned by `ProtocolFeatureRegistryBuilder::new`.
        Ok(())
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        CustomFeaturePolicy::SpringInheritSpec
    }

    fn ship_tables(&self) -> ProfileShipTables {
        // Spring's 19 core SHiP tables are owned by core's `ShipTableRegistry`.
        ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> ProfileNativeActionOverrides {
        // Spring's 8 core native actions are owned by core's static `CORE_NATIVE_ACTIONS` table.
        ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> ProfileActionHooks {
        // Built-in Spring registers zero admission or receipt extension hooks.
        ProfileActionHooks::NONE
    }
}

/// Compact, copyable handle to a profile resolved once at startup from [`ProfileRegistry`].
///
/// Passed down into runtime components so hot paths never perform string lookups or map queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedProfile {
    profile_index: u16,
    is_spring: bool,
    descriptor: ProfileModuleDescriptor,
    storage_schema: ProfileStorageSchema,
    ship_tables: ProfileShipTables,
    native_action_overrides: ProfileNativeActionOverrides,
    action_hooks: ProfileActionHooks,
}

impl ResolvedProfile {
    /// Compact 0-based index in the startup [`ProfileRegistry`] (`0` is always built-in Spring).
    #[must_use]
    pub const fn profile_index(&self) -> u16 {
        self.profile_index
    }

    /// Returns `true` iff this resolved handle refers to core's built-in `"spring"` profile.
    #[must_use]
    pub const fn is_spring(&self) -> bool {
        self.is_spring
    }

    /// Returns the constant registration descriptor of this resolved profile module.
    #[must_use]
    pub const fn descriptor(&self) -> ProfileModuleDescriptor {
        self.descriptor
    }

    /// Returns the static storage schema (module tables + creation storage options) validated
    /// when this profile was registered in [`ProfileRegistry`].
    #[must_use]
    pub const fn storage_schema(&self) -> ProfileStorageSchema {
        self.storage_schema
    }

    /// Returns the module-owned table declarations for this profile (empty slice on `"spring"`).
    #[must_use]
    pub const fn module_tables(&self) -> &'static [ModuleTableDeclaration] {
        self.storage_schema.tables
    }

    /// Returns the profile-specific database creation/open storage options.
    #[must_use]
    pub const fn storage_options(&self) -> ProfileStorageOptions {
        self.storage_schema.options
    }

    /// Builds the registry-validated [`SlotMap`] for this profile (core `0..=33`, permanently
    /// retired `34`/`35`, module slots assigned sequentially from `64`; empty on `"spring"`).
    #[must_use]
    pub fn slot_map(&self) -> SlotMap {
        if self.storage_schema.tables.is_empty() {
            SlotMap::spring()
        } else {
            SlotMap::from_declarations(self.storage_schema.tables)
                .expect("profile storage schema validated at ProfileRegistry::new")
        }
    }

    /// Returns the module SHiP table declarations validated when this profile was registered
    /// ([`ProfileShipTables::NONE`] on `"spring"`).
    #[must_use]
    pub const fn ship_tables(&self) -> ProfileShipTables {
        self.ship_tables
    }

    /// Builds this profile's immutable startup [`ShipRegistry`] (Spring's 19 core SHiP tables
    /// followed by this profile's module tables, plus the SHiP ABI served to clients). Profiles
    /// without module SHiP tables serve the exact Spring ABI and table set.
    #[must_use]
    pub fn ship_registry(&self) -> ShipRegistry {
        if self.is_spring
            || (self.ship_tables.is_empty()
                && self.storage_schema.tables.is_empty()
                && !self.action_hooks.has_receipt_extension())
        {
            ShipRegistry::spring()
        } else {
            ShipRegistry::build_with_receipt_extension(
                &self.slot_map(),
                self.ship_tables,
                self.action_hooks.has_receipt_extension(),
            )
            .expect("profile SHiP tables validated at ProfileRegistry::new")
        }
    }

    /// Returns the static native action override declarations validated when this profile was
    /// registered ([`ProfileNativeActionOverrides::NONE`] on `"spring"`).
    #[must_use]
    pub const fn native_action_overrides(&self) -> ProfileNativeActionOverrides {
        self.native_action_overrides
    }

    /// Builds this profile's immutable startup [`NativeActionRegistry`]. Built-in `"spring"`
    /// always returns the shared zero-override core singleton.
    #[must_use]
    pub fn native_action_registry(&self) -> Arc<NativeActionRegistry> {
        if self.is_spring {
            NativeActionRegistry::spring_shared()
        } else {
            Arc::new(
                NativeActionRegistry::from_profile_overrides(
                    self.descriptor.profile_id,
                    self.descriptor.module_version,
                    self.native_action_overrides,
                )
                .expect("profile native action overrides validated at ProfileRegistry::new"),
            )
        }
    }

    /// Returns the static pre-dispatch action admission and receipt extension hooks validated when
    /// this profile was registered ([`ProfileActionHooks::NONE`] on `"spring"`).
    #[must_use]
    pub const fn action_hooks(&self) -> ProfileActionHooks {
        self.action_hooks
    }

    /// Builds this profile's immutable startup [`ActionAdmissionRegistry`]. Built-in `"spring"`
    /// always returns the shared zero-hook core singleton.
    #[must_use]
    pub fn action_admission_registry(&self) -> Arc<ActionAdmissionRegistry> {
        if self.is_spring {
            ActionAdmissionRegistry::spring_shared()
        } else {
            Arc::new(
                ActionAdmissionRegistry::from_profile_hooks(
                    self.descriptor.profile_id,
                    self.descriptor.module_version,
                    self.slot_map(),
                    self.action_hooks,
                )
                .expect("profile action hooks validated at ProfileRegistry::new"),
            )
        }
    }

    /// Sizes MDBX `max_tables` dynamically to `core + declared module tables` and applies this
    /// profile's [`ProfileStorageOptions`] onto `base`.
    pub fn apply_to_mdbx_options(&self, base: MdbxOptions) -> Result<MdbxOptions, StateError> {
        let slot_map = self.slot_map();
        base.with_profile_storage(&slot_map, self.storage_schema.options)
    }

    /// Returns the resolved profile identifier string.
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.descriptor.profile_id
    }

    /// Returns the resolved module name.
    #[must_use]
    pub const fn module_name(&self) -> &'static str {
        self.descriptor.module_name
    }

    /// Returns the resolved module schema/consensus version.
    #[must_use]
    pub const fn module_version(&self) -> &'static str {
        self.descriptor.module_version
    }

    /// Returns the resolved profile module interface version.
    #[must_use]
    pub const fn interface_version(&self) -> u32 {
        self.descriptor.interface_version
    }

    /// Returns the resolved physical storage schema version.
    #[must_use]
    pub const fn storage_schema_version(&self) -> u32 {
        self.descriptor.storage_schema_version
    }

    /// Constructs the canonical [`PersistedIdentity`] for `chain_id` strictly from this resolved
    /// profile module's descriptor constants.
    #[must_use]
    pub fn persisted_identity(&self, chain_id: Checksum256) -> PersistedIdentity {
        PersistedIdentity {
            profile_id: self.descriptor.profile_id.to_owned(),
            module_name: self.descriptor.module_name.to_owned(),
            module_version: self.descriptor.module_version.to_owned(),
            interface_version: self.descriptor.interface_version,
            storage_schema_version: self.descriptor.storage_schema_version,
            chain_id,
        }
    }

    /// Constructs the compiled-code cache binding (`profile_id`, module `name` and `version`,
    /// `host_registry_fingerprint`) strictly from this resolved profile module's validated
    /// descriptor constants.
    pub fn code_cache_binding(
        &self,
        host_registry_fingerprint: Checksum256,
    ) -> Result<CodeCacheBinding, CodeCacheBindingError> {
        CodeCacheBinding::new(
            self.descriptor.profile_id,
            self.descriptor.module_name,
            self.descriptor.module_version,
            host_registry_fingerprint,
        )
    }

    /// Constructs the compiled-code cache binding bound to the built-in host-function
    /// registry fingerprint.
    pub fn default_code_cache_binding(&self) -> Result<CodeCacheBinding, CodeCacheBindingError> {
        self.code_cache_binding(
            antelope_wasm_frontend::HostFunctionRegistry::builtin().fingerprint(),
        )
    }

    /// Verifies that `spec` still targets this resolved profile handle (exact byte comparison).
    pub fn verify_matches_spec(&self, spec: &ChainSpec) -> Result<(), ProfileRegistryError> {
        if spec.extensions.profile.as_str() != self.descriptor.profile_id {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: self.descriptor.profile_id,
                spec_profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        }
        Ok(())
    }
}

/// Errors returned when constructing [`ProfileRegistry`] or resolving/validating a chain spec.
#[derive(Debug, Error)]
pub enum ProfileRegistryError {
    /// A module supplied a syntactically invalid `profile_id`.
    #[error("profile module registration failed for profile_id '{profile_id}': {source}")]
    InvalidProfileId {
        /// Raw `profile_id` supplied by the module.
        profile_id: String,
        /// Underlying strict grammar error.
        #[source]
        source: ProfileIdError,
    },
    /// An external module attempted to register core's reserved `"spring"` profile ID.
    #[error(
        "profile module '{module_name}' v{module_version} cannot register reserved built-in profile_id '{profile_id}'"
    )]
    ReservedProfileId {
        /// Reserved profile ID (`"spring"`).
        profile_id: String,
        /// Offending module name.
        module_name: String,
        /// Offending module version.
        module_version: String,
    },
    /// Two compiled-in modules claimed the same `profile_id`.
    #[error(
        "duplicate registration for profile_id '{profile_id}': already registered by {first_module}, conflicted with {duplicate_module}"
    )]
    DuplicateProfileId {
        /// Conflicting profile ID.
        profile_id: String,
        /// First module that registered `profile_id`.
        first_module: String,
        /// Conflicting second module.
        duplicate_module: String,
    },
    /// Module descriptor metadata field (`module_name` or `module_version`) was invalid.
    #[error("invalid descriptor metadata for profile '{profile_id}': {reason}")]
    InvalidDescriptor {
        /// Profile ID of the invalid module.
        profile_id: String,
        /// Description of the invalid descriptor field.
        reason: String,
    },
    /// Module compiled against an incompatible profile module interface version.
    #[error(
        "profile module '{module_name}' v{module_version} (profile '{profile_id}') targets interface_version {found}, but this node requires {expected}"
    )]
    IncompatibleInterfaceVersion {
        /// Profile ID of the incompatible module.
        profile_id: String,
        /// Module name.
        module_name: String,
        /// Module version.
        module_version: String,
        /// Module's declared interface version.
        found: u32,
        /// Interface version required by this node build.
        expected: u32,
    },
    /// Module declared `storage_schema_version == 0`.
    #[error(
        "profile module '{module_name}' v{module_version} (profile '{profile_id}') declared invalid storage_schema_version {found} (must be >= 1)"
    )]
    InvalidStorageSchemaVersion {
        /// Profile ID of the invalid module.
        profile_id: String,
        /// Module name.
        module_name: String,
        /// Module version.
        module_version: String,
        /// Declared schema version (`0`).
        found: u32,
    },
    /// Module declared an invalid storage schema (table name collision, retired slot, invalid
    /// storage options, or too many module tables).
    #[error(
        "profile module '{module_name}' v{module_version} (profile '{profile_id}') declared invalid storage schema: {source}"
    )]
    InvalidStorageSchema {
        /// Profile ID of the invalid module.
        profile_id: String,
        /// Module name.
        module_name: String,
        /// Module version.
        module_version: String,
        /// Underlying [`SlotMapError`].
        #[source]
        source: SlotMapError,
    },
    /// Module declared an invalid snapshot schema (core section collision, normalized collision,
    /// core table target, undeclared table target, cross-profile section collision, or invalid
    /// meta-key suffix).
    #[error(
        "profile module '{module_name}' v{module_version} (profile '{profile_id}') declared invalid snapshot schema: {source}"
    )]
    InvalidSnapshotSchema {
        /// Profile ID of the invalid module.
        profile_id: String,
        /// Module name.
        module_name: String,
        /// Module version.
        module_version: String,
        /// Underlying [`SnapshotRegistryError`].
        #[source]
        source: Box<SnapshotRegistryError>,
    },
    /// Registry exceeded the `u16` handle index ceiling.
    #[error("too many profile modules registered (maximum {max})")]
    TooManyModules {
        /// Maximum supported module count.
        max: usize,
    },
    /// Failed to load or parse a chain specification TOML file.
    #[error("failed to load chain spec from {}: {source}", path.display())]
    SpecLoad {
        /// Spec file path.
        path: PathBuf,
        /// Underlying [`SpecError`].
        #[source]
        source: Box<SpecError>,
    },
    /// Chain specification failed core validation before profile hooks ran.
    #[error("invalid chain specification: {0}")]
    InvalidSpec(#[from] Box<SpecError>),
    /// Chain specification requested a profile ID not compiled into this binary.
    #[error(
        "unknown chain spec profile '{requested}': no matching profile module is compiled into this binary (available compiled-in profiles: {available})"
    )]
    UnknownProfile {
        /// Exact profile ID requested by `[extensions].profile`.
        requested: String,
        /// Formatted list of all compiled-in profile IDs with their module names and versions.
        available: String,
    },
    /// Resolved profile module rejected the chain specification.
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) rejected chain spec: {source}"
    )]
    SpecValidationFailed {
        /// Resolved profile ID.
        profile_id: &'static str,
        /// Resolved module name.
        module_name: &'static str,
        /// Resolved module version.
        module_version: &'static str,
        /// Underlying validation error.
        #[source]
        source: ProfileValidationError,
    },
    /// Resolved profile module rejected the node configuration.
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) rejected node configuration: {source}"
    )]
    NodeConfigValidationFailed {
        /// Resolved profile ID.
        profile_id: &'static str,
        /// Resolved module name.
        module_name: &'static str,
        /// Resolved module version.
        module_version: &'static str,
        /// Underlying validation error.
        #[source]
        source: ProfileValidationError,
    },
    /// A [`ResolvedProfile`] handle did not match the [`ChainSpec`] or registry entry.
    #[error(
        "resolved profile handle '{handle_profile_id}' does not match chain spec profile '{spec_profile_id}'"
    )]
    ProfileHandleMismatch {
        /// Profile ID carried by the handle.
        handle_profile_id: &'static str,
        /// Profile ID carried by the chain spec.
        spec_profile_id: String,
    },
    /// A profile module failed protocol-feature registry construction or `custom_features` policy
    /// validation (e.g. attempted to register a core-owned digest or disallowed custom feature).
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) protocol-feature registry error: {source}"
    )]
    FeatureRegistry {
        /// Profile ID of the offending module.
        profile_id: &'static str,
        /// Module name.
        module_name: &'static str,
        /// Module version.
        module_version: &'static str,
        /// Underlying protocol-feature registry error.
        #[source]
        source: Box<FeatureRegistryError>,
    },
    /// A profile module declared invalid SHiP tables (core table name or slot collision,
    /// duplicate name or slot, unresolvable slot, storage table mismatch, or invalid ABI).
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) declared invalid SHiP tables: {source}"
    )]
    InvalidShipTables {
        /// Profile ID of the offending module.
        profile_id: &'static str,
        /// Module name.
        module_name: &'static str,
        /// Module version.
        module_version: &'static str,
        /// Underlying SHiP registry error.
        #[source]
        source: Box<ShipRegistryError>,
    },
    /// A profile module declared invalid native action overrides (undeclared handler, non-core
    /// action name, duplicate declaration/handler, or missing handler for a declared override).
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) declared invalid native action overrides: {source}"
    )]
    InvalidNativeActionOverrides {
        /// Profile ID of the offending module.
        profile_id: &'static str,
        /// Module name.
        module_name: &'static str,
        /// Module version.
        module_version: &'static str,
        /// Underlying native action registry error.
        #[source]
        source: Box<NativeActionRegistryError>,
    },
    /// A profile module declared invalid action admission or receipt extension hooks.
    #[error(
        "profile '{profile_id}' ({module_name} v{module_version}) declared invalid action hooks: {source}"
    )]
    InvalidActionHooks {
        /// Profile ID of the offending module.
        profile_id: &'static str,
        /// Module name.
        module_name: &'static str,
        /// Module version.
        module_version: &'static str,
        /// Underlying action admission registry error.
        #[source]
        source: Box<ActionAdmissionRegistryError>,
    },
}

struct RegisteredProfile<'a> {
    resolved: ResolvedProfile,
    slot_map: SlotMap,
    snapshot_registry: Arc<SnapshotSectionRegistry>,
    module: &'a dyn ProfileModule,
    base_feature_registry: Arc<ProtocolFeatureRegistry>,
    custom_feature_policy: CustomFeaturePolicy,
    native_action_registry: Arc<NativeActionRegistry>,
    action_admission_registry: Arc<ActionAdmissionRegistry>,
}

/// Immutable startup registry mapping validated profile IDs to compiled-in [`ProfileModule`]s.
pub struct ProfileRegistry<'a> {
    entries: Vec<RegisteredProfile<'a>>,
    by_id: BTreeMap<&'static str, usize>,
}

impl fmt::Debug for ProfileRegistry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let descriptors: Vec<ProfileModuleDescriptor> =
            self.entries.iter().map(|e| e.resolved.descriptor).collect();
        f.debug_struct("ProfileRegistry")
            .field("profiles", &descriptors)
            .finish()
    }
}

impl<'a> ProfileRegistry<'a> {
    /// Builds an immutable [`ProfileRegistry`] containing core's built-in `"spring"` profile
    /// followed by `modules`.
    ///
    /// Fails closed on:
    /// - invalid `profile_id` grammar (exact byte check `^[a-z][a-z0-9_]*$`, `1..=64` bytes),
    /// - any attempt to register reserved `"spring"`,
    /// - duplicate `profile_id` claims across modules,
    /// - empty/oversized/control-char `module_name` or `module_version`,
    /// - `interface_version != PROFILE_INTERFACE_VERSION`,
    /// - `storage_schema_version == 0`.
    pub fn new(modules: &[&'a dyn ProfileModule]) -> Result<Self, ProfileRegistryError> {
        let max_modules = usize::from(u16::MAX);
        if modules.len() >= max_modules {
            return Err(ProfileRegistryError::TooManyModules { max: max_modules });
        }

        let spring_resolved = ResolvedProfile {
            profile_index: 0,
            is_spring: true,
            descriptor: SPRING_MODULE_DESCRIPTOR,
            storage_schema: ProfileStorageSchema::SPRING,
            ship_tables: ProfileShipTables::NONE,
            native_action_overrides: ProfileNativeActionOverrides::NONE,
            action_hooks: ProfileActionHooks::NONE,
        };
        let mut entries = Vec::with_capacity(modules.len() + 1);
        let mut by_id = BTreeMap::new();
        let mut claimed_ship_names: BTreeMap<&'static str, &'static str> = BTreeMap::new();
        let mut snapshot_schemas: Vec<(&'static str, ProfileSnapshotSchema)> =
            Vec::with_capacity(modules.len() + 1);
        entries.push(RegisteredProfile {
            resolved: spring_resolved,
            slot_map: SlotMap::spring(),
            snapshot_registry: SnapshotSectionRegistry::spring(),
            module: &BUILTIN_SPRING_MODULE,
            base_feature_registry: ProtocolFeatureRegistry::spring_shared(),
            custom_feature_policy: BUILTIN_SPRING_MODULE.custom_feature_policy(),
            native_action_registry: NativeActionRegistry::spring_shared(),
            action_admission_registry: ActionAdmissionRegistry::spring_shared(),
        });
        by_id.insert(SPRING_PROFILE_ID, 0);
        snapshot_schemas.push((SPRING_PROFILE_ID, ProfileSnapshotSchema::SPRING));

        for &module in modules {
            let desc = module.descriptor();
            validate_profile_id(desc.profile_id).map_err(|source| {
                ProfileRegistryError::InvalidProfileId {
                    profile_id: desc.profile_id.to_owned(),
                    source,
                }
            })?;
            if desc.profile_id == SPRING_PROFILE_ID {
                return Err(ProfileRegistryError::ReservedProfileId {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                });
            }
            validate_descriptor_str(desc.profile_id, "module_name", desc.module_name)?;
            validate_descriptor_str(desc.profile_id, "module_version", desc.module_version)?;
            if desc.interface_version != PROFILE_INTERFACE_VERSION {
                return Err(ProfileRegistryError::IncompatibleInterfaceVersion {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    found: desc.interface_version,
                    expected: PROFILE_INTERFACE_VERSION,
                });
            }
            if desc.storage_schema_version == 0 {
                return Err(ProfileRegistryError::InvalidStorageSchemaVersion {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    found: desc.storage_schema_version,
                });
            }
            if let Some(&existing_idx) = by_id.get(desc.profile_id) {
                let first = entries[existing_idx].resolved.descriptor;
                return Err(ProfileRegistryError::DuplicateProfileId {
                    profile_id: desc.profile_id.to_owned(),
                    first_module: format!("{} v{}", first.module_name, first.module_version),
                    duplicate_module: format!("{} v{}", desc.module_name, desc.module_version),
                });
            }

            let mut feature_builder = ProtocolFeatureRegistry::builder();
            module
                .register_protocol_features(&mut feature_builder)
                .map_err(|source| ProfileRegistryError::FeatureRegistry {
                    profile_id: desc.profile_id,
                    module_name: desc.module_name,
                    module_version: desc.module_version,
                    source: Box::new(source),
                })?;
            let base_feature_registry = Arc::new(feature_builder.build().map_err(|source| {
                ProfileRegistryError::FeatureRegistry {
                    profile_id: desc.profile_id,
                    module_name: desc.module_name,
                    module_version: desc.module_version,
                    source: Box::new(source),
                }
            })?);
            let custom_feature_policy = module.custom_feature_policy();

            let storage_schema = module.storage_schema();
            storage_schema.options.validate().map_err(|source| {
                ProfileRegistryError::InvalidStorageSchema {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    source,
                }
            })?;
            let slot_map = SlotMap::from_declarations(storage_schema.tables).map_err(|source| {
                ProfileRegistryError::InvalidStorageSchema {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    source,
                }
            })?;
            let snapshot_schema = module.snapshot_schema();
            SnapshotSectionRegistry::validate_schema(desc.profile_id, &slot_map, &snapshot_schema)
                .map_err(|source| ProfileRegistryError::InvalidSnapshotSchema {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    source: Box::new(source),
                })?;

            // SHiP tables are validated against this profile's own slot map, fail closed before
            // any store opens or listener binds. Names must also be unique across compiled-in
            // modules (a module cannot reuse a core SHiP table name or collide with another
            // module's table/ABI struct name).
            let ship_tables = module.ship_tables();
            ShipRegistry::build(&slot_map, ship_tables).map_err(|source| {
                ProfileRegistryError::InvalidShipTables {
                    profile_id: desc.profile_id,
                    module_name: desc.module_name,
                    module_version: desc.module_version,
                    source: Box::new(source),
                }
            })?;
            for table in ship_tables.tables {
                for name in [table.name, table.row_struct.name] {
                    if let Some(&first_profile) = claimed_ship_names.get(name) {
                        return Err(ProfileRegistryError::InvalidShipTables {
                            profile_id: desc.profile_id,
                            module_name: desc.module_name,
                            module_version: desc.module_version,
                            source: Box::new(ShipRegistryError::DuplicateName {
                                name: format!(
                                    "{name} (already claimed by profile '{first_profile}')"
                                ),
                            }),
                        });
                    }
                }
            }
            for table in ship_tables.tables {
                claimed_ship_names.insert(table.name, desc.profile_id);
                claimed_ship_names.insert(table.row_struct.name, desc.profile_id);
            }

            let native_action_overrides = module.native_action_overrides();
            let native_action_registry = Arc::new(
                NativeActionRegistry::from_profile_overrides(
                    desc.profile_id,
                    desc.module_version,
                    native_action_overrides,
                )
                .map_err(|source| {
                    ProfileRegistryError::InvalidNativeActionOverrides {
                        profile_id: desc.profile_id,
                        module_name: desc.module_name,
                        module_version: desc.module_version,
                        source: Box::new(source),
                    }
                })?,
            );

            let action_hooks = module.action_hooks();
            let action_admission_registry = Arc::new(
                ActionAdmissionRegistry::from_profile_hooks(
                    desc.profile_id,
                    desc.module_version,
                    slot_map.clone(),
                    action_hooks,
                )
                .map_err(|source| ProfileRegistryError::InvalidActionHooks {
                    profile_id: desc.profile_id,
                    module_name: desc.module_name,
                    module_version: desc.module_version,
                    source: Box::new(source),
                })?,
            );

            let idx = entries.len();
            let profile_index = u16::try_from(idx)
                .map_err(|_| ProfileRegistryError::TooManyModules { max: max_modules })?;
            entries.push(RegisteredProfile {
                resolved: ResolvedProfile {
                    profile_index,
                    is_spring: false,
                    descriptor: desc,
                    storage_schema,
                    ship_tables,
                    native_action_overrides,
                    action_hooks,
                },
                slot_map,
                snapshot_registry: SnapshotSectionRegistry::spring(),
                module,
                base_feature_registry,
                custom_feature_policy,
                native_action_registry,
                action_admission_registry,
            });
            by_id.insert(desc.profile_id, idx);
            snapshot_schemas.push((desc.profile_id, snapshot_schema));
        }

        // Build each profile's immutable startup SnapshotSectionRegistry knowing all compiled-in
        // profile sections so cross-profile module sections fail closed on import (including under
        // Spring when external modules are compiled in).
        if !modules.is_empty() {
            for (idx, entry) in entries.iter_mut().enumerate() {
                let desc = entry.resolved.descriptor;
                let schema = snapshot_schemas[idx].1;
                let reg = SnapshotSectionRegistry::for_profile(
                    desc.profile_id,
                    &entry.slot_map,
                    &schema,
                    &snapshot_schemas,
                )
                .map_err(|source| ProfileRegistryError::InvalidSnapshotSchema {
                    profile_id: desc.profile_id.to_owned(),
                    module_name: desc.module_name.to_owned(),
                    module_version: desc.module_version.to_owned(),
                    source: Box::new(source),
                })?;
                entry.snapshot_registry = Arc::new(reg);
            }
        }

        Ok(Self { entries, by_id })
    }

    /// Constructs the stock built-in Spring-only [`ProfileRegistry`].
    #[must_use]
    pub fn builtin_spring_only() -> Self {
        Self::new(&[]).expect("built-in Spring profile descriptor is always valid")
    }

    /// Returns the resolved handle for core's built-in `"spring"` profile.
    #[must_use]
    pub fn builtin_spring(&self) -> ResolvedProfile {
        self.entries[0].resolved
    }

    /// Borrows the startup-assigned [`SlotMap`] for a validated [`ResolvedProfile`] handle.
    pub fn slot_map(&self, resolved: ResolvedProfile) -> Result<&SlotMap, ProfileRegistryError> {
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: resolved.descriptor.profile_id.to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: entry.resolved.descriptor.profile_id.to_owned(),
            });
        }
        Ok(&entry.slot_map)
    }

    /// Returns the immutable startup-built [`SnapshotSectionRegistry`] for a validated
    /// [`ResolvedProfile`] handle (including foreign section refusal for every other
    /// compiled-in profile).
    pub fn snapshot_registry(
        &self,
        resolved: ResolvedProfile,
    ) -> Result<Arc<SnapshotSectionRegistry>, ProfileRegistryError> {
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: resolved.descriptor.profile_id.to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: entry.resolved.descriptor.profile_id.to_owned(),
            });
        }
        Ok(Arc::clone(&entry.snapshot_registry))
    }

    /// Returns the immutable startup-validated [`NativeActionRegistry`] for a validated
    /// [`ResolvedProfile`] handle (`"spring"` always returns the core zero-override singleton).
    pub fn native_action_registry(
        &self,
        resolved: ResolvedProfile,
    ) -> Result<Arc<NativeActionRegistry>, ProfileRegistryError> {
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: resolved.descriptor.profile_id.to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: entry.resolved.descriptor.profile_id.to_owned(),
            });
        }
        Ok(Arc::clone(&entry.native_action_registry))
    }

    /// Returns the immutable startup-validated [`ActionAdmissionRegistry`] for a validated
    /// [`ResolvedProfile`] handle (`"spring"` always returns the core zero-hook singleton).
    pub fn action_admission_registry(
        &self,
        resolved: ResolvedProfile,
    ) -> Result<Arc<ActionAdmissionRegistry>, ProfileRegistryError> {
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: resolved.descriptor.profile_id.to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: entry.resolved.descriptor.profile_id.to_owned(),
            });
        }
        Ok(Arc::clone(&entry.action_admission_registry))
    }

    /// Returns all compiled-in profile descriptors in deterministic registration order (always
    /// starting with built-in `"spring"`).
    #[must_use]
    pub fn descriptors(&self) -> Vec<ProfileModuleDescriptor> {
        self.entries.iter().map(|e| e.resolved.descriptor).collect()
    }

    /// Iterates compiled-in modules with their resolved handles in registration order.
    pub(crate) fn modules(&self) -> impl Iterator<Item = (ResolvedProfile, &'a dyn ProfileModule)> {
        self.entries.iter().map(|e| (e.resolved, e.module))
    }

    /// Formats all compiled-in profiles with their module names and versions, e.g.
    /// `"spring (spring v1), test_v0 (antelope-profile-test-v0 v0.1.0)"`.
    #[must_use]
    pub fn available_modules_summary(&self) -> String {
        self.entries
            .iter()
            .map(|e| e.resolved.descriptor.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Validates core [`ChainSpec`] invariants first, resolves `spec.extensions.profile` by exact
    /// byte match against compiled-in modules, and runs the resolved module's read-only
    /// [`ProfileModule::validate_spec`] hook.
    pub fn resolve_spec(&self, spec: &ChainSpec) -> Result<ResolvedProfile, ProfileRegistryError> {
        // Core validation ALWAYS runs strictly before profile resolution/hooks (Constraint #11).
        spec.validate().map_err(Box::new)?;

        let requested = spec.extensions.profile.as_str();
        let Some(&idx) = self.by_id.get(requested) else {
            return Err(ProfileRegistryError::UnknownProfile {
                requested: requested.to_owned(),
                available: self.available_modules_summary(),
            });
        };

        let entry = &self.entries[idx];
        entry.module.validate_spec(spec).map_err(|source| {
            ProfileRegistryError::SpecValidationFailed {
                profile_id: entry.resolved.descriptor.profile_id,
                module_name: entry.resolved.descriptor.module_name,
                module_version: entry.resolved.descriptor.module_version,
                source,
            }
        })?;
        // Enforce the resolved module's explicit `custom_features` ownership policy before any
        // store, directory, or listener opens.
        let _ = entry
            .base_feature_registry
            .with_spec_custom_features(spec, &entry.custom_feature_policy)
            .map_err(|source| ProfileRegistryError::FeatureRegistry {
                profile_id: entry.resolved.descriptor.profile_id,
                module_name: entry.resolved.descriptor.module_name,
                module_version: entry.resolved.descriptor.module_version,
                source: Box::new(source),
            })?;
        Ok(entry.resolved)
    }

    /// Builds the immutable startup [`ProtocolFeatureRegistry`] for a previously resolved
    /// `(resolved, spec)` pair, combining core-owned features, the resolved module's registered
    /// protocol features, and `spec.extensions.custom_features` validated under the module's
    /// explicit [`CustomFeaturePolicy`].
    pub fn build_feature_registry(
        &self,
        resolved: ResolvedProfile,
        spec: &ChainSpec,
    ) -> Result<Arc<ProtocolFeatureRegistry>, ProfileRegistryError> {
        resolved.verify_matches_spec(spec)?;
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        }
        if resolved.is_spring() && spec.extensions.custom_features.is_empty() {
            return Ok(Arc::clone(&entry.base_feature_registry));
        }
        entry
            .base_feature_registry
            .with_spec_custom_features(spec, &entry.custom_feature_policy)
            .map_err(|source| ProfileRegistryError::FeatureRegistry {
                profile_id: entry.resolved.descriptor.profile_id,
                module_name: entry.resolved.descriptor.module_name,
                module_version: entry.resolved.descriptor.module_version,
                source: Box::new(source),
            })
    }

    /// Loads a [`ChainSpec`] TOML file from disk (read-only) and resolves it through
    /// [`Self::resolve_spec`].
    pub fn load_and_resolve_spec(
        &self,
        path: &Path,
    ) -> Result<(ChainSpec, ResolvedProfile), ProfileRegistryError> {
        let spec =
            ChainSpec::from_toml_file(path).map_err(|source| ProfileRegistryError::SpecLoad {
                path: path.to_path_buf(),
                source: Box::new(source),
            })?;
        let resolved = self.resolve_spec(&spec)?;
        Ok((spec, resolved))
    }

    /// Runs the resolved module's read-only [`ProfileModule::validate_node_config`] hook strictly
    /// after core configuration resolution and spec validation succeed.
    pub fn validate_node_config(
        &self,
        resolved: ResolvedProfile,
        spec: &ChainSpec,
        config: &NodeProfileConfigView<'_>,
    ) -> Result<(), ProfileRegistryError> {
        resolved.verify_matches_spec(spec)?;
        let Some(entry) = self.entries.get(usize::from(resolved.profile_index)) else {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        };
        if entry.resolved != resolved {
            return Err(ProfileRegistryError::ProfileHandleMismatch {
                handle_profile_id: resolved.descriptor.profile_id,
                spec_profile_id: spec.extensions.profile.as_str().to_owned(),
            });
        }
        entry
            .module
            .validate_node_config(spec, config)
            .map_err(|source| ProfileRegistryError::NodeConfigValidationFailed {
                profile_id: entry.resolved.descriptor.profile_id,
                module_name: entry.resolved.descriptor.module_name,
                module_version: entry.resolved.descriptor.module_version,
                source,
            })
    }

    /// Emits the single startup `tracing::info!` visibility banner recording the active profile ID,
    /// all compiled-in profile modules with their versions (Constraint #17), and any active
    /// declared native action overrides (profile, action name, module version).
    pub fn log_startup_banner(&self, active: ResolvedProfile) {
        let compiled_modules = self.available_modules_summary();
        tracing::info!(
            target: "node",
            active_profile = active.profile_id(),
            active_module = active.module_name(),
            active_module_version = active.module_version(),
            compiled_modules = %compiled_modules,
            "PROFILE active={} ({} v{}), compiled_in=[{}]",
            active.profile_id(),
            active.module_name(),
            active.module_version(),
            compiled_modules,
        );
        if let Some(entry) = self.entries.get(usize::from(active.profile_index))
            && entry.resolved == active
        {
            log_native_action_overrides(&entry.native_action_registry);
        }
    }
}

/// Emits one `tracing::info!` startup log line per active declared native action override naming
/// the profile, action name, and module version. Emits nothing when no overrides are active
/// (including built-in `"spring"`).
pub fn log_native_action_overrides(registry: &NativeActionRegistry) {
    for ov in registry.declared_overrides() {
        tracing::info!(
            target: "node",
            profile = ov.profile_id,
            action = ov.action_name,
            module_version = ov.module_version,
            "NATIVE ACTION OVERRIDE profile={} action={} module_version={}",
            ov.profile_id,
            ov.action_name,
            ov.module_version,
        );
    }
}

fn validate_descriptor_str(
    profile_id: &str,
    field: &'static str,
    value: &str,
) -> Result<(), ProfileRegistryError> {
    if value.is_empty() {
        return Err(ProfileRegistryError::InvalidDescriptor {
            profile_id: profile_id.to_owned(),
            reason: format!("{field} must not be empty"),
        });
    }
    if value.len() > MAX_PERSISTED_IDENTITY_STRING_LEN {
        return Err(ProfileRegistryError::InvalidDescriptor {
            profile_id: profile_id.to_owned(),
            reason: format!(
                "{field} length {} exceeds maximum {MAX_PERSISTED_IDENTITY_STRING_LEN} bytes",
                value.len()
            ),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ProfileRegistryError::InvalidDescriptor {
            profile_id: profile_id.to_owned(),
            reason: format!("{field} contains invalid control characters"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    struct StaticDescriptorModule {
        desc: ProfileModuleDescriptor,
    }

    impl ProfileModule for StaticDescriptorModule {
        fn descriptor(&self) -> ProfileModuleDescriptor {
            self.desc
        }

        fn storage_schema(&self) -> ProfileStorageSchema {
            ProfileStorageSchema::SPRING
        }

        fn snapshot_schema(&self) -> ProfileSnapshotSchema {
            ProfileSnapshotSchema::SPRING
        }

        fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
            reject_unclaimed_extension_keys(self.desc.profile_id, spec, &[])
        }

        fn register_protocol_features(
            &self,
            _registry: &mut ProtocolFeatureRegistryBuilder,
        ) -> Result<(), FeatureRegistryError> {
            Ok(())
        }

        fn custom_feature_policy(&self) -> CustomFeaturePolicy {
            CustomFeaturePolicy::InheritDeclared
        }

        fn ship_tables(&self) -> ProfileShipTables {
            ProfileShipTables::NONE
        }

        fn native_action_overrides(&self) -> ProfileNativeActionOverrides {
            ProfileNativeActionOverrides::NONE
        }

        fn action_hooks(&self) -> ProfileActionHooks {
            ProfileActionHooks::NONE
        }
    }

    fn vaulta_spec() -> ChainSpec {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml");
        ChainSpec::from_toml_file(&path).expect("load vaulta spec")
    }

    #[test]
    fn spring_handle_matches_pre_pr2_persisted_identity_bytes_exactly() {
        const PRE_PR2_FIXED_0X11_HEX: &str = "414e544944454e5401000600737072696e670600737072696e67010031010000000100000011111111111111111111111111111111111111111111111111111111111111115b8c4e52";
        const PRE_PR2_FIXED_0X11_SHA256: &str =
            "c26dee6b794f141a7a3a06533a2b39e99305ecb9048a767d952620f9bc6d2398";
        const PRE_PR2_VAULTA_HEX: &str = "414e544944454e5401000600737072696e670600737072696e670100310100000001000000aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906d386ea50";
        const PRE_PR2_VAULTA_SHA256: &str =
            "9a136e88097f3ff400cfbe9771cd38f433ccafb10745a3b610aa23a76f6d6a5b";

        let registry = ProfileRegistry::builtin_spring_only();
        let spec = vaulta_spec();
        let resolved = registry.resolve_spec(&spec).expect("resolve spring");
        assert!(resolved.is_spring());
        assert_eq!(resolved.profile_index(), 0);
        assert_eq!(resolved.descriptor(), SPRING_MODULE_DESCRIPTOR);

        let fixed_bytes = resolved
            .persisted_identity(Checksum256::from_bytes([0x11; 32]))
            .encode()
            .expect("encode fixed_0x11");
        assert_eq!(hex::encode(&fixed_bytes), PRE_PR2_FIXED_0X11_HEX);
        assert_eq!(
            hex::encode(Sha256::digest(&fixed_bytes)),
            PRE_PR2_FIXED_0X11_SHA256
        );

        let vaulta_bytes = resolved
            .persisted_identity(spec.network.chain_id)
            .encode()
            .expect("encode vaulta");
        assert_eq!(hex::encode(&vaulta_bytes), PRE_PR2_VAULTA_HEX);
        assert_eq!(
            hex::encode(Sha256::digest(&vaulta_bytes)),
            PRE_PR2_VAULTA_SHA256
        );
    }

    #[test]
    fn registration_rejects_reserved_duplicate_bad_grammar_and_bad_versions() {
        let spring_hijack = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "spring",
                module_name: "rogue",
                module_version: "1",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&spring_hijack]),
            Err(ProfileRegistryError::ReservedProfileId { ref profile_id, .. }) if profile_id == "spring"
        ));

        let dup_a = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod-a",
                module_version: "0.1.0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
        };
        let dup_b = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod-b",
                module_version: "0.2.0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&dup_a, &dup_b]),
            Err(ProfileRegistryError::DuplicateProfileId { ref profile_id, .. }) if profile_id == "sample_v0"
        ));

        for bad_id in ["", " Spring", "SPRING", "1abc", "a-b", "_bad"] {
            let bad = StaticDescriptorModule {
                desc: ProfileModuleDescriptor {
                    profile_id: bad_id,
                    module_name: "mod-bad",
                    module_version: "0.1.0",
                    interface_version: PROFILE_INTERFACE_VERSION,
                    storage_schema_version: 1,
                },
            };
            assert!(
                matches!(
                    ProfileRegistry::new(&[&bad]),
                    Err(ProfileRegistryError::InvalidProfileId { .. })
                ),
                "bad_id={bad_id:?}"
            );
        }

        let bad_iface = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod-iface",
                module_version: "0.1.0",
                interface_version: PROFILE_INTERFACE_VERSION + 1,
                storage_schema_version: 1,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&bad_iface]),
            Err(ProfileRegistryError::IncompatibleInterfaceVersion { .. })
        ));

        let zero_schema = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod-schema",
                module_version: "0.1.0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 0,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&zero_schema]),
            Err(ProfileRegistryError::InvalidStorageSchemaVersion { found: 0, .. })
        ));
    }

    #[test]
    fn unknown_profile_error_names_requested_and_compiled_in_modules() {
        let registry = ProfileRegistry::builtin_spring_only();
        let mut spec = vaulta_spec();
        spec.extensions.profile = "unknown_profile_v0".parse().expect("valid grammar");

        let err = registry
            .resolve_spec(&spec)
            .expect_err("unknown profile must be refused");
        assert!(matches!(
            err,
            ProfileRegistryError::UnknownProfile {
                ref requested,
                ref available
            } if requested == "unknown_profile_v0" && available == "spring (spring v1)"
        ));
        let rendered = err.to_string();
        assert!(rendered.contains("unknown_profile_v0"), "{rendered}");
        assert!(rendered.contains("spring (spring v1)"), "{rendered}");
    }

    #[test]
    fn descriptor_rejects_unicode_c1_control_characters_matching_code_cache_binding() {
        let bad_c1_name = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod\u{0085}name",
                module_version: "0.1.0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&bad_c1_name]),
            Err(ProfileRegistryError::InvalidDescriptor { .. })
        ));

        let bad_c1_ver = StaticDescriptorModule {
            desc: ProfileModuleDescriptor {
                profile_id: "sample_v0",
                module_name: "mod-name",
                module_version: "0.1\u{0085}0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
        };
        assert!(matches!(
            ProfileRegistry::new(&[&bad_c1_ver]),
            Err(ProfileRegistryError::InvalidDescriptor { .. })
        ));
    }
}
