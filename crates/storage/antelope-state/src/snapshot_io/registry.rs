//! Startup-fixed snapshot section registry and profile-scoped module meta-key namespace.
//!
//! # Invariants
//! - **Fixed core order:** core's built-in `spring` sections are registered in exactly the
//!   order Spring v8 snapshots are written today ([`SPRING_CORE_SECTIONS`]). Export order comes
//!   strictly from this table followed by the active profile's module sections in registration
//!   order — never from hash-map iteration.
//! - **Core protection (fail closed at startup):** a module section can never reuse a core
//!   section name, collide with one after normalization (ASCII case folding), or target a core
//!   storage table (slot ids `0..=63`, the identity metadata table, or the retired tables).
//!   Core sections can be neither wrapped nor overridden: routing checks core names first.
//! - **Profile-scoped module sections:** a module section is read and written only while its
//!   profile is the active profile. A section registered by any *other* compiled-in module is
//!   refused on import (never preserved as an unknown section); genuinely unknown sections keep
//!   today's lossless `unk:` / `trail:` preservation.
//! - **Module meta keys:** module metadata lives strictly under `module/<profile_id>/`. Core
//!   prepends the prefix; a module only supplies a validated, declared relative suffix and can
//!   never name a full key, so every core metadata key ([`CORE_SNAPSHOT_META_KEYS`],
//!   [`CORE_SNAPSHOT_META_KEY_PREFIXES`], [`CORE_IDENTITY_META_KEYS`]) is unreachable.
//! - **Bounded module readers:** module section payloads are capped by the same
//!   `MAX_SIZE_OF_BYTE_ARRAYS` bound as core singleton and unknown sections, declared row counts
//!   are capped by payload capacity, and buffered module rows are charged against the import's
//!   `sort_memory_bytes` budget. Modules receive these limits and cannot raise them.
//! - **Module table rows:** module rows are keyed strictly by the `SlotMap::resolve`d module
//!   slot (`>= 64`) of a table the module declared. They are persisted in a core-private,
//!   slot-keyed namespace (`mtbl:<slot_id>:<key>`) behind [`ModuleTableWriter`] /
//!   [`ModuleTableReader`]; dedicated per-module physical tables can replace that layout behind
//!   the same boundary without changing any module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use hyperion_snapshot::MAX_SIZE_OF_BYTE_ARRAYS;
use thiserror::Error;

use crate::backend::{
    IDENTITY_META_KEY, IDENTITY_META_TABLE_NAME, RESERVED_WIRE_KV_LIMITS_META_KEY,
    RESERVED_WIRE_SLOT_TABLE_NAMES, SlotVisitor,
};
use crate::slot_map::{
    FIRST_MODULE_SLOT_ID, RETIRED_SLOT_IDS, ResolvedSlot, SLOT_MAP_META_KEY, SlotMap,
};
use crate::state::{META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY, META_SNAPSHOT_LOADING_KEY};
use crate::store::StateError;
use crate::tables::StorageSlot;

use super::legacy_tables;

/// Canonical Spring section names (the single source of truth for core section naming).
pub(super) mod names {
    pub(in crate::snapshot_io) const SEC_HEADER: &str = "eosio::chain::chain_snapshot_header";
    pub(in crate::snapshot_io) const SEC_BLOCK_STATE: &str = "eosio::chain::block_state";
    pub(in crate::snapshot_io) const SEC_ACCOUNT: &str = "eosio::chain::account_object";
    pub(in crate::snapshot_io) const SEC_ACCOUNT_META: &str =
        "eosio::chain::account_metadata_object";
    pub(in crate::snapshot_io) const SEC_ACCOUNT_RAM_CORR: &str =
        "eosio::chain::account_ram_correction_object";
    pub(in crate::snapshot_io) const SEC_GLOBAL_PROP: &str = "eosio::chain::global_property_object";
    pub(in crate::snapshot_io) const SEC_PROTOCOL_STATE: &str =
        "eosio::chain::protocol_state_object";
    pub(in crate::snapshot_io) const SEC_DYN_GLOBAL_PROP: &str =
        "eosio::chain::dynamic_global_property_object";
    pub(in crate::snapshot_io) const SEC_BLOCK_SUMMARY: &str = "eosio::chain::block_summary_object";
    pub(in crate::snapshot_io) const SEC_TRANSACTION: &str = "eosio::chain::transaction_object";
    pub(in crate::snapshot_io) const SEC_GEN_TRANSACTION: &str =
        "eosio::chain::generated_transaction_object";
    pub(in crate::snapshot_io) const SEC_TABLE_ID: &str = "eosio::chain::table_id_object";
    pub(in crate::snapshot_io) const SEC_CODE: &str = "eosio::chain::code_object";
    pub(in crate::snapshot_io) const SEC_KEY_VALUE: &str = "eosio::chain::key_value_object";
    pub(in crate::snapshot_io) const SEC_INDEX64: &str = "eosio::chain::index64_object";
    pub(in crate::snapshot_io) const SEC_INDEX128: &str = "eosio::chain::index128_object";
    pub(in crate::snapshot_io) const SEC_INDEX256: &str = "eosio::chain::index256_object";
    pub(in crate::snapshot_io) const SEC_INDEX_DOUBLE: &str = "eosio::chain::index_double_object";
    pub(in crate::snapshot_io) const SEC_INDEX_LONG_DOUBLE: &str =
        "eosio::chain::index_long_double_object";
    pub(in crate::snapshot_io) const SEC_PERMISSION: &str = "eosio::chain::permission_object";
    pub(in crate::snapshot_io) const SEC_PERMISSION_LINK: &str =
        "eosio::chain::permission_link_object";
    pub(in crate::snapshot_io) const SEC_RESOURCE_LIMITS: &str =
        "eosio::chain::resource_limits::resource_limits_object";
    pub(in crate::snapshot_io) const SEC_RESOURCE_USAGE: &str =
        "eosio::chain::resource_limits::resource_usage_object";
    pub(in crate::snapshot_io) const SEC_RESOURCE_LIMITS_STATE: &str =
        "eosio::chain::resource_limits::resource_limits_state_object";
    pub(in crate::snapshot_io) const SEC_RESOURCE_LIMITS_CONFIG: &str =
        "eosio::chain::resource_limits::resource_limits_config_object";

    // Core snapshot metadata keys inside `StorageSlot::SnapshotMeta`.
    // Spring permission ID 0 refers to the usage object created for the first real permission.
    pub(in crate::snapshot_io) const META_FIRST_PERMISSION: &[u8] = b"spring_first_permission:v1";
    pub(in crate::snapshot_io) const META_TRAIL_PREFIX: &[u8] = b"trail:";
    pub(in crate::snapshot_io) const META_UNKNOWN_PREFIX: &[u8] = b"unk:";
    pub(in crate::snapshot_io) const META_MODULE_TABLE_PREFIX: &[u8] = b"mtbl:";
    pub(in crate::snapshot_io) const META_MODULE_PREFIX: &[u8] = b"module/";
}

use names::*;

/// Name of the mandatory first snapshot section (`chain_snapshot_header`).
pub const SNAPSHOT_HEADER_SECTION: &str = SEC_HEADER;

/// Prefix of every profile-scoped module metadata key (`module/<profile_id>/<suffix>`).
pub const MODULE_META_KEY_PREFIX: &str = "module/";

/// Core-private prefix of persisted module table rows (`mtbl:<slot_id>:<key>`).
pub const MODULE_TABLE_ROW_META_PREFIX: &[u8] = META_MODULE_TABLE_PREFIX;

/// Exact core metadata keys stored in `StorageSlot::SnapshotMeta`.
///
/// None of them starts with [`MODULE_META_KEY_PREFIX`], so the module meta-key API (which
/// always prepends `module/<profile_id>/`) can never address them.
pub const CORE_SNAPSHOT_META_KEYS: &[&[u8]] = &[
    META_CHECKPOINT_KEY,
    META_CHECKPOINT_V2_KEY,
    META_SNAPSHOT_LOADING_KEY,
    META_FIRST_PERMISSION,
    RESERVED_WIRE_KV_LIMITS_META_KEY,
];

/// Core metadata key prefixes stored in `StorageSlot::SnapshotMeta` (`ckpt:*` checkpoints,
/// `trail:*` fork trailing extensions, `unk:*` preserved unknown sections, and `mtbl:*`
/// core-private module table rows).
pub const CORE_SNAPSHOT_META_KEY_PREFIXES: &[&[u8]] = &[
    b"ckpt:",
    META_TRAIL_PREFIX,
    META_UNKNOWN_PREFIX,
    META_MODULE_TABLE_PREFIX,
];

/// Identity metadata keys persisted in the dedicated identity metadata table (outside every
/// storage slot, therefore outside the module meta-key namespace by construction).
pub const CORE_IDENTITY_META_KEYS: &[&[u8]] = &[IDENTITY_META_KEY, SLOT_MAP_META_KEY];

/// Maximum byte length of a module snapshot section name (the snapshot reader's own bound).
pub const MAX_SNAPSHOT_SECTION_NAME_LEN: usize = 256;

/// Maximum number of module snapshot sections one profile may register.
pub const MAX_MODULE_SNAPSHOT_SECTIONS: usize = 64;

/// Maximum number of meta-key suffixes one profile may declare.
pub const MAX_MODULE_META_KEYS: usize = 64;

/// Maximum byte length of a module meta-key suffix.
pub const MAX_MODULE_META_KEY_SUFFIX_LEN: usize = 128;

/// Maximum byte length of one module table row key (before core's `mtbl:` framing).
pub const MAX_MODULE_ROW_KEY_LEN: usize = 512;

/// Maximum byte length of one module table row value or module meta value.
pub const MAX_MODULE_ROW_VALUE_LEN: usize = MAX_SIZE_OF_BYTE_ARRAYS;

/// Maximum byte length of a module section payload, on import and on export (identical to the
/// existing cap on core singleton and preserved unknown sections).
pub const MAX_MODULE_SECTION_PAYLOAD_BYTES: usize = MAX_SIZE_OF_BYTE_ARRAYS;

/// Fixed per-row accounting overhead charged against the sort memory budget for every buffered
/// module row (mirrors reversible-overlay accounting).
pub const MODULE_ROW_BUDGET_OVERHEAD_BYTES: usize = 32;

/// Identifies one core snapshot section handled by core's built-in readers and writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CoreSection {
    BlockState,
    Account,
    AccountMetadata,
    AccountRamCorrection,
    GlobalProperty,
    ProtocolState,
    DynamicGlobalProperty,
    BlockSummary,
    Transaction,
    GeneratedTransaction,
    TableId,
    Code,
    KeyValue,
    Index64,
    Index128,
    Index256,
    IndexDouble,
    IndexLongDouble,
    Permission,
    PermissionLink,
    ResourceLimits,
    ResourceUsage,
    ResourceLimitsState,
    ResourceLimitsConfig,
    LegacyContractTables,
}

/// One core snapshot section registered by core's built-in `spring` profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreSectionDescriptor {
    /// Exact snapshot section name.
    pub name: &'static str,
    /// Core storage tables populated by this section (many-to-many: one section may feed
    /// several tables and one table may be fed by several sections).
    pub targets: &'static [StorageSlot],
    /// `true` iff the section is written by v8 export (`false` for import-only Leap v6
    /// `contract_tables`).
    pub exported: bool,
    pub(crate) kind: CoreSection,
}

impl CoreSectionDescriptor {
    const fn new(
        name: &'static str,
        kind: CoreSection,
        targets: &'static [StorageSlot],
        exported: bool,
    ) -> Self {
        Self {
            name,
            targets,
            exported,
            kind,
        }
    }

    /// Primary core table written by this section.
    #[must_use]
    pub const fn primary_table(&self) -> StorageSlot {
        self.targets[0]
    }
}

use StorageSlot as S;

/// Core's built-in `spring` snapshot sections in exact Spring v8 export order, followed by the
/// import-only Leap v6 `contract_tables` section.
pub const SPRING_CORE_SECTIONS: &[CoreSectionDescriptor] = &[
    CoreSectionDescriptor::new(
        SEC_BLOCK_STATE,
        CoreSection::BlockState,
        &[S::BlockState, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(SEC_ACCOUNT, CoreSection::Account, &[S::Account], true),
    CoreSectionDescriptor::new(
        SEC_ACCOUNT_META,
        CoreSection::AccountMetadata,
        &[S::AccountMetadata],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_ACCOUNT_RAM_CORR,
        CoreSection::AccountRamCorrection,
        &[S::AccountRamCorrection],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_GLOBAL_PROP,
        CoreSection::GlobalProperty,
        &[S::GlobalProperty, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_PROTOCOL_STATE,
        CoreSection::ProtocolState,
        &[S::ProtocolState, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_DYN_GLOBAL_PROP,
        CoreSection::DynamicGlobalProperty,
        &[S::DynamicGlobalProperty, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_BLOCK_SUMMARY,
        CoreSection::BlockSummary,
        &[S::BlockSummary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_TRANSACTION,
        CoreSection::Transaction,
        &[S::Transaction, S::TransactionByExpiration],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_GEN_TRANSACTION,
        CoreSection::GeneratedTransaction,
        &[S::GeneratedTransaction, S::GeneratedTransactionBySenderId],
        true,
    ),
    CoreSectionDescriptor::new(SEC_TABLE_ID, CoreSection::TableId, &[S::TableId], true),
    CoreSectionDescriptor::new(SEC_CODE, CoreSection::Code, &[S::Code], true),
    CoreSectionDescriptor::new(SEC_KEY_VALUE, CoreSection::KeyValue, &[S::KeyValue], true),
    CoreSectionDescriptor::new(
        SEC_INDEX64,
        CoreSection::Index64,
        &[S::Index64, S::Index64BySecondary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_INDEX128,
        CoreSection::Index128,
        &[S::Index128, S::Index128BySecondary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_INDEX256,
        CoreSection::Index256,
        &[S::Index256, S::Index256BySecondary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_INDEX_DOUBLE,
        CoreSection::IndexDouble,
        &[S::IndexDouble, S::IndexDoubleBySecondary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_INDEX_LONG_DOUBLE,
        CoreSection::IndexLongDouble,
        &[S::IndexLongDouble, S::IndexLongDoubleBySecondary],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_PERMISSION,
        CoreSection::Permission,
        &[S::Permission, S::PermissionUsage, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_PERMISSION_LINK,
        CoreSection::PermissionLink,
        &[S::PermissionLink],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_RESOURCE_LIMITS,
        CoreSection::ResourceLimits,
        &[S::ResourceLimits],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_RESOURCE_USAGE,
        CoreSection::ResourceUsage,
        &[S::ResourceUsage],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_RESOURCE_LIMITS_STATE,
        CoreSection::ResourceLimitsState,
        &[S::ResourceLimitsState, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        SEC_RESOURCE_LIMITS_CONFIG,
        CoreSection::ResourceLimitsConfig,
        &[S::ResourceLimitsConfig, S::SnapshotMeta],
        true,
    ),
    CoreSectionDescriptor::new(
        legacy_tables::SECTION,
        CoreSection::LegacyContractTables,
        &[
            S::TableId,
            S::KeyValue,
            S::Index64,
            S::Index128,
            S::Index256,
            S::IndexDouble,
            S::IndexLongDouble,
            S::Index64BySecondary,
            S::Index128BySecondary,
            S::Index256BySecondary,
            S::IndexDoubleBySecondary,
            S::IndexLongDoubleBySecondary,
        ],
        false,
    ),
];

/// Errors returned while registering module snapshot sections or module meta keys.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SnapshotRegistryError {
    /// Profile identifier failed strict grammar validation (`^[a-z][a-z0-9_]*$`, `1..=64` bytes).
    #[error("invalid profile identifier '{profile_id}': {reason}")]
    InvalidProfileId {
        /// Offending profile identifier.
        profile_id: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Section name failed the strict grammar (printable ASCII without whitespace,
    /// `1..=256` bytes).
    #[error("invalid snapshot section name '{name}': {reason}")]
    InvalidSectionName {
        /// Offending section name.
        name: String,
        /// Validation failure reason.
        reason: &'static str,
    },
    /// Module section name equals a core section name, exactly or after normalization.
    #[error(
        "module snapshot section '{name}' collides with core snapshot section '{core}'; core sections cannot be overridden or wrapped"
    )]
    CoreSectionCollision {
        /// Offending module section name.
        name: String,
        /// Core section it collides with.
        core: &'static str,
    },
    /// Two sections of one profile normalize to the same name.
    #[error("duplicate module snapshot section '{name}'")]
    DuplicateSection {
        /// Duplicate section name.
        name: String,
    },
    /// Section declared no target table.
    #[error("module snapshot section '{section}' declares no target tables")]
    NoTargetTables {
        /// Section name.
        section: String,
    },
    /// Section targets a core, retired, or metadata storage table.
    #[error(
        "module snapshot section '{section}' targets core storage table '{table}'; module sections may only target tables declared by their own module (slot ids >= 64)"
    )]
    CoreTableTarget {
        /// Section name.
        section: String,
        /// Core table name.
        table: String,
    },
    /// Section targets a table the profile did not declare.
    #[error("module snapshot section '{section}' targets undeclared module table '{table}'")]
    UnknownTargetTable {
        /// Section name.
        section: String,
        /// Unknown table name.
        table: String,
    },
    /// Section lists the same target table twice.
    #[error("module snapshot section '{section}' lists target table '{table}' more than once")]
    DuplicateTargetTable {
        /// Section name.
        section: String,
        /// Duplicate table name.
        table: String,
    },
    /// Meta-key suffix failed validation.
    #[error("invalid module meta key suffix '{suffix}': {reason}")]
    InvalidMetaKeySuffix {
        /// Offending suffix (escaped).
        suffix: String,
        /// Validation failure reason.
        reason: &'static str,
    },
    /// Meta-key suffix declared twice.
    #[error("duplicate module meta key suffix '{suffix}'")]
    DuplicateMetaKey {
        /// Duplicate suffix.
        suffix: String,
    },
    /// Meta-key suffix was not declared by the active profile.
    #[error("module meta key suffix '{suffix}' was not declared by profile '{profile_id}'")]
    UndeclaredMetaKey {
        /// Requested suffix (escaped).
        suffix: String,
        /// Active profile.
        profile_id: String,
    },
    /// Two different compiled-in profiles declared snapshot sections with the same normalized name.
    #[error(
        "snapshot section '{name}' declared by profile '{profile_id}' collides with section already owned by profile '{existing_owner}'"
    )]
    CrossProfileSectionCollision {
        /// Colliding section name.
        name: String,
        /// Profile that attempted the duplicate claim.
        profile_id: String,
        /// First profile that claimed the section name.
        existing_owner: String,
    },
    /// Core's built-in `spring` profile owns no module sections or module meta keys.
    #[error("built-in profile 'spring' cannot register module snapshot sections or meta keys")]
    SpringModuleSchema,
    /// Too many sections or meta keys.
    #[error("profile declared {count} {what}, exceeding maximum {max}")]
    TooMany {
        /// What overflowed.
        what: &'static str,
        /// Declared count.
        count: usize,
        /// Hard maximum.
        max: usize,
    },
}

/// Error returned by a module section reader or writer.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ModuleSnapshotError(String);

impl ModuleSnapshotError {
    /// Creates a module section error carrying `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

/// Module section reader: decodes the bounded section payload into rows of the section's
/// declared module tables (and declared module meta keys) through `sink`.
pub type ModuleSectionReadFn =
    fn(&mut ModuleSectionInput<'_>, &mut ModuleTableWriter<'_>) -> Result<(), ModuleSnapshotError>;

/// Module section writer: encodes rows of the section's declared module tables into `out`.
pub type ModuleSectionWriteFn =
    fn(&ModuleTableReader<'_>, &mut ModuleSectionOutput) -> Result<(), ModuleSnapshotError>;

/// Static declaration of one module-owned snapshot section.
#[derive(Clone, Copy)]
pub struct ModuleSnapshotSection {
    /// Exact snapshot section name (printable ASCII without whitespace, `1..=256` bytes).
    pub name: &'static str,
    /// Names of the module tables (declared in the same profile's storage schema) this section
    /// reads and writes.
    pub tables: &'static [&'static str],
    /// Import reader.
    pub read: ModuleSectionReadFn,
    /// Export writer.
    pub write: ModuleSectionWriteFn,
}

impl fmt::Debug for ModuleSnapshotSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleSnapshotSection")
            .field("name", &self.name)
            .field("tables", &self.tables)
            .finish_non_exhaustive()
    }
}

/// Complete static snapshot schema of a compiled-in profile module.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProfileSnapshotSchema {
    /// Module sections in registration (and export) order.
    pub sections: &'static [ModuleSnapshotSection],
    /// Declared module meta-key suffixes (relative to `module/<profile_id>/`).
    pub meta_keys: &'static [&'static str],
}

impl ProfileSnapshotSchema {
    /// Snapshot schema of core's built-in `spring` profile (no module sections or meta keys).
    pub const SPRING: Self = Self {
        sections: &[],
        meta_keys: &[],
    };
}

/// Fully qualified, validated module meta key (`module/<profile_id>/<suffix>`).
///
/// Only [`SnapshotSectionRegistry::module_meta_key`] constructs it, so a module can never
/// hand core a full key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModuleMetaKey {
    profile_id: String,
    key: Vec<u8>,
}

impl ModuleMetaKey {
    /// Owning profile.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Full key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredModuleSection {
    pub(crate) decl: ModuleSnapshotSection,
    /// `(table_name, slot_id)` pairs resolved through [`SlotMap::resolve_by_name`] /
    /// [`SlotMap::resolve`].
    pub(crate) tables: Vec<(&'static str, u8)>,
}

impl RegisteredModuleSection {
    fn slot_for(&self, table: &str) -> Option<u8> {
        self.tables
            .iter()
            .find(|(name, _)| *name == table)
            .map(|(_, slot)| *slot)
    }
}

/// Dispatch decision for one snapshot section name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SectionRoute<'a> {
    Core(CoreSection),
    Module(usize),
    Foreign(&'a str),
    Unknown,
}

/// Immutable startup snapshot section registry of one active profile.
pub struct SnapshotSectionRegistry {
    profile_id: String,
    slot_map: SlotMap,
    module_sections: Vec<RegisteredModuleSection>,
    meta_keys: BTreeSet<&'static str>,
    foreign_sections: BTreeMap<&'static str, String>,
}

impl fmt::Debug for SnapshotSectionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotSectionRegistry")
            .field("profile_id", &self.profile_id)
            .field(
                "module_sections",
                &self
                    .module_sections
                    .iter()
                    .map(|s| s.decl.name)
                    .collect::<Vec<_>>(),
            )
            .field("meta_keys", &self.meta_keys)
            .field("foreign_sections", &self.foreign_sections)
            .finish_non_exhaustive()
    }
}

const SPRING_PROFILE: &str = antelope_primitives::SPRING_PROFILE_ID;

impl SnapshotSectionRegistry {
    /// Shared registry of core's built-in `spring` profile with no knowledge of any module
    /// (stock binaries).
    #[must_use]
    pub fn spring() -> Arc<Self> {
        static SPRING: OnceLock<Arc<SnapshotSectionRegistry>> = OnceLock::new();
        Arc::clone(SPRING.get_or_init(|| {
            Arc::new(Self {
                profile_id: SPRING_PROFILE.to_owned(),
                slot_map: SlotMap::spring(),
                module_sections: Vec::new(),
                meta_keys: BTreeSet::new(),
                foreign_sections: BTreeMap::new(),
            })
        }))
    }

    /// Validates one module's snapshot schema against its startup [`SlotMap`] (fail closed on
    /// any core collision, core table target, undeclared table, or invalid meta key).
    pub fn validate_schema(
        profile_id: &str,
        slot_map: &SlotMap,
        schema: &ProfileSnapshotSchema,
    ) -> Result<(), SnapshotRegistryError> {
        Self::build_module_parts(profile_id, slot_map, schema).map(|_| ())
    }

    /// Builds the registry of the active `profile_id`.
    ///
    /// `compiled_in` lists the snapshot schema of every compiled-in profile (including the
    /// active one) in registration order; sections owned by any other profile are recorded so
    /// that importing them under `profile_id` is refused instead of preserved as unknown.
    pub fn for_profile(
        profile_id: &str,
        slot_map: &SlotMap,
        schema: &ProfileSnapshotSchema,
        compiled_in: &[(&str, ProfileSnapshotSchema)],
    ) -> Result<Self, SnapshotRegistryError> {
        let (module_sections, meta_keys) = Self::build_module_parts(profile_id, slot_map, schema)?;
        let active_normalized: BTreeSet<String> = module_sections
            .iter()
            .map(|s| normalize_section_name(s.decl.name))
            .collect();
        let mut foreign_sections = BTreeMap::new();
        let mut foreign_normalized: BTreeMap<String, String> = BTreeMap::new();
        for (owner, other) in compiled_in {
            antelope_primitives::validate_profile_id(owner).map_err(|e| {
                SnapshotRegistryError::InvalidProfileId {
                    profile_id: (*owner).to_owned(),
                    reason: e.to_string(),
                }
            })?;
            if *owner == profile_id {
                continue;
            }
            for section in other.sections {
                let normalized = normalize_section_name(section.name);
                if let Some(core) = core_name_collision(&normalized) {
                    return Err(SnapshotRegistryError::CoreSectionCollision {
                        name: section.name.to_owned(),
                        core,
                    });
                }
                validate_section_name(section.name)?;
                if active_normalized.contains(&normalized) {
                    return Err(SnapshotRegistryError::CrossProfileSectionCollision {
                        name: section.name.to_owned(),
                        profile_id: (*owner).to_owned(),
                        existing_owner: profile_id.to_owned(),
                    });
                }
                if let Some(prev_owner) = foreign_normalized.get(&normalized)
                    && prev_owner != owner
                {
                    return Err(SnapshotRegistryError::CrossProfileSectionCollision {
                        name: section.name.to_owned(),
                        profile_id: (*owner).to_owned(),
                        existing_owner: prev_owner.clone(),
                    });
                }
                foreign_normalized.insert(normalized, (*owner).to_owned());
                foreign_sections
                    .entry(section.name)
                    .or_insert_with(|| (*owner).to_owned());
            }
        }
        Ok(Self {
            profile_id: profile_id.to_owned(),
            slot_map: slot_map.clone(),
            module_sections,
            meta_keys,
            foreign_sections,
        })
    }

    fn build_module_parts(
        profile_id: &str,
        slot_map: &SlotMap,
        schema: &ProfileSnapshotSchema,
    ) -> Result<(Vec<RegisteredModuleSection>, BTreeSet<&'static str>), SnapshotRegistryError> {
        antelope_primitives::validate_profile_id(profile_id).map_err(|e| {
            SnapshotRegistryError::InvalidProfileId {
                profile_id: profile_id.to_owned(),
                reason: e.to_string(),
            }
        })?;
        if profile_id == SPRING_PROFILE
            && (!schema.sections.is_empty() || !schema.meta_keys.is_empty())
        {
            return Err(SnapshotRegistryError::SpringModuleSchema);
        }
        if schema.sections.len() > MAX_MODULE_SNAPSHOT_SECTIONS {
            return Err(SnapshotRegistryError::TooMany {
                what: "module snapshot sections",
                count: schema.sections.len(),
                max: MAX_MODULE_SNAPSHOT_SECTIONS,
            });
        }
        if schema.meta_keys.len() > MAX_MODULE_META_KEYS {
            return Err(SnapshotRegistryError::TooMany {
                what: "module meta keys",
                count: schema.meta_keys.len(),
                max: MAX_MODULE_META_KEYS,
            });
        }

        let mut seen = BTreeSet::new();
        let mut module_sections = Vec::with_capacity(schema.sections.len());
        for section in schema.sections {
            // Check normalized core collision before strict character validation so
            // trim/case variants of core section names always fail with `CoreSectionCollision`.
            let normalized = normalize_section_name(section.name);
            if let Some(core) = core_name_collision(&normalized) {
                return Err(SnapshotRegistryError::CoreSectionCollision {
                    name: section.name.to_owned(),
                    core,
                });
            }
            validate_section_name(section.name)?;
            if !seen.insert(normalized) {
                return Err(SnapshotRegistryError::DuplicateSection {
                    name: section.name.to_owned(),
                });
            }
            if section.tables.is_empty() {
                return Err(SnapshotRegistryError::NoTargetTables {
                    section: section.name.to_owned(),
                });
            }
            let mut tables: Vec<(&'static str, u8)> = Vec::with_capacity(section.tables.len());
            for &table in section.tables {
                let slot_id = resolve_module_target(slot_map, section.name, table)?;
                if tables.iter().any(|(name, _)| *name == table) {
                    return Err(SnapshotRegistryError::DuplicateTargetTable {
                        section: section.name.to_owned(),
                        table: table.to_owned(),
                    });
                }
                tables.push((table, slot_id));
            }
            module_sections.push(RegisteredModuleSection {
                decl: *section,
                tables,
            });
        }

        let mut meta_keys = BTreeSet::new();
        for &suffix in schema.meta_keys {
            validate_meta_key_suffix(suffix)?;
            if !meta_keys.insert(suffix) {
                return Err(SnapshotRegistryError::DuplicateMetaKey {
                    suffix: suffix.to_owned(),
                });
            }
        }
        Ok((module_sections, meta_keys))
    }

    /// Active profile identifier.
    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Startup [`SlotMap`] this registry resolved module tables against.
    #[must_use]
    pub fn slot_map(&self) -> &SlotMap {
        &self.slot_map
    }

    /// Core sections in fixed Spring order.
    #[must_use]
    pub fn core_sections(&self) -> &'static [CoreSectionDescriptor] {
        SPRING_CORE_SECTIONS
    }

    /// Active profile's module section names in registration (and export) order.
    pub fn module_section_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.module_sections.iter().map(|s| s.decl.name)
    }

    /// Complete fixed v8 export order: header, exported core sections, then the active
    /// profile's module sections (preserved unknown sections follow at export time).
    #[must_use]
    pub fn export_section_order(&self) -> Vec<&'static str> {
        std::iter::once(SEC_HEADER)
            .chain(
                SPRING_CORE_SECTIONS
                    .iter()
                    .filter(|d| d.exported)
                    .map(|d| d.name),
            )
            .chain(self.module_section_names())
            .collect()
    }

    /// Owning profile of a section registered by another compiled-in module, if any.
    #[must_use]
    pub fn foreign_section_owner(&self, name: &str) -> Option<&str> {
        self.foreign_sections.get(name).map(String::as_str)
    }

    /// Declared module meta-key suffixes of the active profile.
    pub fn declared_meta_keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.meta_keys.iter().copied()
    }

    /// Builds the fully qualified module meta key `module/<profile_id>/<suffix>` for a
    /// validated suffix declared by the active profile.
    pub fn module_meta_key(&self, suffix: &str) -> Result<ModuleMetaKey, SnapshotRegistryError> {
        validate_meta_key_suffix(suffix)?;
        if !self.meta_keys.contains(suffix) {
            return Err(SnapshotRegistryError::UndeclaredMetaKey {
                suffix: suffix.escape_debug().to_string(),
                profile_id: self.profile_id.clone(),
            });
        }
        Ok(ModuleMetaKey {
            profile_id: self.profile_id.clone(),
            key: module_meta_key_bytes(&self.profile_id, suffix),
        })
    }

    pub(crate) fn route<'a>(&'a self, name: &str) -> SectionRoute<'a> {
        if let Some(core) = SPRING_CORE_SECTIONS.iter().find(|d| d.name == name) {
            return SectionRoute::Core(core.kind);
        }
        if let Some(idx) = self
            .module_sections
            .iter()
            .position(|s| s.decl.name == name)
        {
            return SectionRoute::Module(idx);
        }
        if let Some(owner) = self.foreign_sections.get(name) {
            return SectionRoute::Foreign(owner.as_str());
        }
        SectionRoute::Unknown
    }

    pub(crate) fn module_section(&self, idx: usize) -> &RegisteredModuleSection {
        &self.module_sections[idx]
    }

    pub(crate) fn module_section_count(&self) -> usize {
        self.module_sections.len()
    }

    /// `true` iff `slot_id` is a module table targeted by any of the active profile's sections
    /// or declared in its slot map.
    pub(crate) fn owns_module_slot(&self, slot_id: u8) -> bool {
        matches!(self.slot_map.resolve(slot_id), Ok(ResolvedSlot::Module(_)))
    }

    pub(crate) fn meta_key_prefix(&self) -> Vec<u8> {
        module_meta_key_bytes(&self.profile_id, "")
    }

    pub(crate) fn meta_keys(&self) -> &BTreeSet<&'static str> {
        &self.meta_keys
    }
}

fn module_meta_key_bytes(profile_id: &str, suffix: &str) -> Vec<u8> {
    let mut key =
        Vec::with_capacity(MODULE_META_KEY_PREFIX.len() + profile_id.len() + 1 + suffix.len());
    key.extend_from_slice(MODULE_META_KEY_PREFIX.as_bytes());
    key.extend_from_slice(profile_id.as_bytes());
    key.push(b'/');
    key.extend_from_slice(suffix.as_bytes());
    key
}

pub(crate) fn module_row_key(slot_id: u8, key: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(META_MODULE_TABLE_PREFIX.len() + 2 + key.len());
    full.extend_from_slice(META_MODULE_TABLE_PREFIX);
    full.push(slot_id);
    full.push(b':');
    full.extend_from_slice(key);
    full
}

pub(crate) fn module_row_prefix(slot_id: u8) -> Vec<u8> {
    module_row_key(slot_id, &[])
}

/// Parses a core-private `mtbl:<slot_id>:<key>` key stored in `StorageSlot::SnapshotMeta`.
///
/// Returns:
/// - `Ok(None)` when `raw` does not start with [`MODULE_TABLE_ROW_META_PREFIX`],
/// - `Ok(Some((slot_id, row_key)))` for a valid key (`mtbl:` + 1-byte `slot_id` + `:` + non-empty `row_key`),
/// - `Err(StateError::InvalidOperation(_))` when `raw` starts with [`MODULE_TABLE_ROW_META_PREFIX`]
///   but is malformed (only core writes `mtbl:` keys, so malformed entries fail closed).
pub(crate) fn parse_module_row_key(raw: &[u8]) -> Result<Option<(u8, &[u8])>, StateError> {
    let Some(rest) = raw.strip_prefix(MODULE_TABLE_ROW_META_PREFIX) else {
        return Ok(None);
    };
    if rest.len() < 3 || rest[1] != b':' {
        return Err(StateError::InvalidOperation(format!(
            "malformed module table row key in SnapshotMeta ({} bytes after 'mtbl:')",
            rest.len()
        )));
    }
    Ok(Some((rest[0], &rest[2..])))
}

/// Normalized comparison form of a section name (ASCII case folding after trimming).
#[must_use]
pub fn normalize_section_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn core_name_collision(normalized: &str) -> Option<&'static str> {
    std::iter::once(SEC_HEADER)
        .chain(SPRING_CORE_SECTIONS.iter().map(|d| d.name))
        .find(|core| normalize_section_name(core) == normalized)
}

fn validate_section_name(name: &str) -> Result<(), SnapshotRegistryError> {
    let err = |reason| {
        Err(SnapshotRegistryError::InvalidSectionName {
            name: name.escape_debug().to_string(),
            reason,
        })
    };
    if name.is_empty() {
        return err("must not be empty");
    }
    if name.len() > MAX_SNAPSHOT_SECTION_NAME_LEN {
        return err("exceeds 256 bytes");
    }
    if !name.bytes().all(|b| b.is_ascii_graphic()) {
        return err("must be printable ASCII without whitespace, control, or NUL characters");
    }
    Ok(())
}

fn resolve_module_target(
    slot_map: &SlotMap,
    section: &str,
    table: &str,
) -> Result<u8, SnapshotRegistryError> {
    let core_target = || SnapshotRegistryError::CoreTableTarget {
        section: section.to_owned(),
        table: table.to_owned(),
    };
    let normalized = normalize_section_name(table);
    if normalized == IDENTITY_META_TABLE_NAME
        || RESERVED_WIRE_SLOT_TABLE_NAMES
            .iter()
            .any(|name| *name == normalized)
        || StorageSlot::ALL
            .iter()
            .any(|slot| slot.table_name() == normalized)
    {
        return Err(core_target());
    }
    match slot_map.resolve_by_name(table) {
        Some(ResolvedSlot::Core(_)) => Err(core_target()),
        Some(ResolvedSlot::Module(entry)) => {
            // Single resolution path: the assigned id must be >= 64 and round-trip through `resolve`.
            let slot_id = entry.slot_id;
            if slot_id < FIRST_MODULE_SLOT_ID {
                return Err(core_target());
            }
            match slot_map.resolve(slot_id) {
                Ok(ResolvedSlot::Module(resolved)) if resolved.table_name == table => {
                    debug_assert!(!RETIRED_SLOT_IDS.contains(&slot_id));
                    Ok(slot_id)
                }
                _ => Err(core_target()),
            }
        }
        None => Err(SnapshotRegistryError::UnknownTargetTable {
            section: section.to_owned(),
            table: table.to_owned(),
        }),
    }
}

/// Validates a module meta-key suffix: `1..=128` bytes of `[a-z0-9_.:-]`, starting with
/// `[a-z0-9]`, without `..`. Path separators, NUL, control, whitespace, and upper-case
/// characters are refused.
pub fn validate_meta_key_suffix(suffix: &str) -> Result<(), SnapshotRegistryError> {
    let err = |reason| {
        Err(SnapshotRegistryError::InvalidMetaKeySuffix {
            suffix: suffix.escape_debug().to_string(),
            reason,
        })
    };
    let bytes = suffix.as_bytes();
    if bytes.is_empty() {
        return err("must not be empty");
    }
    if bytes.len() > MAX_MODULE_META_KEY_SUFFIX_LEN {
        return err("exceeds 128 bytes");
    }
    if !bytes.iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
    }) {
        return err(
            "may contain only [a-z0-9_.:-] (no path separators, NUL, control, whitespace, or upper-case characters)",
        );
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return err("must start with [a-z0-9]");
    }
    if suffix.contains("..") {
        return err("must not contain '..'");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Module section I/O
// ---------------------------------------------------------------------------------------------

/// Bounded, read-only view of one module section's payload passed to a module reader.
pub struct ModuleSectionInput<'a> {
    declared_rows: u64,
    data: &'a [u8],
    pos: usize,
}

impl<'a> ModuleSectionInput<'a> {
    pub(crate) fn new(declared_rows: u64, data: &'a [u8]) -> Self {
        Self {
            declared_rows,
            data,
            pos: 0,
        }
    }

    /// Row count declared in the section header (already capped by payload capacity).
    #[must_use]
    pub const fn declared_rows(&self) -> u64 {
        self.declared_rows
    }

    /// Unread payload bytes.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// `true` iff the payload is fully consumed (core requires this after the reader returns).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos == self.data.len()
    }

    /// Reads exactly `len` bytes.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ModuleSnapshotError> {
        if len > self.remaining() {
            return Err(ModuleSnapshotError::new(format!(
                "section underflow: need {len} bytes, {} remaining",
                self.remaining()
            )));
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    /// Reads one byte.
    pub fn read_u8(&mut self) -> Result<u8, ModuleSnapshotError> {
        Ok(self.read_bytes(1)?[0])
    }

    /// Reads a little-endian `u32`.
    pub fn read_u32_le(&mut self) -> Result<u32, ModuleSnapshotError> {
        Ok(u32::from_le_bytes(
            self.read_bytes(4)?.try_into().expect("4 bytes"),
        ))
    }

    /// Reads a little-endian `u64`.
    pub fn read_u64_le(&mut self) -> Result<u64, ModuleSnapshotError> {
        Ok(u64::from_le_bytes(
            self.read_bytes(8)?.try_into().expect("8 bytes"),
        ))
    }

    /// Reads an FC `varuint32`.
    pub fn read_varuint32(&mut self) -> Result<u32, ModuleSnapshotError> {
        let mut value: u64 = 0;
        for shift in (0..35).step_by(7) {
            let byte = self.read_u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return u32::try_from(value)
                    .map_err(|_| ModuleSnapshotError::new("varuint32 overflows u32"));
            }
        }
        Err(ModuleSnapshotError::new("varuint32 exceeds 5 bytes"))
    }

    /// Reads a `varuint32`-length-prefixed byte string (bounded by the remaining payload).
    pub fn read_len_prefixed(&mut self) -> Result<&'a [u8], ModuleSnapshotError> {
        let len = self.read_varuint32()? as usize;
        self.read_bytes(len)
    }
}

/// Write-only sink passed to a module section reader. Accepts rows only for the section's
/// declared module tables and values only for the profile's declared meta keys.
pub struct ModuleTableWriter<'a> {
    section: &'a RegisteredModuleSection,
    profile_id: &'a str,
    meta_keys: &'a BTreeSet<&'static str>,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    budget_bytes: usize,
    used_bytes: usize,
}

impl<'a> ModuleTableWriter<'a> {
    pub(crate) fn new(
        registry: &'a SnapshotSectionRegistry,
        section: &'a RegisteredModuleSection,
        budget_bytes: usize,
    ) -> Self {
        Self {
            section,
            profile_id: registry.profile_id(),
            meta_keys: registry.meta_keys(),
            rows: BTreeMap::new(),
            budget_bytes,
            used_bytes: 0,
        }
    }

    fn insert(&mut self, full_key: Vec<u8>, value: &[u8]) -> Result<(), ModuleSnapshotError> {
        let charge = full_key
            .len()
            .saturating_add(value.len())
            .saturating_add(MODULE_ROW_BUDGET_OVERHEAD_BYTES);
        let used = self.used_bytes.saturating_add(charge);
        if used > self.budget_bytes {
            return Err(ModuleSnapshotError::new(format!(
                "buffered module rows exceed the snapshot sort memory budget ({} bytes)",
                self.budget_bytes
            )));
        }
        if self.rows.contains_key(&full_key) {
            return Err(ModuleSnapshotError::new(
                "duplicate module row or meta key in section",
            ));
        }
        self.used_bytes = used;
        self.rows.insert(full_key, value.to_vec());
        Ok(())
    }

    /// Stores `(key, value)` into declared module table `table`.
    pub fn put(
        &mut self,
        table: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), ModuleSnapshotError> {
        let Some(slot_id) = self.section.slot_for(table) else {
            return Err(ModuleSnapshotError::new(format!(
                "table '{table}' is not a declared target of section '{}'",
                self.section.decl.name
            )));
        };
        if key.is_empty() || key.len() > MAX_MODULE_ROW_KEY_LEN {
            return Err(ModuleSnapshotError::new(format!(
                "module row key length {} outside 1..={MAX_MODULE_ROW_KEY_LEN}",
                key.len()
            )));
        }
        if value.len() > MAX_MODULE_ROW_VALUE_LEN {
            return Err(ModuleSnapshotError::new(format!(
                "module row value length {} exceeds {MAX_MODULE_ROW_VALUE_LEN}",
                value.len()
            )));
        }
        self.insert(module_row_key(slot_id, key), value)
    }

    /// Stores `value` under the declared meta-key `suffix` (core prepends
    /// `module/<profile_id>/`).
    pub fn put_meta(&mut self, suffix: &str, value: &[u8]) -> Result<(), ModuleSnapshotError> {
        validate_meta_key_suffix(suffix).map_err(|e| ModuleSnapshotError::new(e.to_string()))?;
        if !self.meta_keys.contains(suffix) {
            return Err(ModuleSnapshotError::new(format!(
                "meta key suffix '{suffix}' was not declared by profile '{}'",
                self.profile_id
            )));
        }
        if value.len() > MAX_MODULE_ROW_VALUE_LEN {
            return Err(ModuleSnapshotError::new("module meta value too large"));
        }
        self.insert(module_meta_key_bytes(self.profile_id, suffix), value)
    }

    /// Number of rows (and meta values) buffered so far.
    #[must_use]
    pub fn rows_buffered(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn into_rows(self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.rows
    }
}

/// Core-implemented read access used by [`ModuleTableReader`].
pub(crate) trait ModuleRowSource {
    fn for_each_prefixed(&self, prefix: &[u8], f: SlotVisitor<'_>) -> Result<(), StateError>;

    fn get_meta(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;
}

/// Read-only view passed to a module section writer: rows of the section's declared module
/// tables and values of the profile's declared meta keys.
pub struct ModuleTableReader<'a> {
    section: &'a RegisteredModuleSection,
    profile_id: &'a str,
    meta_keys: &'a BTreeSet<&'static str>,
    source: &'a dyn ModuleRowSource,
}

impl<'a> ModuleTableReader<'a> {
    pub(crate) fn new(
        registry: &'a SnapshotSectionRegistry,
        section: &'a RegisteredModuleSection,
        source: &'a dyn ModuleRowSource,
    ) -> Self {
        Self {
            section,
            profile_id: registry.profile_id(),
            meta_keys: registry.meta_keys(),
            source,
        }
    }

    /// Visits every `(key, value)` of declared module table `table` in ascending key order.
    pub fn for_each<F>(&self, table: &str, mut f: F) -> Result<(), ModuleSnapshotError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<(), ModuleSnapshotError>,
    {
        let Some(slot_id) = self.section.slot_for(table) else {
            return Err(ModuleSnapshotError::new(format!(
                "table '{table}' is not a declared target of section '{}'",
                self.section.decl.name
            )));
        };
        let prefix = module_row_prefix(slot_id);
        let mut module_err: Option<ModuleSnapshotError> = None;
        let res = self.source.for_each_prefixed(&prefix, &mut |k, v| {
            f(&k[prefix.len()..], v).map_err(|e| {
                let msg = e.to_string();
                module_err = Some(e);
                StateError::Snapshot(msg)
            })
        });
        if let Some(e) = module_err {
            return Err(e);
        }
        res.map_err(|e| ModuleSnapshotError::new(format!("storage error: {e}")))
    }

    /// Reads the value stored under the declared meta-key `suffix`.
    pub fn get_meta(&self, suffix: &str) -> Result<Option<Vec<u8>>, ModuleSnapshotError> {
        validate_meta_key_suffix(suffix).map_err(|e| ModuleSnapshotError::new(e.to_string()))?;
        if !self.meta_keys.contains(suffix) {
            return Err(ModuleSnapshotError::new(format!(
                "meta key suffix '{suffix}' was not declared by profile '{}'",
                self.profile_id
            )));
        }
        self.source
            .get_meta(&module_meta_key_bytes(self.profile_id, suffix))
            .map_err(|e| ModuleSnapshotError::new(format!("storage error: {e}")))
    }
}

/// Bounded output buffer of a module section writer.
#[derive(Debug, Default)]
pub struct ModuleSectionOutput {
    payload: Vec<u8>,
    rows: u64,
}

impl ModuleSectionOutput {
    /// Appends one encoded row.
    pub fn push_row(&mut self, row: &[u8]) -> Result<(), ModuleSnapshotError> {
        if self.payload.len().saturating_add(row.len()) > MAX_MODULE_SECTION_PAYLOAD_BYTES {
            return Err(ModuleSnapshotError::new(format!(
                "module section payload exceeds {MAX_MODULE_SECTION_PAYLOAD_BYTES} bytes"
            )));
        }
        if row.is_empty() {
            return Err(ModuleSnapshotError::new(
                "module section rows must not be empty",
            ));
        }
        self.payload.extend_from_slice(row);
        self.rows += 1;
        Ok(())
    }

    /// Rows written so far.
    #[must_use]
    pub const fn rows(&self) -> u64 {
        self.rows
    }

    pub(crate) fn into_parts(self) -> (u64, Vec<u8>) {
        (self.rows, self.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_core_section_order_is_exact_spring_v8_order() {
        let reg = SnapshotSectionRegistry::spring();
        let order = reg.export_section_order();
        assert_eq!(order.len(), 25);
        assert_eq!(order[0], SEC_HEADER);
        assert_eq!(order[1], SEC_BLOCK_STATE);
        assert_eq!(order[24], SEC_RESOURCE_LIMITS_CONFIG);
        assert!(!order.contains(&legacy_tables::SECTION));
    }

    #[test]
    fn core_meta_keys_are_disjoint_from_module_namespace() {
        for key in CORE_SNAPSHOT_META_KEYS
            .iter()
            .chain(CORE_SNAPSHOT_META_KEY_PREFIXES)
            .chain(CORE_IDENTITY_META_KEYS)
        {
            assert!(!key.starts_with(MODULE_META_KEY_PREFIX.as_bytes()));
        }
    }

    #[test]
    fn meta_key_suffix_grammar() {
        for ok in ["tag", "a.b-c_d:1", "0x"] {
            validate_meta_key_suffix(ok).unwrap();
        }
        for bad in [
            "", "a/b", "../x", "a..b", ".x", "A", "a b", "a\0", "a\n", "-x", "\u{e9}",
        ] {
            assert!(validate_meta_key_suffix(bad).is_err(), "{bad:?}");
        }
    }
}
