//! Immutable startup SHiP table registry ([`ShipTableRegistry`]).
//!
//! # Invariants
//! - Core owns Spring's 19 SHiP tables, their exact order, names, and row encodings
//!   ([`ShipTableRegistry::core_tables`]). They are filled once by core and can never be renamed,
//!   re-encoded, reordered, or removed by a profile module. Built-in `"spring"` registers zero
//!   module tables, so its SHiP output is byte-identical with or without other profile modules
//!   compiled in.
//! - Profile module SHiP tables ([`ModuleShipTable`]) are appended strictly AFTER the 19 core
//!   tables, and only into the registry of the profile that declared them.
//! - Module tables are keyed by storage slot and resolved strictly through
//!   [`SlotMap::resolve`]: a declaration naming a core slot, a permanently retired slot, an
//!   unmapped reserved core slot, or an unassigned module slot fails closed at startup, as does
//!   any name collision with a core SHiP table or another module table.
//! - A module row encoder is a plain `fn` pointer (no captured state): raw row bytes in, encoded
//!   SHiP row bytes out. Core bounds its output by [`MAX_SHIP_ROW_BYTES`]. An encoder error or an
//!   over-bound output fails the whole block delta build with the same
//!   [`ChainError::ValidationFailed`] a corrupt core row produces; rows are never skipped.
//! - A state delta for a slot without a registered SHiP disposition (no module encoder, or a slot
//!   that does not resolve) is an explicit error, never a silently skipped row.
//! - Full-state and genesis SHiP streaming ([`ShipTableRegistry::write_full_state_deltas`],
//!   [`ShipTableRegistry::write_genesis_deltas`]) verify `self.slot_map() == state.slot_map()` and
//!   fail closed when module SHiP tables are registered (`!self.is_core_only()`) until physical
//!   module-table full-state streaming lands, so module tables are never silently omitted.

use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use antelope_primitives::Checksum256;
use antelope_state::{
    ChainState, FIRST_MODULE_SLOT_ID, FinalizedBackend, MAX_MODULE_SLOTS, OrderedModuleSlotDiff,
    OrderedTableDiff, ResolvedSlot, SlotMap, SlotResolveError, StorageSlot,
};
use thiserror::Error;

use crate::controller::ChainError;
use crate::ship::{
    CoreShipTable, SPRING_SHIP_CORE_TABLE_COUNT, SPRING_SHIP_CORE_TABLES, ShipBlockDeltas,
    ShipFullStateSummary, ShipRowDiff, ShipTableDelta, build_core_ship_table_deltas,
    build_ordered_ship_rows, core_ship_table_for, core_ship_table_position,
    include_delta_for_table, write_ship_state_deltas,
};

/// Hard upper bound on the encoded byte length of one module SHiP row (`1 MiB`).
///
/// Enforced by core on every module encoder output before the row enters a SHiP delta batch.
pub const MAX_SHIP_ROW_BYTES: usize = 1024 * 1024;

/// Maximum UTF-8 byte length of a module SHiP table, ABI struct, or ABI field name.
pub const MAX_SHIP_IDENTIFIER_LEN: usize = 64;

/// Maximum number of SHiP tables one profile may register (one per module storage slot).
pub const MAX_MODULE_SHIP_TABLES: usize = MAX_MODULE_SLOTS;

/// Maximum number of fields in one module SHiP row ABI struct.
pub const MAX_SHIP_ABI_FIELDS: usize = 64;

/// Pure module SHiP row encoder: `(primary key bytes, raw stored row bytes)` to encoded SHiP row
/// bytes (including any leading `struct_version` tag).
///
/// A plain `fn` pointer, so it cannot capture state; it receives only the row being encoded and
/// has no access to chain state. Core rejects outputs larger than [`MAX_SHIP_ROW_BYTES`].
pub type ModuleShipRowEncoder = fn(&[u8], &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError>;

/// Error returned by a [`ModuleShipRowEncoder`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{reason}")]
pub struct ModuleShipEncodeError {
    reason: String,
}

impl ModuleShipEncodeError {
    /// Creates an encoder error carrying `reason`.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// Human-readable failure reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// One field of a module SHiP row ABI struct (`{ "name": .., "type": .. }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShipAbiField {
    /// Field name (`^[a-z][a-z0-9_]*$`, `1..=64` bytes).
    pub name: &'static str,
    /// ABI type: a built-in ABI type, a core SHiP ABI type, or this table's row struct, with an
    /// optional `[]`, `?`, or `$` suffix.
    pub ty: &'static str,
}

impl ShipAbiField {
    /// Declares one ABI field.
    #[must_use]
    pub const fn new(name: &'static str, ty: &'static str) -> Self {
        Self { name, ty }
    }
}

/// Module SHiP row ABI struct appended to the served SHiP ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShipAbiStruct {
    /// Struct name (`^[a-z][a-z0-9_]*$`, `1..=64` bytes), e.g. `<table>_v0`.
    pub name: &'static str,
    /// Ordered struct fields.
    pub fields: &'static [ShipAbiField],
}

/// Static declaration of one profile module SHiP table.
///
/// Served as ABI struct [`Self::row_struct`], ABI variant [`Self::name`] (`[row_struct]`), and
/// ABI table [`Self::name`] (`key_names` = [`Self::key_names`]), appended after the core ABI.
#[derive(Clone, Copy)]
pub struct ModuleShipTable {
    /// SHiP `table_delta` name (`^[a-z][a-z0-9_]*$`, `1..=64` bytes); never a core SHiP name.
    pub name: &'static str,
    /// Registry-assigned module storage slot (`>= 64`) whose rows this table encodes; resolved
    /// strictly through [`SlotMap::resolve`].
    pub slot_id: u8,
    /// Declared module storage table name expected at [`Self::slot_id`] (cross-checked against
    /// the resolved slot so a declaration can never silently bind to another table).
    pub storage_table: &'static str,
    /// Row ABI struct.
    pub row_struct: ShipAbiStruct,
    /// ABI table key field names (each must be a field of [`Self::row_struct`]).
    pub key_names: &'static [&'static str],
    /// Pure, bounded row encoder.
    pub encoder: ModuleShipRowEncoder,
}

impl ModuleShipTable {
    fn identity(
        &self,
    ) -> (
        &'static str,
        u8,
        &'static str,
        ShipAbiStruct,
        &'static [&'static str],
    ) {
        (
            self.name,
            self.slot_id,
            self.storage_table,
            self.row_struct,
            self.key_names,
        )
    }
}

impl fmt::Debug for ModuleShipTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleShipTable")
            .field("name", &self.name)
            .field("slot_id", &self.slot_id)
            .field("storage_table", &self.storage_table)
            .field("row_struct", &self.row_struct)
            .field("key_names", &self.key_names)
            .finish_non_exhaustive()
    }
}

/// Complete static SHiP table declaration of one profile module (empty on built-in `"spring"`).
///
/// Equality and hashing compare the declared table metadata (names, slots, ABI), never encoder
/// function addresses.
#[derive(Clone, Copy, Default)]
pub struct ProfileShipTables {
    /// Module SHiP tables, appended after the 19 core tables in this order.
    pub tables: &'static [ModuleShipTable],
}

impl ProfileShipTables {
    /// No module SHiP tables (built-in `"spring"`).
    pub const NONE: Self = Self { tables: &[] };

    /// Returns `true` iff no module SHiP table is declared.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }
}

impl fmt::Debug for ProfileShipTables {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.tables.iter().map(|t| (t.name, t.slot_id)))
            .finish()
    }
}

impl PartialEq for ProfileShipTables {
    fn eq(&self, other: &Self) -> bool {
        self.tables.len() == other.tables.len()
            && self
                .tables
                .iter()
                .zip(other.tables)
                .all(|(a, b)| a.identity() == b.identity())
    }
}

impl Eq for ProfileShipTables {}

impl Hash for ProfileShipTables {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.tables.len().hash(state);
        for table in self.tables {
            table.identity().hash(state);
        }
    }
}

/// One raw-slot-keyed row diff fed to [`ShipTableRegistry::build_block_deltas`] for module
/// storage slots (core slots arrive as typed [`OrderedTableDiff`]s).
///
/// Directly aliases [`OrderedModuleSlotDiff`] so `ChainState::uncommitted_module_slot_diffs_ordered`
/// feeds [`ShipTableRegistry::build_block_deltas`] with zero conversion or allocation.
pub type ShipSlotDiff = OrderedModuleSlotDiff;

impl ShipRowDiff for OrderedModuleSlotDiff {
    #[inline]
    fn row_key(&self) -> &[u8] {
        &self.key
    }
    #[inline]
    fn pre_row(&self) -> Option<&[u8]> {
        self.pre_value.as_deref()
    }
    #[inline]
    fn post_row(&self) -> Option<&[u8]> {
        self.post_value.as_deref()
    }
    #[inline]
    fn first_modify_seq(&self) -> Option<u64> {
        self.first_modify_seq
    }
    #[inline]
    fn remove_seq(&self) -> Option<u64> {
        self.remove_seq
    }
    #[inline]
    fn recreate_seq(&self) -> Option<u64> {
        self.recreate_seq
    }
}

/// Errors returned when building a [`ShipTableRegistry`] or resolving a slot through it.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ShipRegistryError {
    /// Profile declared more module SHiP tables than module storage slots exist.
    #[error("profile declared {count} module SHiP tables, exceeding maximum {max}")]
    TooManyTables {
        /// Declared table count.
        count: usize,
        /// Hard maximum.
        max: usize,
    },
    /// A module SHiP table, ABI struct, or ABI field name failed strict grammar validation.
    #[error("invalid SHiP identifier '{name}': {reason}")]
    InvalidIdentifier {
        /// Offending identifier.
        name: String,
        /// Validation failure reason.
        reason: &'static str,
    },
    /// A module SHiP table reused the name of one of the 19 core SHiP tables.
    #[error("module SHiP table '{name}' collides with a core SHiP table name")]
    CoreTableNameCollision {
        /// Colliding name.
        name: String,
    },
    /// Two module SHiP tables (or ABI definitions) declared the same name.
    #[error("duplicate module SHiP name '{name}'")]
    DuplicateName {
        /// Duplicate name.
        name: String,
    },
    /// A module SHiP table targeted a core storage slot (core encoders cannot be overridden).
    #[error(
        "module SHiP table '{name}' targets core storage slot {slot_id}; core SHiP encoders cannot be overridden"
    )]
    CoreSlotOverride {
        /// Module table name.
        name: String,
        /// Core slot ID.
        slot_id: u8,
    },
    /// A module SHiP table targeted a slot that does not resolve (retired, unmapped core, or
    /// unassigned module slot).
    #[error("module SHiP table '{name}' targets unresolvable storage slot {slot_id}: {source}")]
    UnresolvableSlot {
        /// Module table name.
        name: String,
        /// Raw slot ID.
        slot_id: u8,
        /// Underlying [`SlotMap::resolve`] refusal.
        #[source]
        source: SlotResolveError,
    },
    /// The module storage slot resolved to a different storage table than declared.
    #[error(
        "module SHiP table '{name}' expects storage table '{declared}' at slot {slot_id}, but the slot map assigns '{actual}'"
    )]
    StorageTableMismatch {
        /// Module table name.
        name: String,
        /// Raw slot ID.
        slot_id: u8,
        /// Declared storage table name.
        declared: String,
        /// Storage table name actually assigned at `slot_id`.
        actual: String,
    },
    /// Two module SHiP tables targeted the same storage slot.
    #[error("module SHiP tables '{first}' and '{name}' both target storage slot {slot_id}")]
    DuplicateSlot {
        /// Second module table name.
        name: String,
        /// First module table name.
        first: String,
        /// Shared slot ID.
        slot_id: u8,
    },
    /// A module SHiP ABI definition was invalid.
    #[error("invalid ABI for module SHiP table '{name}': {reason}")]
    InvalidAbi {
        /// Module table name.
        name: String,
        /// Validation failure reason.
        reason: String,
    },
    /// A state delta referenced a storage slot that does not resolve through the slot map.
    #[error("SHiP delta references unresolvable storage slot {slot_id}: {source}")]
    DeltaSlotUnresolvable {
        /// Raw slot ID.
        slot_id: u8,
        /// Underlying [`SlotMap::resolve`] refusal.
        #[source]
        source: SlotResolveError,
    },
    /// A state delta referenced a module storage slot with no registered SHiP encoder.
    #[error(
        "SHiP delta for module storage slot {slot_id} ('{storage_table}') has no registered SHiP table encoder"
    )]
    NoShipEncoder {
        /// Raw slot ID.
        slot_id: u8,
        /// Module storage table name.
        storage_table: String,
    },
}

/// SHiP disposition of a resolved storage slot.
#[derive(Debug, Clone, Copy)]
pub enum ShipSlotEncoder<'a> {
    /// One of Spring's 19 core SHiP tables (encoded only by core).
    Core(&'static CoreShipTable),
    /// Core slot whose rows Spring never emits over SHiP (explicitly omitted chainbase table or
    /// non-chainbase core slot).
    CoreOmitted(StorageSlot),
    /// Registered module SHiP table.
    Module(&'a ModuleShipTable),
}

/// Immutable startup SHiP table registry: Spring's 19 core tables (always first, exact order)
/// followed by the active profile's module tables.
#[derive(Clone)]
pub struct ShipTableRegistry {
    slot_map: SlotMap,
    module_tables: Vec<ModuleShipTable>,
    module_lut: [Option<u8>; MAX_MODULE_SLOTS],
}

impl fmt::Debug for ShipTableRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShipTableRegistry")
            .field("core_tables", &SPRING_SHIP_CORE_TABLES.len())
            .field("module_tables", &self.module_tables)
            .finish()
    }
}

static SPRING_SHIP_TABLE_REGISTRY: ShipTableRegistry = ShipTableRegistry {
    slot_map: SlotMap::spring(),
    module_tables: Vec::new(),
    module_lut: [None; MAX_MODULE_SLOTS],
};

impl ShipTableRegistry {
    /// Borrows core's built-in `"spring"` registry (19 core tables, zero module tables).
    #[inline]
    #[must_use]
    pub fn spring() -> &'static Self {
        &SPRING_SHIP_TABLE_REGISTRY
    }

    /// Returns a shared `Arc` handle to core's built-in `"spring"` registry (allocated once).
    #[must_use]
    pub fn spring_shared() -> Arc<Self> {
        static SHARED: OnceLock<Arc<ShipTableRegistry>> = OnceLock::new();
        Arc::clone(SHARED.get_or_init(|| Arc::new(SPRING_SHIP_TABLE_REGISTRY.clone())))
    }

    /// Builds the registry for a profile from its validated [`SlotMap`] and declared module SHiP
    /// tables, failing closed on any core-name collision, duplicate name or slot, core or
    /// unresolvable slot, storage table mismatch, or invalid identifier.
    pub fn build(
        slot_map: &SlotMap,
        declared: ProfileShipTables,
    ) -> Result<Self, ShipRegistryError> {
        let tables = declared.tables;
        if tables.len() > MAX_MODULE_SHIP_TABLES {
            return Err(ShipRegistryError::TooManyTables {
                count: tables.len(),
                max: MAX_MODULE_SHIP_TABLES,
            });
        }

        let mut names = BTreeSet::new();
        let mut module_lut = [None; MAX_MODULE_SLOTS];
        for (idx, table) in tables.iter().enumerate() {
            validate_ship_identifier(table.name)?;
            if SPRING_SHIP_CORE_TABLES
                .iter()
                .any(|c| c.name() == table.name)
            {
                return Err(ShipRegistryError::CoreTableNameCollision {
                    name: table.name.to_owned(),
                });
            }
            if !names.insert(table.name) {
                return Err(ShipRegistryError::DuplicateName {
                    name: table.name.to_owned(),
                });
            }

            // Single slot-resolution path: `SlotMap::resolve`.
            match slot_map.resolve(table.slot_id) {
                Ok(ResolvedSlot::Core(_)) => {
                    return Err(ShipRegistryError::CoreSlotOverride {
                        name: table.name.to_owned(),
                        slot_id: table.slot_id,
                    });
                }
                Ok(ResolvedSlot::Module(entry)) => {
                    if entry.table_name != table.storage_table {
                        return Err(ShipRegistryError::StorageTableMismatch {
                            name: table.name.to_owned(),
                            slot_id: table.slot_id,
                            declared: table.storage_table.to_owned(),
                            actual: entry.table_name.clone(),
                        });
                    }
                }
                Err(source) => {
                    return Err(ShipRegistryError::UnresolvableSlot {
                        name: table.name.to_owned(),
                        slot_id: table.slot_id,
                        source,
                    });
                }
            }

            let lut_idx = usize::from(table.slot_id - FIRST_MODULE_SLOT_ID);
            if let Some(first) = module_lut[lut_idx] {
                let first: usize = usize::from(first);
                return Err(ShipRegistryError::DuplicateSlot {
                    name: table.name.to_owned(),
                    first: tables[first].name.to_owned(),
                    slot_id: table.slot_id,
                });
            }
            module_lut[lut_idx] =
                Some(u8::try_from(idx).expect("idx < MAX_MODULE_SHIP_TABLES <= 192"));
        }

        Ok(Self {
            slot_map: slot_map.clone(),
            module_tables: tables.to_vec(),
            module_lut,
        })
    }

    /// Returns `true` iff this registry has zero module tables (Spring's exact 19-table set).
    #[inline]
    #[must_use]
    pub fn is_core_only(&self) -> bool {
        self.module_tables.is_empty()
    }

    /// Spring's 19 core SHiP tables in exact `create_deltas.cpp:160-185` order.
    #[inline]
    #[must_use]
    pub fn core_tables(&self) -> &'static [CoreShipTable] {
        &SPRING_SHIP_CORE_TABLES
    }

    /// Registered module SHiP tables, in the order they follow the core tables.
    #[inline]
    #[must_use]
    pub fn module_tables(&self) -> &[ModuleShipTable] {
        &self.module_tables
    }

    /// The validated [`SlotMap`] every slot is resolved through.
    #[inline]
    #[must_use]
    pub const fn slot_map(&self) -> &SlotMap {
        &self.slot_map
    }

    /// All SHiP table names in served order: 19 core tables, then module tables.
    #[must_use]
    pub fn table_names(&self) -> Vec<&'static str> {
        SPRING_SHIP_CORE_TABLES
            .iter()
            .map(CoreShipTable::name)
            .chain(self.module_tables.iter().map(|t| t.name))
            .collect()
    }

    /// Resolves a raw storage slot strictly through [`SlotMap::resolve`] to its SHiP
    /// disposition. Unresolvable slots and module slots without a registered SHiP encoder are
    /// explicit errors.
    pub fn resolve_slot(&self, raw_slot: u8) -> Result<ShipSlotEncoder<'_>, ShipRegistryError> {
        match self.slot_map.resolve(raw_slot) {
            Ok(ResolvedSlot::Core(slot)) => Ok(slot
                .as_chainbase_table()
                .and_then(core_ship_table_for)
                .map_or(ShipSlotEncoder::CoreOmitted(slot), ShipSlotEncoder::Core)),
            Ok(ResolvedSlot::Module(entry)) => {
                let lut_idx = usize::from(raw_slot - FIRST_MODULE_SLOT_ID);
                match self.module_lut[lut_idx] {
                    Some(idx) => Ok(ShipSlotEncoder::Module(
                        &self.module_tables[usize::from(idx)],
                    )),
                    None => Err(ShipRegistryError::NoShipEncoder {
                        slot_id: raw_slot,
                        storage_table: entry.table_name.clone(),
                    }),
                }
            }
            Err(source) => Err(ShipRegistryError::DeltaSlotUnresolvable {
                slot_id: raw_slot,
                source,
            }),
        }
    }

    /// Builds one block's SHiP deltas: the 19 core tables from typed `core_diffs` (exact Spring
    /// order and encoding), then this registry's module tables from raw-slot `module_diffs`.
    ///
    /// Fails closed — returning [`ChainError::ValidationFailed`] and no partial batch — when a
    /// module diff names an unresolvable slot, a core slot, or a module slot without a registered
    /// encoder, or when a module encoder errors or exceeds [`MAX_SHIP_ROW_BYTES`]; the same
    /// error variant a corrupt core row produces.
    pub fn build_block_deltas(
        &self,
        block_num: u32,
        block_id: Checksum256,
        core_diffs: &[OrderedTableDiff],
        module_diffs: &[ShipSlotDiff],
    ) -> Result<ShipBlockDeltas, ChainError> {
        let mut tables = Vec::new();
        build_core_ship_table_deltas(&self.slot_map, block_num, core_diffs, &mut tables)?;

        if !module_diffs.is_empty() {
            let mut by_table: Vec<Vec<&ShipSlotDiff>> = vec![Vec::new(); self.module_tables.len()];
            for diff in module_diffs {
                match self.resolve_slot(diff.slot_id) {
                    Ok(ShipSlotEncoder::Module(table)) => {
                        let lut_idx = usize::from(table.slot_id - FIRST_MODULE_SLOT_ID);
                        let idx = usize::from(
                            self.module_lut[lut_idx].expect("registered module SHiP table"),
                        );
                        by_table[idx].push(diff);
                    }
                    Ok(ShipSlotEncoder::Core(_) | ShipSlotEncoder::CoreOmitted(_)) => {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "SHiP delta build refused: core storage slot {} delta supplied as a module slot delta",
                                diff.slot_id
                            ),
                        });
                    }
                    Err(e) => {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!("SHiP delta build refused: {e}"),
                        });
                    }
                }
            }

            for (table, entries) in self.module_tables.iter().zip(by_table.iter()) {
                if entries.is_empty() {
                    continue;
                }
                let rows = build_ordered_ship_rows(
                    entries,
                    |key, value| encode_module_ship_row(table, key, value, block_num),
                    |_, _| Ok(true),
                )?;
                if !rows.is_empty() {
                    tables.push(ShipTableDelta {
                        name: table.name.to_owned(),
                        rows,
                    });
                }
            }
        }

        Ok(ShipBlockDeltas {
            block_num,
            block_id,
            tables,
        })
    }

    /// Builds one block's SHiP deltas from a unified raw-slot diff stream (core and/or module
    /// slots), resolving EVERY `slot_id` strictly through [`SlotMap::resolve`].
    ///
    /// - The 19 core SHiP tables are always emitted first in exact Spring order (applying Spring's
    ///   exact `include_delta` update filters).
    /// - Spring's 6 explicitly omitted chainbase tables are skipped.
    /// - Module SHiP tables are emitted strictly after the 19 core tables in registration order.
    /// - Any non-chainbase core slot (`25..=33`), permanently retired slot (`34`, `35`), unmapped
    ///   reserved core slot (`36..=63`), unassigned module slot (`64..=255`), or registered module
    ///   slot with NO SHiP encoder returns an explicit [`ChainError::ValidationFailed`] (never
    ///   silently skipped).
    pub fn build_slot_deltas(
        &self,
        block_num: u32,
        block_id: Checksum256,
        diffs: &[ShipSlotDiff],
    ) -> Result<ShipBlockDeltas, ChainError> {
        let mut core_by_table: [Vec<&ShipSlotDiff>; SPRING_SHIP_CORE_TABLE_COUNT] =
            Default::default();
        let mut mod_by_table: Vec<Vec<&ShipSlotDiff>> = vec![Vec::new(); self.module_tables.len()];

        for diff in diffs {
            match self.resolve_slot(diff.slot_id) {
                Ok(ShipSlotEncoder::Core(table)) => {
                    let pos = core_ship_table_position(table.table())
                        .expect("core SHiP table always has a position");
                    core_by_table[pos].push(diff);
                }
                Ok(ShipSlotEncoder::CoreOmitted(slot)) => {
                    // Only Spring's 6 explicitly omitted chainbase tables are omitted from SHiP;
                    // non-chainbase core slots (SnapshotMeta, BlockState, secondary indices, etc.)
                    // have no SHiP encoder and must fail closed instead of silently skipping.
                    if slot.as_chainbase_table().is_none() {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "SHiP delta build refused: core slot {} ('{}') has no registered SHiP table encoder",
                                slot as u8,
                                slot.table_name()
                            ),
                        });
                    }
                }
                Ok(ShipSlotEncoder::Module(table)) => {
                    let lut_idx = usize::from(table.slot_id - FIRST_MODULE_SLOT_ID);
                    let idx = usize::from(
                        self.module_lut[lut_idx].expect("registered module SHiP table"),
                    );
                    mod_by_table[idx].push(diff);
                }
                Err(e) => {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!("SHiP delta build refused: {e}"),
                    });
                }
            }
        }

        let mut tables = Vec::new();
        for (entry, entries) in SPRING_SHIP_CORE_TABLES.iter().zip(core_by_table.iter()) {
            if entries.is_empty() {
                continue;
            }
            let table = entry.table();
            let rows = build_ordered_ship_rows(
                entries,
                |key, value| entry.encode_row(key, value, block_num),
                |old_val, new_val| include_delta_for_table(table, old_val, new_val, block_num),
            )?;
            if !rows.is_empty() {
                tables.push(ShipTableDelta {
                    name: entry.name().to_owned(),
                    rows,
                });
            }
        }

        for (table, entries) in self.module_tables.iter().zip(mod_by_table.iter()) {
            if entries.is_empty() {
                continue;
            }
            let rows = build_ordered_ship_rows(
                entries,
                |key, value| encode_module_ship_row(table, key, value, block_num),
                |_, _| Ok(true),
            )?;
            if !rows.is_empty() {
                tables.push(ShipTableDelta {
                    name: table.name.to_owned(),
                    rows,
                });
            }
        }

        Ok(ShipBlockDeltas {
            block_num,
            block_id,
            tables,
        })
    }

    /// Streams full-state SHiP `table_delta_v0` snapshot entries through this registry's validated
    /// [`SlotMap`] and core table list.
    ///
    /// Fails closed if `self.slot_map() != state.slot_map()` or if this registry declares any
    /// module SHiP tables (`!self.is_core_only()`), so module tables can never be silently omitted
    /// before physical module-table full-state streaming is wired.
    pub fn write_full_state_deltas<B: FinalizedBackend, W: Write>(
        &self,
        state: &ChainState<B>,
        block_num: u32,
        out: &mut W,
        progress: &mut dyn FnMut(&'static str, u64),
    ) -> Result<ShipFullStateSummary, ChainError> {
        self.verify_full_state_stream_supported(state.slot_map(), block_num)?;
        if !state.is_overlay_empty() {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason:
                    "write_ship_full_state_deltas requires an empty uncommitted/reversible overlay"
                        .into(),
            });
        }
        write_ship_state_deltas(&self.slot_map, state, block_num, out, progress)
    }

    /// Streams block #1's genesis SHiP state (including seeded rows still in the genesis overlay)
    /// through this registry's validated [`SlotMap`] and core table list.
    ///
    /// Fails closed if `self.slot_map() != state.slot_map()` or if `!self.is_core_only()`.
    pub fn write_genesis_deltas<B: FinalizedBackend, W: Write>(
        &self,
        state: &ChainState<B>,
        out: &mut W,
    ) -> Result<ShipFullStateSummary, ChainError> {
        self.verify_full_state_stream_supported(state.slot_map(), 1)?;
        write_ship_state_deltas(&self.slot_map, state, 1, out, &mut |_, _| {})
    }

    fn verify_full_state_stream_supported(
        &self,
        state_slot_map: &SlotMap,
        block_num: u32,
    ) -> Result<(), ChainError> {
        if let Some(mismatch) = self.slot_map.describe_mismatch(state_slot_map) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "SHiP full-state stream refused: registry slot map does not match chain state slot map ({mismatch})"
                ),
            });
        }
        if !self.is_core_only() {
            let names: Vec<&str> = self.module_tables.iter().map(|t| t.name).collect();
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "SHiP full-state stream refused: profile registers module SHiP table(s) {names:?}, which cannot be silently omitted before physical module-table full-state streaming is implemented"
                ),
            });
        }
        Ok(())
    }

    /// Encodes one row of raw storage slot `raw_slot` through its registered SHiP encoder
    /// (core or module), failing closed on unresolvable, omitted, or unregistered slots.
    pub fn encode_slot_row(
        &self,
        raw_slot: u8,
        key: &[u8],
        value: &[u8],
        block_num: u32,
    ) -> Result<Vec<u8>, ChainError> {
        match self.resolve_slot(raw_slot) {
            Ok(ShipSlotEncoder::Core(table)) => table.encode_row(key, value, block_num),
            Ok(ShipSlotEncoder::Module(table)) => {
                encode_module_ship_row(table, key, value, block_num)
            }
            Ok(ShipSlotEncoder::CoreOmitted(slot)) => Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "attempted to SHiP-encode core storage slot {} ('{}') that SHiP omits",
                    slot as u8,
                    slot.table_name()
                ),
            }),
            Err(e) => Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("SHiP row encoding refused: {e}"),
            }),
        }
    }
}

/// Runs a module encoder (catching panics) and enforces [`MAX_SHIP_ROW_BYTES`] on its output.
fn encode_module_ship_row(
    table: &ModuleShipTable,
    key: &[u8],
    value: &[u8],
    block_num: u32,
) -> Result<Vec<u8>, ChainError> {
    let encoded = catch_unwind(AssertUnwindSafe(|| (table.encoder)(key, value)))
        .map_err(|_| ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP delta encoding failed for module table '{}' (slot {}): encoder panicked",
                table.name, table.slot_id
            ),
        })?
        .map_err(|e| ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP delta encoding failed for module table '{}' (slot {}): encoder error: {e}",
                table.name, table.slot_id
            ),
        })?;
    if encoded.len() > MAX_SHIP_ROW_BYTES {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "SHiP delta encoding failed for module table '{}' (slot {}): encoded row is {} bytes, exceeding MAX_SHIP_ROW_BYTES ({MAX_SHIP_ROW_BYTES})",
                table.name,
                table.slot_id,
                encoded.len()
            ),
        });
    }
    Ok(encoded)
}

/// Validates a module SHiP identifier (`^[a-z][a-z0-9_]*$`, `1..=64` bytes, exact bytes).
pub fn validate_ship_identifier(name: &str) -> Result<(), ShipRegistryError> {
    let invalid = |reason| ShipRegistryError::InvalidIdentifier {
        name: name.to_owned(),
        reason,
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if bytes.len() > MAX_SHIP_IDENTIFIER_LEN {
        return Err(invalid("exceeds 64 bytes"));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(invalid("must start with [a-z]"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(invalid("must match ^[a-z][a-z0-9_]*$"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use antelope_state::{ChainbaseTable, ModuleTableDeclaration, RETIRED_SLOT_IDS};

    use super::*;
    use crate::ship::SHIP_TABLE_ORDER;

    fn echo(_key: &[u8], value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
        let mut out = vec![0u8];
        out.extend_from_slice(value);
        Ok(out)
    }

    const FIELDS: &[ShipAbiField] = &[ShipAbiField::new("data", "bytes")];

    const fn table(name: &'static str, slot_id: u8, storage: &'static str) -> ModuleShipTable {
        ModuleShipTable {
            name,
            slot_id,
            storage_table: storage,
            row_struct: ShipAbiStruct {
                name: "probe_row_v0",
                fields: FIELDS,
            },
            key_names: &[],
            encoder: echo,
        }
    }

    fn slot_map() -> SlotMap {
        SlotMap::from_declarations(&[
            ModuleTableDeclaration::new("probe_a"),
            ModuleTableDeclaration::new("probe_b"),
        ])
        .unwrap()
    }

    #[test]
    fn spring_registry_is_exact_core_order() {
        let reg = ShipTableRegistry::spring();
        assert!(reg.is_core_only());
        let order: Vec<ChainbaseTable> = reg.core_tables().iter().map(|t| t.table()).collect();
        assert_eq!(order, SHIP_TABLE_ORDER.to_vec());
        for t in reg.core_tables() {
            assert_eq!(Some(t.name()), t.table().ship_table_name());
        }
        assert_eq!(reg.table_names().len(), 19);
    }

    #[test]
    fn build_rejects_core_slots_retired_unmapped_and_collisions() {
        let map = slot_map();
        static CORE: [ModuleShipTable; 1] = [table("probe_a_ship", 0, "probe_a")];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &CORE }),
            Err(ShipRegistryError::CoreSlotOverride { slot_id: 0, .. })
        ));
        static RETIRED: [ModuleShipTable; 1] = [table("probe_a_ship", RETIRED_SLOT_IDS[0], "x")];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &RETIRED }),
            Err(ShipRegistryError::UnresolvableSlot {
                source: SlotResolveError::Retired { .. },
                ..
            })
        ));
        static UNMAPPED: [ModuleShipTable; 1] = [table("probe_a_ship", 70, "x")];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &UNMAPPED }),
            Err(ShipRegistryError::UnresolvableSlot {
                source: SlotResolveError::UnknownModule { slot_id: 70 },
                ..
            })
        ));
        static COLLIDE: [ModuleShipTable; 1] = [table("account", 64, "probe_a")];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &COLLIDE }),
            Err(ShipRegistryError::CoreTableNameCollision { .. })
        ));
        static DUP_SLOT: [ModuleShipTable; 2] = [
            table("probe_one", 64, "probe_a"),
            table("probe_two", 64, "probe_a"),
        ];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &DUP_SLOT }),
            Err(ShipRegistryError::DuplicateSlot { slot_id: 64, .. })
        ));
        static MISMATCH: [ModuleShipTable; 1] = [table("probe_one", 64, "probe_b")];
        assert!(matches!(
            ShipTableRegistry::build(&map, ProfileShipTables { tables: &MISMATCH }),
            Err(ShipRegistryError::StorageTableMismatch { .. })
        ));
    }

    #[test]
    fn unregistered_module_slot_delta_is_an_explicit_error() {
        let map = slot_map();
        static ONE: [ModuleShipTable; 1] = [table("probe_one", 64, "probe_a")];
        let reg = ShipTableRegistry::build(&map, ProfileShipTables { tables: &ONE }).unwrap();
        let diff = ShipSlotDiff {
            slot_id: 65,
            key: vec![1],
            pre_value: None,
            post_value: Some(vec![2]),
            first_modify_seq: Some(1),
            remove_seq: None,
            recreate_seq: None,
        };
        let err = reg
            .build_block_deltas(7, Checksum256::ZERO, &[], &[diff])
            .expect_err("unregistered slot");
        assert!(
            err.to_string().contains("no registered SHiP table encoder"),
            "{err}"
        );

        let ok = ShipSlotDiff {
            slot_id: 64,
            ..ShipSlotDiff {
                slot_id: 0,
                key: vec![1],
                pre_value: None,
                post_value: Some(vec![2]),
                first_modify_seq: Some(1),
                remove_seq: None,
                recreate_seq: None,
            }
        };
        let deltas = reg
            .build_block_deltas(7, Checksum256::ZERO, &[], &[ok])
            .unwrap();
        assert_eq!(deltas.tables.len(), 1);
        assert_eq!(deltas.tables[0].name, "probe_one");
        assert_eq!(deltas.tables[0].rows[0].data, vec![0, 2]);
    }
}
