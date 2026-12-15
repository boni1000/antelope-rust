//! Canonical persisted storage slot map ([`SlotMap`]), single-path raw slot ID resolution
//! ([`SlotMap::resolve`]), typed module-table declarations ([`ModuleTableDeclaration`]),
//! L1 hot-row cache pass-through defaults ([`ModuleTableCachePolicy`]), and profile-level
//! database creation storage options ([`ProfileStorageOptions`], [`ProfileStorageSchema`]).
//!
//! # Slot ID Allocation Invariants
//! - **Core range (`0..=63`):** Reserved strictly for core tables (`0..=33` are currently
//!   assigned to [`StorageSlot::ALL`]; `36..=63` are reserved for future core slots).
//! - **Permanently retired IDs (`34`, `35`):** Never assignable to core or any profile module.
//!   Any resolution, registration, or decode referencing `34` or `35` fails closed immediately.
//! - **Module range (`64..=255`):** Assigned deterministically by the core startup registry
//!   from a profile module's declared [`ModuleTableDeclaration`] slice (empty on built-in
//!   `"spring"`). Modules never choose raw slot numbers directly.
//! - **Single resolution path:** Every external, wire, WAL, or snapshot-sort raw `u8` slot ID
//!   in the workspace resolves strictly through [`SlotMap::resolve`].
//! - **Pre-PR-5 compatibility (zero silent migration):** The encoded `slot_map:v1` record is
//!   persisted inside `_antelope_identity_meta` alongside `identity:v1` (strictly outside
//!   `StorageSlot::ALL`, Spring v8 snapshot exports, and SHiP deltas). Existing pre-PR-5 Spring
//!   databases without `slot_map:v1` open cleanly assuming canonical [`SlotMap::spring`] in memory
//!   with zero silent on-disk migration; non-Spring profiles refuse missing `slot_map:v1`.

use std::collections::BTreeSet;
use std::fmt;

use flate2::Crc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backend::{IDENTITY_META_TABLE_NAME, RESERVED_WIRE_SLOT_TABLE_NAMES};
use crate::tables::{NUM_STORAGE_SLOTS, StorageSlot};

/// Exclusive upper bound of the core-reserved slot ID range (`0..=63`).
pub const CORE_SLOT_ID_LIMIT: u8 = 64;

/// First slot ID assignable by the core registry to profile module storage tables (`64..=255`).
pub const FIRST_MODULE_SLOT_ID: u8 = CORE_SLOT_ID_LIMIT;

/// Maximum number of module-owned storage slots assignable in one profile (`192`, IDs `64..=255`).
pub const MAX_MODULE_SLOTS: usize = (u8::MAX as usize) - (FIRST_MODULE_SLOT_ID as usize) + 1;

/// Permanently retired storage slot IDs (`34` and `35`).
///
/// These IDs can NEVER be assigned to core or any profile module; any decode, registration,
/// or lookup referencing either ID fails closed.
pub const RETIRED_SLOT_IDS: [u8; 2] = [34, 35];

/// Maximum UTF-8 byte length of a declared module table name.
pub const MAX_MODULE_TABLE_NAME_LEN: usize = 64;

/// Explicit 8-byte wire magic prefixing every persisted [`SlotMap`] record (`slot_map:v1`).
pub const PERSISTED_SLOT_MAP_MAGIC: [u8; 8] = *b"ANTSLOTM";

/// Canonical binary wire format version for persisted [`SlotMap`] records.
pub const PERSISTED_SLOT_MAP_FORMAT_VERSION: u16 = 1;

/// Key inside [`IDENTITY_META_TABLE_NAME`] (`_antelope_identity_meta`) storing the canonical
/// encoded [`SlotMap`] strictly outside [`StorageSlot::ALL`].
pub const SLOT_MAP_META_KEY: &[u8] = b"slot_map:v1";

/// Maximum legal encoded byte length of a persisted `slot_map:v1` record (`16 KiB`).
pub const MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES: usize = 16 * 1024;

/// Fixed non-slot named MDBX tables required by core: 1 metadata DBI (`_antelope_identity_meta`)
/// plus 2 permanently retired slot probe DBIs checked during unstamped Spring DB validation.
pub const CORE_MDBX_TABLE_OVERHEAD: u64 = 1 + RESERVED_WIRE_SLOT_TABLE_NAMES.len() as u64;

/// Minimum MDBX `max_tables` required for a core-only Spring database (`34 + 3 = 37`).
pub const MIN_CORE_MDBX_MAX_TABLES: u64 = (NUM_STORAGE_SLOTS as u64) + CORE_MDBX_TABLE_OVERHEAD;

/// Minimum legal libmdbx page size in bytes (`256 B`).
pub const MIN_MDBX_PAGE_SIZE_BYTES: usize = 256;

/// Maximum legal libmdbx page size in bytes (`64 KiB`).
pub const MAX_MDBX_PAGE_SIZE_BYTES: usize = 64 * 1024;

const _: () = {
    assert!(NUM_STORAGE_SLOTS <= CORE_SLOT_ID_LIMIT as usize);
    assert!(FIRST_MODULE_SLOT_ID == CORE_SLOT_ID_LIMIT);
    assert!(MAX_MODULE_SLOTS == 192);
    let mut i = 0;
    while i < RETIRED_SLOT_IDS.len() {
        let id = RETIRED_SLOT_IDS[i];
        assert!(id < CORE_SLOT_ID_LIMIT);
        assert!((id as usize) >= NUM_STORAGE_SLOTS);
        i += 1;
    }
};

/// Returns `true` iff `raw` is one of the permanently retired slot IDs (`34` or `35`).
#[inline]
#[must_use]
pub const fn is_retired_slot_id(raw: u8) -> bool {
    raw == RETIRED_SLOT_IDS[0] || raw == RETIRED_SLOT_IDS[1]
}

/// L1 hot-row cache policy for a declared profile module storage table.
///
/// Defaults to [`ModuleTableCachePolicy::Bypass`] so module tables pass straight through the
/// L1 hot-row cache unless explicitly opted in for point lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ModuleTableCachePolicy {
    /// Default pass-through: reads bypass the L1 hot-row cache directly to the finalized backend.
    #[default]
    Bypass,
    /// Explicitly opted into L1 point-lookup caching (range/prefix scans still bypass L1).
    PointLookupOptIn,
}

impl ModuleTableCachePolicy {
    /// Canonical wire tag byte (`0` = `Bypass`, `1` = `PointLookupOptIn`).
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Bypass => 0,
            Self::PointLookupOptIn => 1,
        }
    }

    /// Decodes a canonical wire tag byte (`0` or `1`; any other value returns `None`).
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Bypass),
            1 => Some(Self::PointLookupOptIn),
            _ => None,
        }
    }

    /// Returns `true` iff point lookups on this module table are opted into L1 caching.
    #[inline]
    #[must_use]
    pub const fn caches_point_lookups(self) -> bool {
        matches!(self, Self::PointLookupOptIn)
    }
}

/// Static declaration of one module-owned physical storage table supplied by a profile module.
///
/// The core startup registry — never the module itself — assigns the numeric slot ID (`>= 64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ModuleTableDeclaration {
    /// Stable persistent table / MDBX DBI name (`^[a-z][a-z0-9_]*$`, `1..=64` bytes).
    pub name: &'static str,
    /// L1 hot-row cache policy (defaults to [`ModuleTableCachePolicy::Bypass`]).
    pub l1_cache: ModuleTableCachePolicy,
}

impl ModuleTableDeclaration {
    /// Declares a module storage table using the default L1 hot-row cache pass-through policy
    /// ([`ModuleTableCachePolicy::Bypass`]).
    #[inline]
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            l1_cache: ModuleTableCachePolicy::Bypass,
        }
    }

    /// Explicitly opts this module storage table into L1 point-lookup caching.
    #[inline]
    #[must_use]
    pub const fn with_l1_point_lookup_cache(mut self) -> Self {
        self.l1_cache = ModuleTableCachePolicy::PointLookupOptIn;
        self
    }
}

/// Profile-specific database creation and open storage options declared via the startup registry.
///
/// Built-in `"spring"` uses [`ProfileStorageOptions::default`] (all `None`), preserving exact
/// existing Spring database defaults and geometry. Creation-only options (such as
/// `mdbx_page_size`) are applied ONLY when initializing a brand-new database and never alter
/// an existing environment's on-disk geometry on open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProfileStorageOptions {
    /// Optional MDBX page size in bytes applied ONLY when creating a brand-new environment
    /// (`None` = OS default page size). Must be a power of two in `256..=65536`.
    pub mdbx_page_size: Option<usize>,
    /// Optional minimum MDBX `max_key_size()` floor in bytes verified on open.
    pub mdbx_min_max_key_size_bytes: Option<usize>,
    /// Optional `MDBX_opt_txn_dp_limit` dirty-page-list threshold applied after open.
    pub mdbx_txn_dp_limit: Option<u64>,
}

impl ProfileStorageOptions {
    /// Constant default options (zero overrides; canonical Spring behavior).
    pub const DEFAULT: Self = Self {
        mdbx_page_size: None,
        mdbx_min_max_key_size_bytes: None,
        mdbx_txn_dp_limit: None,
    };

    /// Validates all declared storage options before opening or creating any database.
    pub fn validate(&self) -> Result<(), SlotMapError> {
        if let Some(page_size) = self.mdbx_page_size
            && (!page_size.is_power_of_two()
                || !(MIN_MDBX_PAGE_SIZE_BYTES..=MAX_MDBX_PAGE_SIZE_BYTES).contains(&page_size))
        {
            return Err(SlotMapError::InvalidStorageOption {
                reason: format!(
                    "mdbx_page_size ({page_size}) must be a power of two in {MIN_MDBX_PAGE_SIZE_BYTES}..={MAX_MDBX_PAGE_SIZE_BYTES}"
                ),
            });
        }
        if let Some(min_key) = self.mdbx_min_max_key_size_bytes {
            if min_key == 0 || min_key >= MAX_MDBX_PAGE_SIZE_BYTES {
                return Err(SlotMapError::InvalidStorageOption {
                    reason: format!(
                        "mdbx_min_max_key_size_bytes ({min_key}) must be in 1..{MAX_MDBX_PAGE_SIZE_BYTES}"
                    ),
                });
            }
            if let Some(page_size) = self.mdbx_page_size
                && min_key >= page_size
            {
                return Err(SlotMapError::InvalidStorageOption {
                    reason: format!(
                        "mdbx_min_max_key_size_bytes ({min_key}) must be strictly smaller than mdbx_page_size ({page_size})"
                    ),
                });
            }
        }
        if let Some(dp_limit) = self.mdbx_txn_dp_limit
            && dp_limit == 0
        {
            return Err(SlotMapError::InvalidStorageOption {
                reason: "mdbx_txn_dp_limit must be >= 1".to_owned(),
            });
        }
        Ok(())
    }
}

/// Complete static storage schema declared by a compiled-in profile module at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProfileStorageSchema {
    /// Module-owned physical storage tables (assigned slot IDs `>= 64` by core registry).
    pub tables: &'static [ModuleTableDeclaration],
    /// Profile-specific database creation and open storage options.
    pub options: ProfileStorageOptions,
}

impl ProfileStorageSchema {
    /// Canonical storage schema for core's built-in `"spring"` profile (zero module tables,
    /// default storage options).
    pub const SPRING: Self = Self {
        tables: &[],
        options: ProfileStorageOptions::DEFAULT,
    };
}

/// Registry-assigned module storage slot entry in [`SlotMap`].
///
/// Only the persistent layout (`slot_id` and `table_name`) is persisted inside `slot_map:v1`
/// and compared by [`PartialEq`] / [`Eq`] / [`Hash`]. The runtime [`Self::l1_cache`] policy
/// lives solely in memory (derived from [`ModuleTableDeclaration`]) so a profile module can
/// retune its L1 cache policy and still open its existing database cleanly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSlotEntry {
    /// Numeric slot ID assigned by the core registry (`>= 64`).
    pub slot_id: u8,
    /// Stable persistent table / MDBX DBI name.
    pub table_name: String,
    /// Runtime L1 hot-row cache policy (pass-through `Bypass` by default; NOT persisted in
    /// `slot_map:v1` and excluded from slot-map layout equality).
    #[serde(skip, default)]
    pub l1_cache: ModuleTableCachePolicy,
}

impl PartialEq for ModuleSlotEntry {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.slot_id == other.slot_id && self.table_name == other.table_name
    }
}

impl Eq for ModuleSlotEntry {}

impl std::hash::Hash for ModuleSlotEntry {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.slot_id.hash(state);
        self.table_name.hash(state);
    }
}

/// Result of resolving a raw `u8` storage slot identifier through [`SlotMap::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedSlot<'a> {
    /// Core storage slot (`0..=33`, strictly below [`CORE_SLOT_ID_LIMIT`]).
    Core(StorageSlot),
    /// Module-owned storage slot assigned by the core registry (`>= 64`).
    Module(&'a ModuleSlotEntry),
}

impl<'a> ResolvedSlot<'a> {
    /// Returns the numeric `u8` slot ID.
    #[inline]
    #[must_use]
    pub const fn slot_id(&self) -> u8 {
        match self {
            Self::Core(slot) => *slot as u8,
            Self::Module(entry) => entry.slot_id,
        }
    }

    /// Returns the persistent table / MDBX DBI name of the resolved slot.
    #[inline]
    #[must_use]
    pub fn table_name(&self) -> &str {
        match self {
            Self::Core(slot) => slot.table_name(),
            Self::Module(entry) => entry.table_name.as_str(),
        }
    }

    /// Returns `Some(StorageSlot)` if this resolved slot is a core slot.
    #[inline]
    #[must_use]
    pub const fn as_core(&self) -> Option<StorageSlot> {
        match self {
            Self::Core(slot) => Some(*slot),
            Self::Module(_) => None,
        }
    }

    /// Returns `Some(&ModuleSlotEntry)` if this resolved slot is a module-owned slot.
    #[inline]
    #[must_use]
    pub const fn as_module(&self) -> Option<&'a ModuleSlotEntry> {
        match self {
            Self::Core(_) => None,
            Self::Module(entry) => Some(entry),
        }
    }
}

/// Error returned when [`SlotMap::resolve`] (or [`SlotMap::resolve_core`]) refuses a raw `u8`
/// storage slot ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum SlotResolveError {
    /// Raw slot ID is permanently retired (`34` or `35`) and can never be assigned.
    #[error("storage slot id {slot_id} is permanently retired")]
    Retired {
        /// Retired slot ID (`34` or `35`).
        slot_id: u8,
    },
    /// Raw slot ID falls inside the core-reserved range (`0..=63`) but is unmapped.
    #[error("unmapped reserved core storage slot id {slot_id}")]
    UnmappedCore {
        /// Unmapped core slot ID (`36..=63`).
        slot_id: u8,
    },
    /// Raw slot ID falls in the module range (`64..=255`) but is not registered in the active
    /// [`SlotMap`].
    #[error("unknown module storage slot id {slot_id}")]
    UnknownModule {
        /// Unassigned module slot ID (`64..=255`).
        slot_id: u8,
    },
    /// Caller required a core [`StorageSlot`] (`0..=33`), but `slot_id` belongs to a module slot.
    #[error("storage slot id {slot_id} is a module slot, not a core storage slot")]
    NonCoreSlot {
        /// Assigned module slot ID (`>= 64`).
        slot_id: u8,
    },
}

/// Errors returned when constructing, validating, encoding, or decoding a [`SlotMap`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlotMapError {
    /// Module table name failed strict grammar validation (`^[a-z][a-z0-9_]*$`, `1..=64` bytes).
    #[error("invalid module table name '{name}': {reason}")]
    InvalidTableName {
        /// Offending table name.
        name: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },
    /// Module table name collided with a core, metadata, or permanently retired table name.
    #[error("module table name '{name}' collides with a reserved core or retired table name")]
    ReservedTableName {
        /// Colliding table name.
        name: String,
    },
    /// Two module tables declared the same table name.
    #[error("duplicate module table name '{name}'")]
    DuplicateTableName {
        /// Duplicate table name.
        name: String,
    },
    /// Profile declared more module tables than fit in the `64..=255` slot range.
    #[error("profile declared {count} module tables, exceeding maximum {max}")]
    TooManyModuleTables {
        /// Declared table count.
        count: usize,
        /// Hard maximum (`192`).
        max: usize,
    },
    /// Profile storage option failed validation.
    #[error("invalid profile storage option: {reason}")]
    InvalidStorageOption {
        /// Validation failure reason.
        reason: String,
    },
    /// Persisted slot map buffer was truncated.
    #[error("truncated persisted slot map record ({len} bytes)")]
    Truncated {
        /// Observed buffer length.
        len: usize,
    },
    /// Persisted slot map buffer exceeded [`MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES`].
    #[error(
        "oversized persisted slot map record ({len} bytes, max {MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES})"
    )]
    Oversized {
        /// Observed buffer length.
        len: usize,
    },
    /// Persisted slot map magic bytes did not match [`PERSISTED_SLOT_MAP_MAGIC`].
    #[error("invalid persisted slot map magic header")]
    InvalidMagic,
    /// Trailing CRC-32 checksum did not match the persisted slot map payload.
    #[error(
        "persisted slot map checksum mismatch (expected 0x{expected:08x}, computed 0x{computed:08x})"
    )]
    ChecksumMismatch {
        /// Stored trailer CRC-32.
        expected: u32,
        /// Recomputed IEEE 802.3 CRC-32.
        computed: u32,
    },
    /// Persisted slot map format version is unsupported by this node build.
    #[error(
        "unsupported persisted slot map format version {found} (supported: {PERSISTED_SLOT_MAP_FORMAT_VERSION})"
    )]
    UnsupportedFormatVersion {
        /// Decoded format version.
        found: u16,
    },
    /// Length-prefixed table name bytes were not valid UTF-8.
    #[error("persisted slot map table name is not valid UTF-8")]
    InvalidUtf8,
    /// Persisted core slot list did not match core [`StorageSlot::ALL`] (`0..=33`).
    #[error("persisted slot map core slot table mismatch: {detail}")]
    CoreSlotMismatch {
        /// Exact core slot mismatch diagnostic.
        detail: String,
    },
    /// Persisted retired slot set did not match [`RETIRED_SLOT_IDS`] (`[34, 35]`).
    #[error("persisted slot map retired slot set mismatch: {detail}")]
    RetiredSlotSetMismatch {
        /// Exact retired-set mismatch diagnostic.
        detail: String,
    },
    /// Module slot entry attempted to claim a core or retired slot ID (`< 64`).
    #[error("invalid module slot id {slot_id} (must be >= {FIRST_MODULE_SLOT_ID})")]
    InvalidModuleSlotId {
        /// Offending raw slot ID.
        slot_id: u8,
    },
    /// Module slot entry attempted to claim a permanently retired slot ID (`34` or `35`).
    #[error("slot id {slot_id} is permanently retired and cannot be assigned")]
    RetiredSlotId {
        /// Retired slot ID (`34` or `35`).
        slot_id: u8,
    },
    /// Module slot IDs in persisted record were duplicated or out of canonical ascending order.
    #[error("duplicate or non-ascending module slot id {slot_id} in persisted slot map")]
    DuplicateOrUnorderedModuleSlotId {
        /// Offending slot ID.
        slot_id: u8,
    },
    /// Unexpected trailing bytes remained before the CRC-32 trailer.
    #[error("persisted slot map record has {extra} unexpected trailing byte(s)")]
    TrailingBytes {
        /// Unconsumed trailing byte count.
        extra: usize,
    },
}

/// Validated, immutable storage slot map binding core slots (`0..=33`), permanently retired
/// slots (`34`, `35`), reserved future core slots (`36..=63`), and registry-assigned module
/// slots (`64..=255`).
///
/// Built-in `"spring"` always uses [`SlotMap::spring`] (zero module slots).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SlotMap {
    module_slots: Vec<ModuleSlotEntry>,
    module_lut: [Option<u8>; MAX_MODULE_SLOTS],
}

impl Default for SlotMap {
    #[inline]
    fn default() -> Self {
        Self::spring()
    }
}

impl fmt::Debug for SlotMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotMap")
            .field("core_slots", &NUM_STORAGE_SLOTS)
            .field("retired_slots", &RETIRED_SLOT_IDS)
            .field("module_slots", &self.module_slots)
            .finish()
    }
}

impl SlotMap {
    /// Constructs the canonical core-only built-in `"spring"` [`SlotMap`] (zero module slots,
    /// zero heap allocation).
    #[inline]
    #[must_use]
    pub const fn spring() -> Self {
        Self {
            module_slots: Vec::new(),
            module_lut: [None; MAX_MODULE_SLOTS],
        }
    }

    /// Borrows a static canonical built-in `"spring"` [`SlotMap`] with zero allocation.
    #[inline]
    #[must_use]
    pub fn spring_ref() -> &'static Self {
        static SPRING: SlotMap = SlotMap::spring();
        &SPRING
    }

    /// Assigns deterministic module slot IDs (`64..=255`) from a profile module's declared
    /// [`ModuleTableDeclaration`] slice, enforcing strict table-name grammar, uniqueness, and
    /// isolation from core (`0..=63`) and permanently retired (`34`, `35`) slot IDs/names.
    pub fn from_declarations(
        declarations: &[ModuleTableDeclaration],
    ) -> Result<Self, SlotMapError> {
        if declarations.len() > MAX_MODULE_SLOTS {
            return Err(SlotMapError::TooManyModuleTables {
                count: declarations.len(),
                max: MAX_MODULE_SLOTS,
            });
        }
        if declarations.is_empty() {
            return Ok(Self::spring());
        }

        let mut seen_names = BTreeSet::new();
        let mut module_slots = Vec::with_capacity(declarations.len());
        let mut module_lut = [None; MAX_MODULE_SLOTS];

        for (idx, decl) in declarations.iter().enumerate() {
            validate_module_table_name(decl.name)?;
            if !seen_names.insert(decl.name) {
                return Err(SlotMapError::DuplicateTableName {
                    name: decl.name.to_owned(),
                });
            }
            let slot_id = FIRST_MODULE_SLOT_ID
                .checked_add(u8::try_from(idx).expect("idx < MAX_MODULE_SLOTS <= 192"))
                .expect("slot_id <= 255");
            debug_assert!(slot_id >= FIRST_MODULE_SLOT_ID);
            debug_assert!(!is_retired_slot_id(slot_id));

            module_lut[idx] = Some(idx as u8);
            module_slots.push(ModuleSlotEntry {
                slot_id,
                table_name: decl.name.to_owned(),
                l1_cache: decl.l1_cache,
            });
        }

        Ok(Self {
            module_slots,
            module_lut,
        })
    }

    /// Returns `true` iff this slot map has zero module slots (canonical built-in Spring).
    #[inline]
    #[must_use]
    pub fn is_canonical_spring(&self) -> bool {
        self.module_slots.is_empty()
    }

    /// Returns all registry-assigned module slots in strictly ascending `slot_id` order.
    #[inline]
    #[must_use]
    pub fn module_slots(&self) -> &[ModuleSlotEntry] {
        &self.module_slots
    }

    /// Returns the number of declared module slots (`0` on built-in Spring).
    #[inline]
    #[must_use]
    pub fn module_slot_count(&self) -> usize {
        self.module_slots.len()
    }

    /// Returns the exact MDBX `max_tables` required for this slot map (`core + declared module
    /// tables`: `37` on Spring, `37 + N` for a profile with `N` declared module tables).
    #[inline]
    #[must_use]
    pub fn required_mdbx_max_tables(&self) -> u64 {
        MIN_CORE_MDBX_MAX_TABLES.saturating_add(self.module_slots.len() as u64)
    }

    /// **Single canonical raw slot-ID resolution path** for the entire workspace.
    ///
    /// Resolves a raw `u8` slot identifier against core slots (`0..=33`) and active module
    /// slots (`64..=255`), strictly refusing:
    /// - permanently retired slot IDs `34` and `35` ([`SlotResolveError::Retired`]),
    /// - unmapped reserved core slot IDs `36..=63` ([`SlotResolveError::UnmappedCore`]), and
    /// - unassigned module slot IDs `64..=255` ([`SlotResolveError::UnknownModule`]).
    #[inline]
    pub fn resolve(&self, raw: u8) -> Result<ResolvedSlot<'_>, SlotResolveError> {
        if is_retired_slot_id(raw) {
            return Err(SlotResolveError::Retired { slot_id: raw });
        }
        if raw < CORE_SLOT_ID_LIMIT {
            return StorageSlot::from_core_u8(raw)
                .map(ResolvedSlot::Core)
                .ok_or(SlotResolveError::UnmappedCore { slot_id: raw });
        }
        let offset = usize::from(raw - FIRST_MODULE_SLOT_ID);
        if let Some(Some(entry_idx)) = self.module_lut.get(offset) {
            return Ok(ResolvedSlot::Module(
                &self.module_slots[usize::from(*entry_idx)],
            ));
        }
        Err(SlotResolveError::UnknownModule { slot_id: raw })
    }

    /// Resolves `raw` strictly through [`Self::resolve`] and requires the result to be a core
    /// [`StorageSlot`] (`0..=33`).
    ///
    /// Retired IDs, unmapped core IDs, unassigned module IDs, and registered module slots are
    /// all refused.
    #[inline]
    pub fn resolve_core(&self, raw: u8) -> Result<StorageSlot, SlotResolveError> {
        match self.resolve(raw)? {
            ResolvedSlot::Core(slot) => Ok(slot),
            ResolvedSlot::Module(entry) => Err(SlotResolveError::NonCoreSlot {
                slot_id: entry.slot_id,
            }),
        }
    }

    /// Resolves a persistent table name to its core or module [`ResolvedSlot`].
    #[must_use]
    pub fn resolve_by_name(&self, table_name: &str) -> Option<ResolvedSlot<'_>> {
        if let Some(&core_slot) = StorageSlot::ALL
            .iter()
            .find(|slot| slot.table_name() == table_name)
        {
            return Some(ResolvedSlot::Core(core_slot));
        }
        self.module_slots
            .iter()
            .find(|entry| entry.table_name == table_name)
            .map(ResolvedSlot::Module)
    }

    /// Encodes `self` into its deterministic canonical binary `slot_map:v1` layout representation:
    /// - `[0..8]`  [`PERSISTED_SLOT_MAP_MAGIC`] (`b"ANTSLOTM"`)
    /// - `[8..10]` `format_version: u16 LE` (`1`)
    /// - `core_slot_count: u8` (`34`) followed by `(slot_id: u8, name_len: u16 LE, name_utf8)`
    /// - `retired_count: u8` (`2`) followed by `[34, 35]`
    /// - `module_slot_count: u8` followed by `(slot_id: u8, name_len: u16 LE, name_utf8)`
    /// - trailing `crc32: u32 LE` (IEEE 802.3 CRC-32 over all preceding bytes)
    ///
    /// Runtime L1 cache policy ([`ModuleTableCachePolicy`]) is intentionally excluded so a
    /// profile module can retune caching without invalidating existing databases.
    pub fn encode(&self) -> Result<Vec<u8>, SlotMapError> {
        let mut out = Vec::with_capacity(768 + self.module_slots.len() * 32);
        out.extend_from_slice(&PERSISTED_SLOT_MAP_MAGIC);
        out.extend_from_slice(&PERSISTED_SLOT_MAP_FORMAT_VERSION.to_le_bytes());

        let core_count = u8::try_from(NUM_STORAGE_SLOTS).expect("NUM_STORAGE_SLOTS fits in u8");
        out.push(core_count);
        for slot in StorageSlot::ALL {
            out.push(slot as u8);
            write_len_prefixed_str(&mut out, slot.table_name());
        }

        let retired_count =
            u8::try_from(RETIRED_SLOT_IDS.len()).expect("RETIRED_SLOT_IDS fits in u8");
        out.push(retired_count);
        out.extend_from_slice(&RETIRED_SLOT_IDS);

        let mod_count = u8::try_from(self.module_slots.len()).map_err(|_| {
            SlotMapError::TooManyModuleTables {
                count: self.module_slots.len(),
                max: MAX_MODULE_SLOTS,
            }
        })?;
        out.push(mod_count);
        for entry in &self.module_slots {
            out.push(entry.slot_id);
            write_len_prefixed_str(&mut out, &entry.table_name);
        }

        let crc = crc32_ieee(&out);
        out.extend_from_slice(&crc.to_le_bytes());

        if out.len() > MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES {
            return Err(SlotMapError::Oversized { len: out.len() });
        }
        Ok(out)
    }

    /// Decodes a canonical binary `slot_map:v1` layout record, strictly verifying magic, CRC-32,
    /// format version, exact core slot definitions (`0..=33`), exact permanently retired set
    /// (`[34, 35]`), strictly ascending module slot IDs (`>= 64`), valid unique table names,
    /// and zero trailing bytes.
    ///
    /// Decoded module entries default their runtime [`ModuleTableCachePolicy`] to
    /// [`ModuleTableCachePolicy::Bypass`] because L1 cache policy is runtime-only and not
    /// persisted in `slot_map:v1`.
    ///
    /// # Core-Slot Forward-Compatibility Invariant
    /// If core ever allocates a new core slot (`36+`, strictly below [`CORE_SLOT_ID_LIMIT`]),
    /// that change **MUST** ship with an update to `decode_exact` accepting the original 34-slot
    /// core list (`0..=33`) as a valid prefix for existing stamped databases.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, SlotMapError> {
        if bytes.len() > MAX_PERSISTED_SLOT_MAP_ENCODED_BYTES {
            return Err(SlotMapError::Oversized { len: bytes.len() });
        }
        if bytes.len() < 8 {
            return Err(SlotMapError::Truncated { len: bytes.len() });
        }
        if bytes[..8] != PERSISTED_SLOT_MAP_MAGIC {
            return Err(SlotMapError::InvalidMagic);
        }
        // Minimum: 8B magic + 2B version + 1B core_count + 1B retired_count + 1B mod_count + 4B crc
        if bytes.len() < 8 + 2 + 3 + 4 {
            return Err(SlotMapError::Truncated { len: bytes.len() });
        }

        let body_len = bytes.len() - 4;
        let body = &bytes[..body_len];
        let expected_crc =
            u32::from_le_bytes(bytes[body_len..].try_into().expect("4-byte CRC-32 trailer"));
        let computed_crc = crc32_ieee(body);
        if computed_crc != expected_crc {
            return Err(SlotMapError::ChecksumMismatch {
                expected: expected_crc,
                computed: computed_crc,
            });
        }

        let format_version =
            u16::from_le_bytes(body[8..10].try_into().expect("2-byte format_version"));
        if format_version != PERSISTED_SLOT_MAP_FORMAT_VERSION {
            return Err(SlotMapError::UnsupportedFormatVersion {
                found: format_version,
            });
        }

        let mut cursor = 10usize;
        let core_count = usize::from(read_u8(body, &mut cursor, bytes.len())?);
        if core_count != NUM_STORAGE_SLOTS {
            return Err(SlotMapError::CoreSlotMismatch {
                detail: format!("expected {NUM_STORAGE_SLOTS} core slots, found {core_count}"),
            });
        }
        for (expected_idx, expected_slot) in StorageSlot::ALL.iter().enumerate() {
            let slot_id = read_u8(body, &mut cursor, bytes.len())?;
            let name = read_len_prefixed_str(body, &mut cursor, bytes.len())?;
            if usize::from(slot_id) != expected_idx || name != expected_slot.table_name() {
                return Err(SlotMapError::CoreSlotMismatch {
                    detail: format!(
                        "core slot {expected_idx}: expected ({}, '{}'), found ({slot_id}, '{name}')",
                        *expected_slot as u8,
                        expected_slot.table_name()
                    ),
                });
            }
        }

        let retired_count = usize::from(read_u8(body, &mut cursor, bytes.len())?);
        if retired_count != RETIRED_SLOT_IDS.len() {
            return Err(SlotMapError::RetiredSlotSetMismatch {
                detail: format!(
                    "expected {} retired slot IDs ({RETIRED_SLOT_IDS:?}), found {retired_count}",
                    RETIRED_SLOT_IDS.len()
                ),
            });
        }
        let mut decoded_retired = [0u8; RETIRED_SLOT_IDS.len()];
        for slot in &mut decoded_retired {
            *slot = read_u8(body, &mut cursor, bytes.len())?;
        }
        if decoded_retired != RETIRED_SLOT_IDS {
            return Err(SlotMapError::RetiredSlotSetMismatch {
                detail: format!("expected {RETIRED_SLOT_IDS:?}, found {decoded_retired:?}"),
            });
        }

        let mod_count = usize::from(read_u8(body, &mut cursor, bytes.len())?);
        if mod_count > MAX_MODULE_SLOTS {
            return Err(SlotMapError::TooManyModuleTables {
                count: mod_count,
                max: MAX_MODULE_SLOTS,
            });
        }

        let mut module_slots = Vec::with_capacity(mod_count);
        let mut module_lut = [None; MAX_MODULE_SLOTS];
        let mut seen_names = BTreeSet::new();
        let mut prev_slot_id: Option<u8> = None;

        for idx in 0..mod_count {
            let slot_id = read_u8(body, &mut cursor, bytes.len())?;
            if is_retired_slot_id(slot_id) {
                return Err(SlotMapError::RetiredSlotId { slot_id });
            }
            if slot_id < FIRST_MODULE_SLOT_ID {
                return Err(SlotMapError::InvalidModuleSlotId { slot_id });
            }
            if let Some(prev) = prev_slot_id
                && slot_id <= prev
            {
                return Err(SlotMapError::DuplicateOrUnorderedModuleSlotId { slot_id });
            }
            prev_slot_id = Some(slot_id);

            let table_name = read_len_prefixed_str(body, &mut cursor, bytes.len())?;
            validate_module_table_name(&table_name)?;
            if !seen_names.insert(table_name.clone()) {
                return Err(SlotMapError::DuplicateTableName { name: table_name });
            }

            let offset = usize::from(slot_id - FIRST_MODULE_SLOT_ID);
            module_lut[offset] = Some(idx as u8);
            module_slots.push(ModuleSlotEntry {
                slot_id,
                table_name,
                l1_cache: ModuleTableCachePolicy::Bypass,
            });
        }

        if cursor != body.len() {
            return Err(SlotMapError::TrailingBytes {
                extra: body.len() - cursor,
            });
        }

        Ok(Self {
            module_slots,
            module_lut,
        })
    }

    /// Formats a human-readable mismatch summary between `self` (expected) and `found`
    /// (persisted on disk), or `None` if both slot maps are identical.
    #[must_use]
    pub fn describe_mismatch(&self, found: &Self) -> Option<String> {
        if self == found {
            return None;
        }
        let mut diffs = Vec::new();
        if self.module_slots.len() != found.module_slots.len() {
            diffs.push(format!(
                "module slot count (expected {}, found {})",
                self.module_slots.len(),
                found.module_slots.len()
            ));
        }
        let max_len = self.module_slots.len().max(found.module_slots.len());
        for idx in 0..max_len {
            match (self.module_slots.get(idx), found.module_slots.get(idx)) {
                (Some(exp), Some(got)) if exp != got => {
                    diffs.push(format!(
                        "entry[{idx}] (expected slot {} '{}', found slot {} '{}')",
                        exp.slot_id, exp.table_name, got.slot_id, got.table_name
                    ));
                }
                (Some(exp), None) => {
                    diffs.push(format!(
                        "missing expected module slot {} '{}'",
                        exp.slot_id, exp.table_name
                    ));
                }
                (None, Some(got)) => {
                    diffs.push(format!(
                        "unexpected persisted module slot {} '{}'",
                        got.slot_id, got.table_name
                    ));
                }
                _ => {}
            }
        }
        Some(diffs.join(", "))
    }
}

/// Validates a module table name using exact byte grammar `^[a-z][a-z0-9_]*$` (`1..=64` bytes)
/// and refuses collisions with any core table, metadata table, or permanently retired table name.
pub fn validate_module_table_name(name: &str) -> Result<(), SlotMapError> {
    if name.is_empty() {
        return Err(SlotMapError::InvalidTableName {
            name: name.to_owned(),
            reason: "table name must not be empty",
        });
    }
    if name.len() > MAX_MODULE_TABLE_NAME_LEN {
        return Err(SlotMapError::InvalidTableName {
            name: name.to_owned(),
            reason: "table name exceeds 64 bytes",
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(SlotMapError::InvalidTableName {
            name: name.to_owned(),
            reason: "table name must start with an ASCII lowercase letter [a-z]",
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(SlotMapError::InvalidTableName {
            name: name.to_owned(),
            reason: "table name may contain only ASCII [a-z0-9_]",
        });
    }
    if name == IDENTITY_META_TABLE_NAME
        || StorageSlot::ALL
            .iter()
            .any(|slot| slot.table_name() == name)
        || RESERVED_WIRE_SLOT_TABLE_NAMES.contains(&name)
    {
        return Err(SlotMapError::ReservedTableName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn write_len_prefixed_str(out: &mut Vec<u8>, s: &str) {
    let len = u16::try_from(s.len()).expect("validated table name fits in u16");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn read_u8(body: &[u8], cursor: &mut usize, total_len: usize) -> Result<u8, SlotMapError> {
    if body.len().saturating_sub(*cursor) < 1 {
        return Err(SlotMapError::Truncated { len: total_len });
    }
    let v = body[*cursor];
    *cursor += 1;
    Ok(v)
}

fn read_len_prefixed_str(
    body: &[u8],
    cursor: &mut usize,
    total_len: usize,
) -> Result<String, SlotMapError> {
    if body.len().saturating_sub(*cursor) < 2 {
        return Err(SlotMapError::Truncated { len: total_len });
    }
    let len = usize::from(u16::from_le_bytes(
        body[*cursor..*cursor + 2]
            .try_into()
            .expect("2-byte table name len"),
    ));
    *cursor += 2;
    if len == 0 {
        return Err(SlotMapError::InvalidTableName {
            name: String::new(),
            reason: "table name must not be empty",
        });
    }
    if len > MAX_MODULE_TABLE_NAME_LEN {
        return Err(SlotMapError::InvalidTableName {
            name: String::new(),
            reason: "table name exceeds 64 bytes",
        });
    }
    if body.len().saturating_sub(*cursor) < len {
        return Err(SlotMapError::Truncated { len: total_len });
    }
    let slice = &body[*cursor..*cursor + len];
    *cursor += len;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| SlotMapError::InvalidUtf8)
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_slot_map_resolves_exact_core_slots_and_refuses_all_others() {
        let map = SlotMap::spring();
        assert!(map.is_canonical_spring());
        assert_eq!(map.module_slot_count(), 0);
        assert_eq!(map.required_mdbx_max_tables(), MIN_CORE_MDBX_MAX_TABLES);

        for raw in 0u8..=u8::MAX {
            match raw {
                0..=33 => {
                    let expected = StorageSlot::ALL[usize::from(raw)];
                    assert_eq!(map.resolve(raw), Ok(ResolvedSlot::Core(expected)));
                    assert_eq!(map.resolve_core(raw), Ok(expected));
                }
                34 | 35 => {
                    assert_eq!(
                        map.resolve(raw),
                        Err(SlotResolveError::Retired { slot_id: raw })
                    );
                    assert_eq!(
                        map.resolve_core(raw),
                        Err(SlotResolveError::Retired { slot_id: raw })
                    );
                }
                36..=63 => {
                    assert_eq!(
                        map.resolve(raw),
                        Err(SlotResolveError::UnmappedCore { slot_id: raw })
                    );
                    assert_eq!(
                        map.resolve_core(raw),
                        Err(SlotResolveError::UnmappedCore { slot_id: raw })
                    );
                }
                64..=255 => {
                    assert_eq!(
                        map.resolve(raw),
                        Err(SlotResolveError::UnknownModule { slot_id: raw })
                    );
                    assert_eq!(
                        map.resolve_core(raw),
                        Err(SlotResolveError::UnknownModule { slot_id: raw })
                    );
                }
            }
        }
    }

    #[test]
    fn module_declarations_assign_slots_above_63_with_l1_bypass_default() {
        const DECLS: &[ModuleTableDeclaration] = &[
            ModuleTableDeclaration::new("test_v0_state"),
            ModuleTableDeclaration::new("test_v0_hot").with_l1_point_lookup_cache(),
        ];
        let map = SlotMap::from_declarations(DECLS).expect("valid declarations");
        assert!(!map.is_canonical_spring());
        assert_eq!(map.module_slot_count(), 2);
        assert_eq!(map.required_mdbx_max_tables(), MIN_CORE_MDBX_MAX_TABLES + 2);

        let s64 = map
            .resolve(64)
            .expect("slot 64")
            .as_module()
            .expect("module");
        assert_eq!(s64.slot_id, 64);
        assert_eq!(s64.table_name, "test_v0_state");
        assert_eq!(s64.l1_cache, ModuleTableCachePolicy::Bypass);
        assert!(!s64.l1_cache.caches_point_lookups());

        let s65 = map
            .resolve(65)
            .expect("slot 65")
            .as_module()
            .expect("module");
        assert_eq!(s65.slot_id, 65);
        assert_eq!(s65.table_name, "test_v0_hot");
        assert_eq!(s65.l1_cache, ModuleTableCachePolicy::PointLookupOptIn);
        assert!(s65.l1_cache.caches_point_lookups());

        // `resolve_core` still refuses module slots 64 and 65.
        assert_eq!(
            map.resolve_core(64),
            Err(SlotResolveError::NonCoreSlot { slot_id: 64 })
        );
        assert_eq!(
            map.resolve_core(65),
            Err(SlotResolveError::NonCoreSlot { slot_id: 65 })
        );
        // Unmapped module slot 66 and retired 34/35 are still refused.
        assert_eq!(
            map.resolve(66),
            Err(SlotResolveError::UnknownModule { slot_id: 66 })
        );
        assert_eq!(
            map.resolve(34),
            Err(SlotResolveError::Retired { slot_id: 34 })
        );
        assert_eq!(
            map.resolve(35),
            Err(SlotResolveError::Retired { slot_id: 35 })
        );

        let encoded = map.encode().expect("encode");
        let decoded = SlotMap::decode_exact(&encoded).expect("decode");
        assert_eq!(decoded, map);
    }

    #[test]
    fn decode_rejects_corrupt_retired_override_and_low_module_slot_ids() {
        let decls = [ModuleTableDeclaration::new("test_v0_state")];
        let map = SlotMap::from_declarations(&decls).expect("valid");
        let encoded = map.encode().expect("encode");

        // Bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            SlotMap::decode_exact(&bad_magic),
            Err(SlotMapError::InvalidMagic)
        );

        // Single bit flip fails CRC
        let mut flipped = encoded.clone();
        flipped[12] ^= 0x01;
        assert!(matches!(
            SlotMap::decode_exact(&flipped),
            Err(SlotMapError::ChecksumMismatch { .. })
        ));

        // Truncated fails
        for cut in 0..encoded.len() {
            assert!(
                SlotMap::decode_exact(&encoded[..cut]).is_err(),
                "cut at {cut} must fail"
            );
        }

        // Tamper module slot_id from 64 to retired 34 with recomputed CRC -> must fail!
        let mod_slot_pos = encoded.len() - 4 - (2 + "test_v0_state".len()) - 1;
        assert_eq!(encoded[mod_slot_pos], 64);
        for illegal_id in [0u8, 33, 34, 35, 36, 63] {
            let mut tampered = encoded[..encoded.len() - 4].to_vec();
            tampered[mod_slot_pos] = illegal_id;
            let crc = crc32_ieee(&tampered);
            tampered.extend_from_slice(&crc.to_le_bytes());
            let err = SlotMap::decode_exact(&tampered).expect_err("illegal module slot must fail");
            if is_retired_slot_id(illegal_id) {
                assert_eq!(
                    err,
                    SlotMapError::RetiredSlotId {
                        slot_id: illegal_id
                    }
                );
            } else {
                assert_eq!(
                    err,
                    SlotMapError::InvalidModuleSlotId {
                        slot_id: illegal_id
                    }
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_duplicate_and_reserved_module_table_names() {
        for bad in ["", "Upper", "1digit", "_leading", "has-dash", "has space"] {
            assert!(matches!(
                SlotMap::from_declarations(&[ModuleTableDeclaration::new(bad)]),
                Err(SlotMapError::InvalidTableName { .. })
            ));
        }
        // Core table collision
        assert!(matches!(
            SlotMap::from_declarations(&[ModuleTableDeclaration::new("account")]),
            Err(SlotMapError::ReservedTableName { .. })
        ));
        // Retired table name collisions
        for retired_name in RESERVED_WIRE_SLOT_TABLE_NAMES {
            assert!(matches!(
                SlotMap::from_declarations(&[ModuleTableDeclaration::new(retired_name)]),
                Err(SlotMapError::ReservedTableName { .. })
            ));
        }
        // Duplicate within module
        assert!(matches!(
            SlotMap::from_declarations(&[
                ModuleTableDeclaration::new("test_v0_dup"),
                ModuleTableDeclaration::new("test_v0_dup"),
            ]),
            Err(SlotMapError::DuplicateTableName { .. })
        ));
    }

    #[test]
    fn spring_encoded_bytes_match_pinned_base_886eaf84_and_l1_policy_is_excluded_from_layout() {
        use sha2::{Digest, Sha256};

        // Exact `SlotMap::spring().encode()` bytes & SHA-256 captured directly from unmodified
        // base `main` (`886eaf8489e03324bd098a68222ca59b9ac06c8b`).
        const BASE_SPRING_HEX: &str = "414e54534c4f544d0100220007006163636f756e740110006163636f756e745f6d657461646174610216006163636f756e745f72616d5f636f7272656374696f6e030f00676c6f62616c5f70726f7065727479040e0070726f746f636f6c5f737461746505170064796e616d69635f676c6f62616c5f70726f7065727479060d00626c6f636b5f73756d6d617279070b007472616e73616374696f6e08150067656e6572617465645f7472616e73616374696f6e0908007461626c655f69640a0400636f64650b0f0064617461626173655f6865616465720c09006b65795f76616c75650d0700696e64657836340e0800696e6465783132380f0800696e646578323536100c00696e6465785f646f75626c65111100696e6465785f6c6f6e675f646f75626c65120a007065726d697373696f6e1310007065726d697373696f6e5f7573616765140f007065726d697373696f6e5f6c696e6b150f007265736f757263655f6c696d697473160e007265736f757263655f75736167651715007265736f757263655f6c696d6974735f73746174651816007265736f757263655f6c696d6974735f636f6e666967190b00626c6f636b5f73746174651a0d00736e617073686f745f6d6574611b120069647836345f62795f7365636f6e646172791c13006964783132385f62795f7365636f6e646172791d13006964783235365f62795f7365636f6e646172791e17006964785f646f75626c655f62795f7365636f6e646172791f1c006964785f6c6f6e675f646f75626c655f62795f7365636f6e6461727920100074785f62795f65787069726174696f6e21130067656e5f74785f62795f73656e6465725f696402222300929b74c0";
        const BASE_SPRING_SHA256: &str =
            "1e8dc373249387ddda3ea95ec1dd7f6e037b700e2162c4f0f772bc75ebc91416";

        let encoded = SlotMap::spring().encode().expect("encode spring");
        assert_eq!(encoded.len(), 630);
        let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        let sha: String = Sha256::digest(&encoded)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, BASE_SPRING_HEX);
        assert_eq!(sha, BASE_SPRING_SHA256);
        assert_eq!(
            SlotMap::decode_exact(&encoded).expect("decode spring"),
            SlotMap::spring()
        );

        // Retuning a module table's L1 cache policy MUST NOT change persisted `slot_map:v1` bytes
        // or trigger a layout mismatch on open.
        let bypass = SlotMap::from_declarations(&[
            ModuleTableDeclaration::new("test_v0_state"),
            ModuleTableDeclaration::new("test_v0_hot"),
        ])
        .expect("bypass map");
        let opted_in = SlotMap::from_declarations(&[
            ModuleTableDeclaration::new("test_v0_state").with_l1_point_lookup_cache(),
            ModuleTableDeclaration::new("test_v0_hot").with_l1_point_lookup_cache(),
        ])
        .expect("opted-in map");
        assert_eq!(bypass, opted_in);
        assert_eq!(bypass.describe_mismatch(&opted_in), None);
        assert_eq!(
            bypass.encode().expect("encode bypass"),
            opted_in.encode().expect("encode opted-in")
        );
        // Runtime lookup still honors each declaration's own L1 cache policy.
        assert!(
            !bypass
                .resolve(64)
                .unwrap()
                .as_module()
                .unwrap()
                .l1_cache
                .caches_point_lookups()
        );
        assert!(
            opted_in
                .resolve(64)
                .unwrap()
                .as_module()
                .unwrap()
                .l1_cache
                .caches_point_lookups()
        );
    }
}
