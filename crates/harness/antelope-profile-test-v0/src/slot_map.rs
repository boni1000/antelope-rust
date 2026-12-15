//! Step 3 PR 5 module-table declarations and profile storage schema for the dev-only
//! `test_v0` protocol profile module.
//!
//! Exercises:
//! - Registry-assigned module slot IDs strictly above core range (`64`, `65`, never `0..=63`
//!   and never permanently retired slots `34`/`35`).
//! - L1 hot-row cache pass-through default ([`ModuleTableCachePolicy::Bypass`]) alongside an
//!   explicit point-lookup opt-in table ([`ModuleTableCachePolicy::PointLookupOptIn`]).
//! - Dynamic MDBX `max_tables` sizing (`core + 2` for `test_v0` vs `core + 0` for `spring`)
//!   and profile-declared MDBX storage options applied at database creation.

use antelope_node::{ModuleTableDeclaration, ProfileStorageOptions, ProfileStorageSchema};

/// Name of `test_v0`'s primary module table (default L1 pass-through `Bypass`, assigned slot `64`).
pub const TEST_V0_STATE_TABLE_NAME: &str = "test_v0_state";

/// Name of `test_v0`'s hot point-lookup module table (explicit L1 opt-in, assigned slot `65`).
pub const TEST_V0_HOT_LOOKUP_TABLE_NAME: &str = "test_v0_hot_lookup";

/// Expected core-registry-assigned slot ID for [`TEST_V0_STATE_TABLE_NAME`].
pub const TEST_V0_STATE_SLOT_ID: u8 = 64;

/// Expected core-registry-assigned slot ID for [`TEST_V0_HOT_LOOKUP_TABLE_NAME`].
pub const TEST_V0_HOT_LOOKUP_SLOT_ID: u8 = 65;

/// Module-owned physical storage tables declared by `test_v0`.
pub const TEST_V0_MODULE_TABLES: &[ModuleTableDeclaration] = &[
    ModuleTableDeclaration::new(TEST_V0_STATE_TABLE_NAME),
    ModuleTableDeclaration::new(TEST_V0_HOT_LOOKUP_TABLE_NAME).with_l1_point_lookup_cache(),
];

/// Profile-specific MDBX creation/open options declared by `test_v0`.
///
/// Sets an explicit `mdbx_txn_dp_limit` override while leaving `mdbx_page_size = None` so
/// cross-profile compatibility tests with default page sizes work cleanly; dedicated tests
/// also exercise custom creation `mdbx_page_size` and `mdbx_min_max_key_size_bytes` via
/// custom `ProfileModule` fixtures.
pub const TEST_V0_STORAGE_OPTIONS: ProfileStorageOptions = ProfileStorageOptions {
    mdbx_page_size: None,
    mdbx_min_max_key_size_bytes: None,
    mdbx_txn_dp_limit: Some(32_768),
};

/// Complete static storage schema registered by `test_v0` into `ProfileRegistry`.
pub const TEST_V0_STORAGE_SCHEMA: ProfileStorageSchema = ProfileStorageSchema {
    tables: TEST_V0_MODULE_TABLES,
    options: TEST_V0_STORAGE_OPTIONS,
};
