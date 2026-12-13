//! Wire `sysio` KV table storage engine (`kv_object` and `kv_index_object`) and
//! per-action iterator context (`KvIteratorContext`) covering all 22 Wire `kv_*`
//! database operations.
//!
//! Reference provenance: `Wire-Network/wire-sysio` commit
//! `6508c9e8f4044df8d5acb082a7af3be6a80cd9a0`:
//! - `libraries/chain/include/sysio/chain/config.hpp:117-125`
//! - `libraries/chain/include/sysio/chain/chain_config.hpp:163-176`
//! - `libraries/chain/chain_config.cpp:158-167`
//! - `libraries/chain/include/sysio/chain/kv_table_objects.hpp`
//! - `libraries/chain/include/sysio/chain/kv_context.hpp`
//! - `libraries/chain/webassembly/kv_database.cpp`
//! - `libraries/chain/apply_context.cpp:37-61, 1126-2521`
//!
//! Backed directly by [`ChainState`] slots [`StorageSlot::WireKv`] and
//! [`StorageSlot::WireKvIndex`], inheriting full 3-level nested undo/savepoint rollback,
//! reversible fork rollback + WAL spillover, and finalized backend persistence
//! (`MemBackend`, `RedbBackend`, `MdbxBackend`) with zero overhead on Spring chains
//! that never touch KV.

use thiserror::Error;

use crate::backend::FinalizedBackend;
use crate::ram::{wire_kv_index_object_ram, wire_kv_object_ram};
use crate::state::{ChainState, StackRamDeltas};
use crate::store::StateError;
use crate::tables::StorageSlot;

// ============================================================================
// Wire KV Consensus Constants (config.hpp:117-125, kv_context.hpp:40-85)
// ============================================================================

/// Maximum legal `table_id` accepted by `checked_table_id` (`kv_database.cpp:6-12`).
pub const KV_MAX_TABLE_ID: u32 = u16::MAX as u32;

/// Absolute governance ceiling for KV primary key length in bytes (`config::max_kv_key_size_limit`).
pub const KV_HARD_MAX_KEY_SIZE: u32 = 1024;

/// Absolute governance ceiling for KV secondary key length in bytes (`config::max_kv_key_size_limit`).
pub const KV_HARD_MAX_SECONDARY_KEY_SIZE: u32 = 1024;

/// Absolute governance ceiling for KV value length in bytes (`config::max_kv_value_size_limit`, 1 MiB).
pub const KV_HARD_MAX_VALUE_SIZE: u32 = 1024 * 1024;

/// Hardcoded per-pool maximum open KV iterators (`config::max_kv_iterators`).
///
/// Primary (`kv_it_*`) and secondary (`kv_idx_*`) pools are independent, so an action
/// may hold up to `1,024` open primary iterators and `1,024` open secondary iterators
/// simultaneously (`kv_context.hpp:355-358`).
pub const KV_HARD_MAX_ITERATORS: u32 = 1024;

/// Default active limit for KV primary key length in bytes (`config::default_max_kv_key_size`).
pub const KV_DEFAULT_MAX_KEY_SIZE: u32 = 256;

/// Default active limit for KV secondary key length in bytes (`config::default_max_kv_secondary_key_size`).
pub const KV_DEFAULT_MAX_SECONDARY_KEY_SIZE: u32 = 256;

/// Default active limit for KV value length in bytes (`config::default_max_kv_value_size`, 256 KiB).
pub const KV_DEFAULT_MAX_VALUE_SIZE: u32 = 256 * 1024;

/// Default active limit for open KV iterators per pool.
pub const KV_DEFAULT_MAX_ITERATORS: u32 = KV_HARD_MAX_ITERATORS;

/// Bit 16 handle tag marking secondary iterator handles (`kv_context.hpp:43`).
pub const KV_SECONDARY_HANDLE_TAG: u32 = 0x0001_0000;

/// Bits `0..=9` handle mask covering `0..1024` slot indices (`kv_context.hpp:44`).
pub const KV_HANDLE_SLOT_INDEX_MASK: u32 = 0x0000_03FF;

/// Reserved handle bits that must always be zero (`kv_context.hpp:45`).
pub const KV_HANDLE_RESERVED_MASK: u32 = !(KV_HANDLE_SLOT_INDEX_MASK | KV_SECONDARY_HANDLE_TAG);

/// Fixed 10-byte prefix length `(code: 8B BE, table_id: 2B BE)` for both Wire KV slots.
const KV_TABLE_PREFIX_LEN: usize = 10;

/// Maximum encoded B+tree key length in [`StorageSlot::WireKv`] (`10 + 1024`).
const WIRE_KV_MAX_ENCODED_KEY_LEN: usize = KV_TABLE_PREFIX_LEN + (KV_HARD_MAX_KEY_SIZE as usize);

/// Maximum encoded B+tree key length in [`StorageSlot::WireKvIndex`]
/// (`10 + 2 * 1024 + 2 + 1024 = 3084`).
pub const WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES: usize = KV_TABLE_PREFIX_LEN
    + (KV_HARD_MAX_SECONDARY_KEY_SIZE as usize) * 2
    + 2
    + (KV_HARD_MAX_KEY_SIZE as usize);

// ============================================================================
// Configuration, Errors & Row Types
// ============================================================================

/// Active Wire KV limits configured via on-chain `chain_config_v0`.
///
/// Every active limit is strictly bounded by the consensus hard ceilings
/// (`1..=1024` bytes for primary/secondary keys, `1..=1 MiB` for values,
/// `1..=1024` for open iterators per pool).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvLimits {
    /// Active maximum primary key length in bytes (default `256`, hard ceiling `1024`).
    pub max_key_size: u32,
    /// Active maximum value length in bytes (default `256 KiB`, hard ceiling `1 MiB`).
    pub max_value_size: u32,
    /// Active maximum secondary key length in bytes (default `256`, hard ceiling `1024`).
    pub max_secondary_key_size: u32,
    /// Active maximum open iterators per pool (default `1024`, hard ceiling `1024`).
    pub max_iterators: u32,
}

impl Default for KvLimits {
    fn default() -> Self {
        Self::wire_defaults()
    }
}

impl KvLimits {
    /// Returns Wire's default genesis active KV limits (`256 B` keys, `256 KiB` values, `1,024` iterators).
    #[must_use]
    pub const fn wire_defaults() -> Self {
        Self {
            max_key_size: KV_DEFAULT_MAX_KEY_SIZE,
            max_value_size: KV_DEFAULT_MAX_VALUE_SIZE,
            max_secondary_key_size: KV_DEFAULT_MAX_SECONDARY_KEY_SIZE,
            max_iterators: KV_DEFAULT_MAX_ITERATORS,
        }
    }

    /// Returns limits set to the absolute consensus hard ceilings (`1024 B` keys, `1 MiB` values, `1,024` iterators).
    #[must_use]
    pub const fn hard_ceilings() -> Self {
        Self {
            max_key_size: KV_HARD_MAX_KEY_SIZE,
            max_value_size: KV_HARD_MAX_VALUE_SIZE,
            max_secondary_key_size: KV_HARD_MAX_SECONDARY_KEY_SIZE,
            max_iterators: KV_HARD_MAX_ITERATORS,
        }
    }

    /// Validates that every active limit falls within `1..=hard_ceiling` (`chain_config.cpp:158-167`).
    pub fn validate(&self) -> Result<(), KvError> {
        if self.max_key_size == 0 || self.max_key_size > KV_HARD_MAX_KEY_SIZE {
            return Err(KvError::InvalidLimits {
                field: "max_key_size",
                value: self.max_key_size,
                max: KV_HARD_MAX_KEY_SIZE,
            });
        }
        if self.max_value_size == 0 || self.max_value_size > KV_HARD_MAX_VALUE_SIZE {
            return Err(KvError::InvalidLimits {
                field: "max_value_size",
                value: self.max_value_size,
                max: KV_HARD_MAX_VALUE_SIZE,
            });
        }
        if self.max_secondary_key_size == 0
            || self.max_secondary_key_size > KV_HARD_MAX_SECONDARY_KEY_SIZE
        {
            return Err(KvError::InvalidLimits {
                field: "max_secondary_key_size",
                value: self.max_secondary_key_size,
                max: KV_HARD_MAX_SECONDARY_KEY_SIZE,
            });
        }
        if self.max_iterators == 0 || self.max_iterators > KV_HARD_MAX_ITERATORS {
            return Err(KvError::InvalidLimits {
                field: "max_iterators",
                value: self.max_iterators,
                max: KV_HARD_MAX_ITERATORS,
            });
        }
        Ok(())
    }

    #[inline]
    const fn effective_max_key_size(&self) -> usize {
        if self.max_key_size < KV_HARD_MAX_KEY_SIZE {
            self.max_key_size as usize
        } else {
            KV_HARD_MAX_KEY_SIZE as usize
        }
    }

    #[inline]
    const fn effective_max_value_size(&self) -> usize {
        if self.max_value_size < KV_HARD_MAX_VALUE_SIZE {
            self.max_value_size as usize
        } else {
            KV_HARD_MAX_VALUE_SIZE as usize
        }
    }

    #[inline]
    const fn effective_max_secondary_key_size(&self) -> usize {
        if self.max_secondary_key_size < KV_HARD_MAX_SECONDARY_KEY_SIZE {
            self.max_secondary_key_size as usize
        } else {
            KV_HARD_MAX_SECONDARY_KEY_SIZE as usize
        }
    }

    #[inline]
    const fn effective_max_iterators(&self) -> usize {
        if self.max_iterators < KV_HARD_MAX_ITERATORS {
            self.max_iterators as usize
        } else {
            KV_HARD_MAX_ITERATORS as usize
        }
    }
}

/// Consensus-observable Wire KV iterator status (`kv_context.hpp:13-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum KvIteratorStatus {
    /// Iterator points to a valid live row (`0`).
    Ok = 0,
    /// Iterator is at the past-the-end position (`1`).
    End = 1,
    /// Iterator's current row was erased after positioning (`2`).
    Erased = 2,
}

impl KvIteratorStatus {
    /// Returns the exact Wire `int32_t` ABI status code (`0`, `1`, or `2`).
    #[inline]
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Structured errors returned by Wire KV operations, matching Wire C++ exception taxonomy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KvError {
    /// `table_id` exceeded `u16::MAX` (`65535`) (`kv_database.cpp:6-12`).
    #[error("table_id {table_id} exceeds maximum {KV_MAX_TABLE_ID}")]
    TableIdOutOfRange {
        /// Offending 32-bit table identifier.
        table_id: u32,
    },
    /// Attempted to mutate KV storage during a read-only transaction.
    #[error("cannot execute KV write `{op}` when executing a readonly transaction")]
    ReadOnly {
        /// Operation name.
        op: &'static str,
    },
    /// Primary key was empty (`0` bytes) on `kv_set` or `kv_erase`.
    #[error("KV key must not be empty")]
    EmptyKey,
    /// Primary key or iterator prefix exceeded its active or hard byte ceiling.
    #[error("KV key size {actual} exceeds maximum {limit}")]
    KeyTooLarge {
        /// Supplied key length in bytes.
        actual: usize,
        /// Enforced limit in bytes.
        limit: usize,
    },
    /// Secondary key exceeded its active or hard byte ceiling.
    #[error("KV secondary key size {actual} exceeds maximum {limit}")]
    SecondaryKeyTooLarge {
        /// Supplied secondary key length in bytes.
        actual: usize,
        /// Enforced limit in bytes.
        limit: usize,
    },
    /// Value payload exceeded its active or hard byte ceiling.
    #[error("KV value size {actual} exceeds maximum {limit}")]
    ValueTooLarge {
        /// Supplied value length in bytes.
        actual: usize,
        /// Enforced limit in bytes.
        limit: usize,
    },
    /// Attempted to insert a new KV row or secondary index entry with `payer == 0` (`same_payer`).
    #[error("must specify a valid account to pay for new record")]
    InvalidPayer,
    /// Target key or secondary index entry did not exist on erase/remove/update.
    #[error("KV key not found for {op}")]
    KeyNotFound {
        /// Operation name.
        op: &'static str,
    },
    /// Attempted to insert or move a secondary index entry onto an existing `(code, table_id, sec_key, pri_key)`.
    #[error("duplicate KV secondary index entry")]
    DuplicateKey,
    /// Fabricated, reserved-bit-set, wrong-pool, out-of-range, or destroyed iterator handle.
    #[error("invalid KV iterator handle: {reason}")]
    InvalidIterator {
        /// Diagnostic detail.
        reason: String,
    },
    /// Open iterator pool reached its configured limit (default `1,024`).
    #[error("exceeded maximum number of KV {pool} iterators ({limit})")]
    IteratorLimitExceeded {
        /// `"primary"` or `"secondary"`.
        pool: &'static str,
        /// Enforced per-pool cap.
        limit: usize,
    },
    /// Invalid [`KvLimits`] configuration (`0` or exceeding hard ceiling).
    #[error("invalid KV limit `{field}`: {value} (must be in 1..={max})")]
    InvalidLimits {
        /// Limit field name.
        field: &'static str,
        /// Offending value.
        value: u32,
        /// Absolute ceiling.
        max: u32,
    },
    /// Underlying [`ChainState`] backend error.
    #[error(transparent)]
    State(#[from] StateError),
}

/// Decoded Wire `kv_object` row (`kv_table_objects.hpp:44-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireKvRow {
    /// Contract account owning this row.
    pub code: u64,
    /// Table namespace (`0..=65535`).
    pub table_id: u16,
    /// Account billed for this row's RAM.
    pub payer: u64,
    /// Primary key bytes (`1..=1024`).
    pub key: Vec<u8>,
    /// Arbitrary value bytes (`0..=1 MiB`).
    pub value: Vec<u8>,
}

/// Decoded Wire `kv_index_object` row (`kv_table_objects.hpp:141-155`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireKvIndexRow {
    /// Contract account owning this index entry.
    pub code: u64,
    /// Secondary index namespace (`0..=65535`).
    pub table_id: u16,
    /// Account billed for this index entry's RAM.
    pub payer: u64,
    /// Secondary key bytes (`0..=1024`).
    pub sec_key: Vec<u8>,
    /// Primary key bytes (`0..=1024`).
    pub pri_key: Vec<u8>,
}

/// Result of [`KvIteratorContext::kv_set`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvSetResult {
    /// Value returned to WASM (`int64_t`): total billable bytes on insert, or
    /// `new_billable - old_billable` on update (`apply_context.cpp:1293, 1332`).
    pub ram_return_delta: i64,
    /// Exact ordered per-account RAM delta events (e.g., refund `old_payer`, charge `new_payer`).
    pub ram_deltas: StackRamDeltas,
}

/// Result of [`KvIteratorContext::kv_erase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvEraseResult {
    /// Value returned to WASM (`int64_t`): negative refunded RAM bytes (`-old_billable`).
    pub ram_return_delta: i64,
    /// Exact RAM refund delta attributed to the erased row's stored payer.
    pub ram_deltas: StackRamDeltas,
}

/// Result of an offset-based iterator slice read (`kv_it_key`, `kv_it_value`,
/// `kv_idx_key`, `kv_idx_primary_key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvReadSliceResult {
    /// Iterator status (`Ok`, `End`, or `Erased`).
    pub status: KvIteratorStatus,
    /// Full byte length of the stored key or value (`0` when `status != Ok`).
    pub actual_size: u32,
    /// Number of bytes written into the caller's destination buffer.
    pub copied: usize,
}

// ============================================================================
// Table ID, Handle & Canonical Order-Preserving Key Codecs
// ============================================================================

/// Validates that a raw `u32` WASM `table_id` fits in `u16` (`0..=65535`)
/// (`kv_database.cpp:6-12`).
#[inline]
pub const fn checked_table_id(table_id: u32) -> Result<u16, KvError> {
    if table_id > KV_MAX_TABLE_ID {
        return Err(KvError::TableIdOutOfRange { table_id });
    }
    Ok(table_id as u16)
}

#[inline]
const fn encode_table_prefix(code: u64, table_id: u16) -> [u8; KV_TABLE_PREFIX_LEN] {
    let c = code.to_be_bytes();
    let t = table_id.to_be_bytes();
    [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], t[0], t[1]]
}

#[inline]
const fn next_table_prefix(code: u64, table_id: u16) -> Option<[u8; KV_TABLE_PREFIX_LEN]> {
    if let Some(next_tid) = table_id.checked_add(1) {
        Some(encode_table_prefix(code, next_tid))
    } else if let Some(next_code) = code.checked_add(1) {
        Some(encode_table_prefix(next_code, 0))
    } else {
        None
    }
}

/// Encodes a primary `kv_object` B+tree key: `[code: 8B BE][table_id: 2B BE][key]`.
///
/// Exact byte-lexicographical ordering matches Wire's
/// `composite_key_compare<std::less<account_name>, std::less<uint16_t>, kv_key_less>`.
#[must_use]
pub fn encode_wire_kv_key(code: u64, table_id: u16, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KV_TABLE_PREFIX_LEN + key.len());
    out.extend_from_slice(&encode_table_prefix(code, table_id));
    out.extend_from_slice(key);
    out
}

/// Decodes a primary `kv_object` B+tree key into `(code, table_id, key)`.
#[must_use]
pub fn decode_wire_kv_key(bytes: &[u8]) -> Option<(u64, u16, &[u8])> {
    if bytes.len() < KV_TABLE_PREFIX_LEN {
        return None;
    }
    let code = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let table_id = u16::from_be_bytes(bytes[8..10].try_into().ok()?);
    Some((code, table_id, &bytes[10..]))
}

/// Encodes a primary `kv_object` B+tree value: `[payer: 8B LE][value]`.
#[must_use]
pub fn encode_wire_kv_value(payer: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    out.extend_from_slice(&payer.to_le_bytes());
    out.extend_from_slice(value);
    out
}

/// Decodes a primary `kv_object` B+tree value into `(payer, value)`.
#[must_use]
pub fn decode_wire_kv_value(bytes: &[u8]) -> Option<(u64, &[u8])> {
    if bytes.len() < 8 {
        return None;
    }
    let payer = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    Some((payer, &bytes[8..]))
}

/// Appends `sec_key` using an order-preserving `0x00`-escaped terminator encoding:
/// - each `0x00` inside `sec_key` is written as `[0x00, 0x01]`,
/// - every non-zero byte is written verbatim,
/// - terminated by `[0x00, 0x00]`.
///
/// This guarantees `encode(sec_a) || pri_a < encode(sec_b) || pri_b` if and only if
/// `(sec_a, pri_a) < (sec_b, pri_b)` lexicographically for ALL arbitrary byte slices
/// (including empty keys and embedded `0x00` / `0xFF` bytes).
#[inline]
fn push_escaped_sec_key(out: &mut Vec<u8>, sec_key: &[u8]) {
    for &b in sec_key {
        if b == 0x00 {
            out.push(0x00);
            out.push(0x01);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}

/// Encodes a secondary-index lookup prefix `(code, table_id, sec_key)` for exact
/// `lower_bound(code, table_id, sec_key)` seeks (smallest possible `pri_key` is empty).
#[must_use]
pub fn encode_wire_kv_index_sec_prefix(code: u64, table_id: u16, sec_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KV_TABLE_PREFIX_LEN + sec_key.len() + 2);
    out.extend_from_slice(&encode_table_prefix(code, table_id));
    push_escaped_sec_key(&mut out, sec_key);
    out
}

/// Encodes a bounded seek key strictly greater than every stored entry with `sec_key <= prefix`
/// and strictly less than every stored entry with `sec_key > prefix` (assuming all stored
/// `sec_key.len() <= prefix.len()`).
///
/// Used by `kv_idx_lower_bound` when the caller supplies a seek `sec_key` longer than
/// `KV_HARD_MAX_SECONDARY_KEY_SIZE` (`1024`), preserving exact lexicographical semantics
/// while bounding host memory allocation to `O(1024)`.
fn encode_wire_kv_index_sec_strict_after(code: u64, table_id: u16, prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KV_TABLE_PREFIX_LEN + prefix.len() + 2);
    out.extend_from_slice(&encode_table_prefix(code, table_id));
    for &b in prefix {
        if b == 0x00 {
            out.push(0x00);
            out.push(0x01);
        } else {
            out.push(b);
        }
    }
    // Stored entries with sec_key == prefix emit [0x00, 0x00] here; stored entries with
    // sec_key > prefix must differ strictly earlier (since stored len <= prefix.len()).
    out.push(0x00);
    out.push(0x01);
    out
}

/// Encodes a full `kv_index_object` B+tree key `(code, table_id, sec_key, pri_key)` in
/// exact Wire tuple lexicographical order.
#[must_use]
pub fn encode_wire_kv_index_key(
    code: u64,
    table_id: u16,
    sec_key: &[u8],
    pri_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(KV_TABLE_PREFIX_LEN + sec_key.len() + 2 + pri_key.len());
    out.extend_from_slice(&encode_table_prefix(code, table_id));
    push_escaped_sec_key(&mut out, sec_key);
    out.extend_from_slice(pri_key);
    out
}

/// Decodes a `kv_index_object` B+tree key into `(code, table_id, sec_key, pri_key)`.
#[must_use]
pub fn decode_wire_kv_index_key(bytes: &[u8]) -> Option<(u64, u16, Vec<u8>, &[u8])> {
    if bytes.len() < KV_TABLE_PREFIX_LEN + 2 {
        return None;
    }
    let code = u64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let table_id = u16::from_be_bytes(bytes[8..10].try_into().ok()?);
    let mut sec_key = Vec::new();
    let mut i = KV_TABLE_PREFIX_LEN;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x00 {
            let next = *bytes.get(i + 1)?;
            match next {
                0x00 => {
                    return Some((code, table_id, sec_key, &bytes[i + 2..]));
                }
                0x01 => {
                    sec_key.push(0x00);
                    i += 2;
                }
                _ => return None,
            }
        } else {
            sec_key.push(b);
            i += 1;
        }
    }
    None
}

/// Computes the lexicographic byte successor of `bytes`, returning `None` if `bytes` is
/// empty or consists solely of `0xFF` bytes (`apply_context.cpp:1154-1171`).
#[must_use]
pub fn byte_successor(bytes: &[u8]) -> Option<Vec<u8>> {
    for i in (0..bytes.len()).rev() {
        if bytes[i] < 0xFF {
            let mut out = bytes[..=i].to_vec();
            out[i] += 1;
            return Some(out);
        }
    }
    None
}

#[inline]
const fn kv_handle_is_secondary(handle: u32) -> bool {
    (handle & KV_SECONDARY_HANDLE_TAG) != 0
}

#[inline]
const fn kv_handle_slot_index(handle: u32) -> usize {
    (handle & KV_HANDLE_SLOT_INDEX_MASK) as usize
}

#[inline]
const fn kv_make_secondary_handle(slot_index: usize) -> u32 {
    (slot_index as u32) | KV_SECONDARY_HANDLE_TAG
}

fn validate_primary_handle(handle: u32, op: &'static str) -> Result<usize, KvError> {
    if (handle & KV_HANDLE_RESERVED_MASK) != 0 {
        return Err(KvError::InvalidIterator {
            reason: format!("KV iterator handle has reserved bits set: {handle}"),
        });
    }
    if kv_handle_is_secondary(handle) {
        return Err(KvError::InvalidIterator {
            reason: format!("{op} called on secondary iterator handle"),
        });
    }
    Ok(kv_handle_slot_index(handle))
}

fn validate_secondary_handle(handle: u32, op: &'static str) -> Result<usize, KvError> {
    if (handle & KV_HANDLE_RESERVED_MASK) != 0 {
        return Err(KvError::InvalidIterator {
            reason: format!("KV iterator handle has reserved bits set: {handle}"),
        });
    }
    if !kv_handle_is_secondary(handle) {
        return Err(KvError::InvalidIterator {
            reason: format!("{op} called on primary iterator handle"),
        });
    }
    Ok(kv_handle_slot_index(handle))
}

fn copy_slice_at_offset(data: &[u8], offset: u32, dest: &mut [u8]) -> KvReadSliceResult {
    let actual_size = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let off = offset as usize;
    let copied = if !dest.is_empty() && off < data.len() {
        let copy_len = dest.len().min(data.len() - off);
        dest[..copy_len].copy_from_slice(&data[off..off + copy_len]);
        copy_len
    } else {
        0
    };
    KvReadSliceResult {
        status: KvIteratorStatus::Ok,
        actual_size,
        copied,
    }
}

// ============================================================================
// Direct ChainState Wire KV Persistence & Inspection Helpers
// ============================================================================

impl<B: FinalizedBackend> ChainState<B> {
    /// Reads a Wire `kv_object` row directly by `(code, table_id, key)`.
    pub fn get_wire_kv_row(
        &self,
        code: u64,
        table_id: u16,
        key: &[u8],
    ) -> Result<Option<WireKvRow>, StateError> {
        let encoded_key = encode_wire_kv_key(code, table_id, key);
        self.with_slot_bytes(StorageSlot::WireKv, &encoded_key, |raw| {
            let (payer, val) = decode_wire_kv_value(raw).ok_or_else(|| {
                StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
            })?;
            Ok(WireKvRow {
                code,
                table_id,
                payer,
                key: key.to_vec(),
                value: val.to_vec(),
            })
        })
    }

    /// Inserts or replaces a Wire `kv_object` row directly (e.g., snapshot load or tests),
    /// enforcing hard key/value ceilings.
    pub fn put_wire_kv_row(&mut self, row: &WireKvRow) -> Result<(), KvError> {
        if row.key.is_empty() {
            return Err(KvError::EmptyKey);
        }
        if row.key.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Err(KvError::KeyTooLarge {
                actual: row.key.len(),
                limit: KV_HARD_MAX_KEY_SIZE as usize,
            });
        }
        if row.value.len() > KV_HARD_MAX_VALUE_SIZE as usize {
            return Err(KvError::ValueTooLarge {
                actual: row.value.len(),
                limit: KV_HARD_MAX_VALUE_SIZE as usize,
            });
        }
        let encoded_key = encode_wire_kv_key(row.code, row.table_id, &row.key);
        let encoded_val = encode_wire_kv_value(row.payer, &row.value);
        self.put_slot(StorageSlot::WireKv, encoded_key, encoded_val)?;
        Ok(())
    }

    /// Deletes a Wire `kv_object` row directly by `(code, table_id, key)`.
    pub fn delete_wire_kv_row(
        &mut self,
        code: u64,
        table_id: u16,
        key: &[u8],
    ) -> Result<bool, StateError> {
        let encoded_key = encode_wire_kv_key(code, table_id, key);
        self.delete_slot(StorageSlot::WireKv, &encoded_key)
    }

    /// Streams every live Wire `kv_object` row in canonical `(code, table_id, key)` order.
    pub fn for_each_wire_kv_row(
        &self,
        mut f: impl FnMut(WireKvRow) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        self.for_each_merged_in_slot(StorageSlot::WireKv, |k, v| {
            let (code, table_id, key) = decode_wire_kv_key(k).ok_or_else(|| {
                StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
            })?;
            let (payer, value) = decode_wire_kv_value(v).ok_or_else(|| {
                StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
            })?;
            f(WireKvRow {
                code,
                table_id,
                payer,
                key: key.to_vec(),
                value: value.to_vec(),
            })
        })
    }

    /// Reads the stored RAM payer of a Wire `kv_index_object` entry, if present.
    pub fn get_wire_kv_index_payer(
        &self,
        code: u64,
        table_id: u16,
        sec_key: &[u8],
        pri_key: &[u8],
    ) -> Result<Option<u64>, StateError> {
        let encoded_key = encode_wire_kv_index_key(code, table_id, sec_key, pri_key);
        self.with_slot_bytes(StorageSlot::WireKvIndex, &encoded_key, |raw| {
            let arr: [u8; 8] = raw.try_into().map_err(|_| {
                StateError::InvalidOperation("corrupt wire_kv_index payer encoding".to_owned())
            })?;
            Ok(u64::from_le_bytes(arr))
        })
    }

    /// Inserts or replaces a Wire `kv_index_object` row directly (e.g., snapshot load or tests),
    /// enforcing hard key ceilings.
    pub fn put_wire_kv_index_row(&mut self, row: &WireKvIndexRow) -> Result<(), KvError> {
        if row.sec_key.len() > KV_HARD_MAX_SECONDARY_KEY_SIZE as usize {
            return Err(KvError::SecondaryKeyTooLarge {
                actual: row.sec_key.len(),
                limit: KV_HARD_MAX_SECONDARY_KEY_SIZE as usize,
            });
        }
        if row.pri_key.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Err(KvError::KeyTooLarge {
                actual: row.pri_key.len(),
                limit: KV_HARD_MAX_KEY_SIZE as usize,
            });
        }
        let encoded_key =
            encode_wire_kv_index_key(row.code, row.table_id, &row.sec_key, &row.pri_key);
        self.put_slot(
            StorageSlot::WireKvIndex,
            encoded_key,
            row.payer.to_le_bytes().to_vec(),
        )?;
        Ok(())
    }

    /// Deletes a Wire `kv_index_object` entry directly.
    pub fn delete_wire_kv_index_row(
        &mut self,
        code: u64,
        table_id: u16,
        sec_key: &[u8],
        pri_key: &[u8],
    ) -> Result<bool, StateError> {
        let encoded_key = encode_wire_kv_index_key(code, table_id, sec_key, pri_key);
        self.delete_slot(StorageSlot::WireKvIndex, &encoded_key)
    }

    /// Streams every live Wire `kv_index_object` row in canonical `(code, table_id, sec_key, pri_key)` order.
    pub fn for_each_wire_kv_index_row(
        &self,
        mut f: impl FnMut(WireKvIndexRow) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        self.for_each_merged_in_slot(StorageSlot::WireKvIndex, |k, v| {
            let (code, table_id, sec_key, pri_key) =
                decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
            let payer_arr: [u8; 8] = v.try_into().map_err(|_| {
                StateError::InvalidOperation("corrupt wire_kv_index payer encoding".to_owned())
            })?;
            f(WireKvIndexRow {
                code,
                table_id,
                payer: u64::from_le_bytes(payer_arr),
                sec_key,
                pri_key: pri_key.to_vec(),
            })
        })
    }
}

// ============================================================================
// Per-Action KV Iterator Pools & All 22 Wire `kv_*` Operations
// ============================================================================

#[derive(Debug, Clone)]
struct KvPrimarySlot {
    in_use: bool,
    status: KvIteratorStatus,
    code: u64,
    table_id: u16,
    prefix: Vec<u8>,
    current_key: Vec<u8>,
}

impl KvPrimarySlot {
    fn empty() -> Self {
        Self {
            in_use: false,
            status: KvIteratorStatus::End,
            code: 0,
            table_id: 0,
            prefix: Vec::new(),
            current_key: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.status = KvIteratorStatus::End;
        self.code = 0;
        self.table_id = 0;
        self.prefix.clear();
        self.current_key.clear();
    }
}

#[derive(Debug, Clone)]
struct KvSecondarySlot {
    in_use: bool,
    status: KvIteratorStatus,
    code: u64,
    table_id: u16,
    current_sec_key: Vec<u8>,
    current_pri_key: Vec<u8>,
}

impl KvSecondarySlot {
    fn empty() -> Self {
        Self {
            in_use: false,
            status: KvIteratorStatus::End,
            code: 0,
            table_id: 0,
            current_sec_key: Vec::new(),
            current_pri_key: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.status = KvIteratorStatus::End;
        self.code = 0;
        self.table_id = 0;
        self.current_sec_key.clear();
        self.current_pri_key.clear();
    }
}

#[derive(Debug, Default)]
struct KvPrimaryIteratorPool {
    slots: Vec<KvPrimarySlot>,
    next_free: usize,
    active_count: usize,
}

impl KvPrimaryIteratorPool {
    fn allocate(
        &mut self,
        max_iterators: usize,
        code: u64,
        table_id: u16,
        prefix: &[u8],
    ) -> Result<usize, KvError> {
        if self.slots.len() < max_iterators {
            self.slots.resize_with(max_iterators, KvPrimarySlot::empty);
        }
        let idx = self.find_free(max_iterators)?;
        let slot = &mut self.slots[idx];
        slot.reset();
        slot.in_use = true;
        slot.code = code;
        slot.table_id = table_id;
        slot.prefix.extend_from_slice(prefix);
        self.active_count += 1;
        Ok(idx)
    }

    fn release(&mut self, slot_index: usize) -> Result<(), KvError> {
        let Some(slot) = self.slots.get_mut(slot_index) else {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        };
        if !slot.in_use {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        }
        slot.reset();
        slot.in_use = false;
        self.active_count -= 1;
        if slot_index < self.next_free {
            self.next_free = slot_index;
        }
        Ok(())
    }

    fn get(&self, slot_index: usize) -> Result<&KvPrimarySlot, KvError> {
        let Some(slot) = self.slots.get(slot_index) else {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        };
        if !slot.in_use {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        }
        Ok(slot)
    }

    fn get_mut(&mut self, slot_index: usize) -> Result<&mut KvPrimarySlot, KvError> {
        let Some(slot) = self.slots.get_mut(slot_index) else {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        };
        if !slot.in_use {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV primary iterator slot {slot_index}"),
            });
        }
        Ok(slot)
    }

    fn find_free(&mut self, max_iterators: usize) -> Result<usize, KvError> {
        for i in self.next_free..max_iterators {
            if !self.slots[i].in_use {
                self.next_free = i + 1;
                return Ok(i);
            }
        }
        Err(KvError::IteratorLimitExceeded {
            pool: "primary",
            limit: max_iterators,
        })
    }
}

#[derive(Debug, Default)]
struct KvSecondaryIteratorPool {
    slots: Vec<KvSecondarySlot>,
    next_free: usize,
    active_count: usize,
}

impl KvSecondaryIteratorPool {
    fn allocate(
        &mut self,
        max_iterators: usize,
        code: u64,
        table_id: u16,
    ) -> Result<usize, KvError> {
        if self.slots.len() < max_iterators {
            self.slots
                .resize_with(max_iterators, KvSecondarySlot::empty);
        }
        let idx = self.find_free(max_iterators)?;
        let slot = &mut self.slots[idx];
        slot.reset();
        slot.in_use = true;
        slot.code = code;
        slot.table_id = table_id;
        self.active_count += 1;
        Ok(idx)
    }

    fn release(&mut self, slot_index: usize) -> Result<(), KvError> {
        let Some(slot) = self.slots.get_mut(slot_index) else {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV secondary iterator slot {slot_index}"),
            });
        };
        if !slot.in_use {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV secondary iterator slot {slot_index}"),
            });
        }
        slot.reset();
        slot.in_use = false;
        self.active_count -= 1;
        if slot_index < self.next_free {
            self.next_free = slot_index;
        }
        Ok(())
    }

    fn get_mut(&mut self, slot_index: usize) -> Result<&mut KvSecondarySlot, KvError> {
        let Some(slot) = self.slots.get_mut(slot_index) else {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV secondary iterator slot {slot_index}"),
            });
        };
        if !slot.in_use {
            return Err(KvError::InvalidIterator {
                reason: format!("invalid KV secondary iterator slot {slot_index}"),
            });
        }
        Ok(slot)
    }

    fn find_free(&mut self, max_iterators: usize) -> Result<usize, KvError> {
        for i in self.next_free..max_iterators {
            if !self.slots[i].in_use {
                self.next_free = i + 1;
                return Ok(i);
            }
        }
        Err(KvError::IteratorLimitExceeded {
            pool: "secondary",
            limit: max_iterators,
        })
    }
}

/// Per-action Wire KV execution context owning isolated primary & secondary iterator pools
/// and enforcing receiver isolation, read-only guards, active limits, and hard ceilings
/// across all 22 Wire `kv_*` operations.
///
/// Construct one fresh [`KvIteratorContext`] per action execution to guarantee strict
/// cross-action handle isolation (handles allocated in one action are never valid in another).
#[derive(Debug)]
pub struct KvIteratorContext {
    receiver: u64,
    read_only: bool,
    limits: KvLimits,
    primary_pool: KvPrimaryIteratorPool,
    secondary_pool: KvSecondaryIteratorPool,
}

impl KvIteratorContext {
    /// Creates a new per-action [`KvIteratorContext`] after validating `limits`.
    pub fn new(receiver: u64, read_only: bool, limits: KvLimits) -> Result<Self, KvError> {
        limits.validate()?;
        Ok(Self {
            receiver,
            read_only,
            limits,
            primary_pool: KvPrimaryIteratorPool::default(),
            secondary_pool: KvSecondaryIteratorPool::default(),
        })
    }

    /// Creates a new per-action [`KvIteratorContext`] using Wire's default active limits
    /// (`256 B` keys, `256 KiB` values, `1,024` iterators).
    #[must_use]
    pub fn with_defaults(receiver: u64, read_only: bool) -> Self {
        Self {
            receiver,
            read_only,
            limits: KvLimits::wire_defaults(),
            primary_pool: KvPrimaryIteratorPool::default(),
            secondary_pool: KvSecondaryIteratorPool::default(),
        }
    }

    /// Updates active KV size limits in place without dropping live open iterators of the running action.
    pub fn update_limits(&mut self, limits: KvLimits) -> Result<(), KvError> {
        limits.validate()?;
        self.limits = limits;
        Ok(())
    }

    /// Returns the executing contract receiver account (`code` for all mutations).
    #[inline]
    #[must_use]
    pub const fn receiver(&self) -> u64 {
        self.receiver
    }

    /// Returns `true` if mutations are forbidden (read-only transaction).
    #[inline]
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the active [`KvLimits`] enforced by this context.
    #[inline]
    #[must_use]
    pub const fn limits(&self) -> &KvLimits {
        &self.limits
    }

    /// Number of currently live primary iterator handles in this action context.
    #[inline]
    #[must_use]
    pub const fn active_primary_iterators(&self) -> usize {
        self.primary_pool.active_count
    }

    /// Number of currently live secondary iterator handles in this action context.
    #[inline]
    #[must_use]
    pub const fn active_secondary_iterators(&self) -> usize {
        self.secondary_pool.active_count
    }

    // =========================================================================
    // Primary KV Operations (4): kv_set, kv_get, kv_erase, kv_contains
    // =========================================================================

    /// 1. `kv_set(table_id, payer, key, value) -> i64` (`apply_context.cpp:1176-1335`).
    ///
    /// Inserts or updates a row owned by `self.receiver` under `table_id`.
    /// - Rejects `table_id > 65535`, read-only transactions, empty keys (`0` bytes),
    ///   keys exceeding active/hard key limits, and values exceeding active/hard value limits.
    /// - `payer == 0` (`same_payer`) preserves the existing payer on update and is rejected
    ///   with [`KvError::InvalidPayer`] on insert.
    /// - On payer transfer, emits `(-old_billable)` to `old_payer` and `(+new_billable)` to
    ///   `payer`, returning `new_billable - old_billable`.
    pub fn kv_set<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        table_id: u32,
        payer: u64,
        key: &[u8],
        value: &[u8],
    ) -> Result<KvSetResult, KvError> {
        let tid = checked_table_id(table_id)?;
        if self.read_only {
            return Err(KvError::ReadOnly { op: "kv_set" });
        }
        if key.is_empty() {
            return Err(KvError::EmptyKey);
        }
        let max_key = self.limits.effective_max_key_size();
        if key.len() > max_key {
            return Err(KvError::KeyTooLarge {
                actual: key.len(),
                limit: max_key,
            });
        }
        let max_val = self.limits.effective_max_value_size();
        if value.len() > max_val {
            return Err(KvError::ValueTooLarge {
                actual: value.len(),
                limit: max_val,
            });
        }

        let encoded_key = encode_wire_kv_key(self.receiver, tid, key);
        let existing: Option<(u64, usize)> =
            state.with_slot_bytes(StorageSlot::WireKv, &encoded_key, |raw| {
                let (old_payer, old_val) = decode_wire_kv_value(raw).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
                })?;
                Ok((old_payer, old_val.len()))
            })?;

        let new_billable = wire_kv_object_ram(key.len(), value.len());
        let mut ram_deltas = StackRamDeltas::new();

        if let Some((old_payer, old_val_len)) = existing {
            let old_billable = wire_kv_object_ram(key.len(), old_val_len);
            let effective_payer = if payer == 0 { old_payer } else { payer };

            if effective_payer != old_payer {
                ram_deltas.push(old_payer, -old_billable);
                ram_deltas.push(effective_payer, new_billable);
            } else {
                let delta = new_billable - old_billable;
                ram_deltas.push(effective_payer, delta);
            }

            let encoded_val = encode_wire_kv_value(effective_payer, value);
            state.put_slot(StorageSlot::WireKv, encoded_key, encoded_val)?;

            Ok(KvSetResult {
                ram_return_delta: new_billable - old_billable,
                ram_deltas,
            })
        } else {
            if payer == 0 {
                return Err(KvError::InvalidPayer);
            }
            let encoded_val = encode_wire_kv_value(payer, value);
            state.put_slot(StorageSlot::WireKv, encoded_key, encoded_val)?;
            ram_deltas.push(payer, new_billable);

            Ok(KvSetResult {
                ram_return_delta: new_billable,
                ram_deltas,
            })
        }
    }

    /// 2. `kv_get(table_id, code, key, dest) -> i32` (`apply_context.cpp:1337-1364`).
    ///
    /// Returns `-1` if not found. Otherwise copies `min(dest.len(), value.len())` bytes
    /// into `dest` (when `dest` is non-empty) and returns `value.len() as i32`.
    pub fn kv_get<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        table_id: u32,
        code: u64,
        key: &[u8],
        dest: &mut [u8],
    ) -> Result<i32, KvError> {
        let tid = checked_table_id(table_id)?;
        if key.is_empty() || key.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Ok(-1);
        }
        let encoded_key = encode_wire_kv_key(code, tid, key);
        let res = state.with_slot_bytes(StorageSlot::WireKv, &encoded_key, |raw| {
            let (_payer, val) = decode_wire_kv_value(raw).ok_or_else(|| {
                StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
            })?;
            if !dest.is_empty() && !val.is_empty() {
                let copy_len = dest.len().min(val.len());
                dest[..copy_len].copy_from_slice(&val[..copy_len]);
            }
            Ok(val.len() as i32)
        })?;
        Ok(res.unwrap_or(-1))
    }

    /// 3. `kv_erase(table_id, key) -> i64` (`apply_context.cpp:1366-1405`).
    ///
    /// Erases a row owned by `self.receiver` under `table_id`, refunding `-old_billable`
    /// to its stored RAM payer and returning `-old_billable`.
    pub fn kv_erase<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        table_id: u32,
        key: &[u8],
    ) -> Result<KvEraseResult, KvError> {
        let tid = checked_table_id(table_id)?;
        if self.read_only {
            return Err(KvError::ReadOnly { op: "kv_erase" });
        }
        if key.is_empty() {
            return Err(KvError::EmptyKey);
        }
        if key.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Err(KvError::KeyNotFound { op: "kv_erase" });
        }

        let encoded_key = encode_wire_kv_key(self.receiver, tid, key);
        let existing: Option<(u64, usize)> =
            state.with_slot_bytes(StorageSlot::WireKv, &encoded_key, |raw| {
                let (payer, val) = decode_wire_kv_value(raw).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
                })?;
                Ok((payer, val.len()))
            })?;

        let Some((payer, val_len)) = existing else {
            return Err(KvError::KeyNotFound { op: "kv_erase" });
        };

        let delta = -wire_kv_object_ram(key.len(), val_len);
        state.delete_slot(StorageSlot::WireKv, &encoded_key)?;

        let mut ram_deltas = StackRamDeltas::new();
        ram_deltas.push(payer, delta);

        Ok(KvEraseResult {
            ram_return_delta: delta,
            ram_deltas,
        })
    }

    /// 4. `kv_contains(table_id, code, key) -> i32` (`apply_context.cpp:1407-1418`).
    ///
    /// Returns `1` if `(code, table_id, key)` exists, `0` otherwise.
    pub fn kv_contains<B: FinalizedBackend>(
        &self,
        state: &ChainState<B>,
        table_id: u32,
        code: u64,
        key: &[u8],
    ) -> Result<i32, KvError> {
        let tid = checked_table_id(table_id)?;
        if key.is_empty() || key.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Ok(0);
        }
        let encoded_key = encode_wire_kv_key(code, tid, key);
        Ok(i32::from(
            state.slot_exists(StorageSlot::WireKv, &encoded_key)?,
        ))
    }

    // =========================================================================
    // Primary KV Iterators (8): create, destroy, status, next, prev,
    //                           lower_bound, key, value
    // =========================================================================

    /// 5. `kv_it_create(table_id, code, prefix) -> u32` (`apply_context.cpp:1423-1460`).
    ///
    /// Prefix length is bounded by the absolute hard key ceiling (`1024` bytes), matching
    /// `kv_check_prefix_size` (`kv_context.hpp:163-172`).
    pub fn kv_it_create<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        table_id: u32,
        code: u64,
        prefix: &[u8],
    ) -> Result<u32, KvError> {
        let tid = checked_table_id(table_id)?;
        if prefix.len() > KV_HARD_MAX_KEY_SIZE as usize {
            return Err(KvError::KeyTooLarge {
                actual: prefix.len(),
                limit: KV_HARD_MAX_KEY_SIZE as usize,
            });
        }

        let slot_index =
            self.primary_pool
                .allocate(self.limits.effective_max_iterators(), code, tid, prefix)?;
        let seek_key = encode_wire_kv_key(code, tid, prefix);

        let found: Option<Vec<u8>> = state
            .with_lower_bound_slot(StorageSlot::WireKv, &seek_key, |k, _v| {
                let (c, t, row_key) = decode_wire_kv_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
                })?;
                if c == code && t == tid && row_key.starts_with(prefix) {
                    Ok(Some(row_key.to_vec()))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let slot = self.primary_pool.get_mut(slot_index)?;
        if let Some(row_key) = found {
            slot.status = KvIteratorStatus::Ok;
            slot.current_key = row_key;
        } else {
            slot.status = KvIteratorStatus::End;
        }

        Ok(slot_index as u32)
    }

    /// 6. `kv_it_destroy(handle)` (`apply_context.cpp:1462-1467`).
    pub fn kv_it_destroy(&mut self, handle: u32) -> Result<(), KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_destroy")?;
        self.primary_pool.release(slot_index)
    }

    /// 7. `kv_it_status(handle) -> KvIteratorStatus` (`apply_context.cpp:1469-1477`).
    pub fn kv_it_status(&self, handle: u32) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_status")?;
        Ok(self.primary_pool.get(slot_index)?.status)
    }

    /// 8. `kv_it_next(handle) -> KvIteratorStatus` (`apply_context.cpp:1479-1554`).
    pub fn kv_it_next<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
    ) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_next")?;
        let (code, tid, seek_key) = {
            let slot = self.primary_pool.get(slot_index)?;
            if slot.status == KvIteratorStatus::End {
                return Ok(KvIteratorStatus::End);
            }
            (
                slot.code,
                slot.table_id,
                encode_wire_kv_key(slot.code, slot.table_id, &slot.current_key),
            )
        };

        let prefix = self.primary_pool.get(slot_index)?.prefix.clone();
        let next_key: Option<Vec<u8>> = state
            .with_upper_bound_slot(StorageSlot::WireKv, &seek_key, |k, _v| {
                let (c, t, row_key) = decode_wire_kv_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
                })?;
                if c == code && t == tid && row_key.starts_with(&prefix) {
                    Ok(Some(row_key.to_vec()))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let slot = self.primary_pool.get_mut(slot_index)?;
        if let Some(row_key) = next_key {
            slot.status = KvIteratorStatus::Ok;
            slot.current_key = row_key;
        } else {
            slot.status = KvIteratorStatus::End;
            slot.current_key.clear();
        }
        Ok(slot.status)
    }

    /// 9. `kv_it_prev(handle) -> KvIteratorStatus` (`apply_context.cpp:1556-1677`).
    pub fn kv_it_prev<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
    ) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_prev")?;
        let (status, code, tid, prefix, current_key) = {
            let slot = self.primary_pool.get(slot_index)?;
            (
                slot.status,
                slot.code,
                slot.table_id,
                slot.prefix.clone(),
                slot.current_key.clone(),
            )
        };

        let upper_target: Vec<u8> = if status == KvIteratorStatus::End {
            if let Some(succ) = byte_successor(&prefix) {
                encode_wire_kv_key(code, tid, &succ)
            } else if let Some(next_prefix) = next_table_prefix(code, tid) {
                next_prefix.to_vec()
            } else {
                vec![0xFFu8; WIRE_KV_MAX_ENCODED_KEY_LEN + 1]
            }
        } else {
            encode_wire_kv_key(code, tid, &current_key)
        };

        let prev_key: Option<Vec<u8>> = state
            .with_prev_before_slot(StorageSlot::WireKv, &upper_target, |k, _v| {
                let (c, t, row_key) = decode_wire_kv_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
                })?;
                if c == code && t == tid && row_key.starts_with(&prefix) {
                    Ok(Some(row_key.to_vec()))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let slot = self.primary_pool.get_mut(slot_index)?;
        if let Some(row_key) = prev_key {
            slot.status = KvIteratorStatus::Ok;
            slot.current_key = row_key;
        } else {
            slot.status = KvIteratorStatus::End;
            slot.current_key.clear();
        }
        Ok(slot.status)
    }

    /// 10. `kv_it_lower_bound(handle, key) -> KvIteratorStatus` (`apply_context.cpp:1679-1725`).
    pub fn kv_it_lower_bound<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
        key: &[u8],
    ) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_lower_bound")?;
        let (code, tid, prefix) = {
            let slot = self.primary_pool.get(slot_index)?;
            (slot.code, slot.table_id, slot.prefix.clone())
        };

        // Bounded iteration: clamp seek key to >= prefix (`apply_context.cpp:1697`).
        let seek_slice = if key >= prefix.as_slice() {
            key
        } else {
            prefix.as_slice()
        };

        // Bound host-side allocation to <= KV_HARD_MAX_KEY_SIZE: since every stored key
        // has length <= 1024, `k >= seek_slice` for `seek_slice.len() > 1024` is
        // mathematically equivalent to `k > seek_slice[..1024]`.
        let found: Option<Vec<u8>> = if seek_slice.len() > KV_HARD_MAX_KEY_SIZE as usize {
            let clamped =
                encode_wire_kv_key(code, tid, &seek_slice[..KV_HARD_MAX_KEY_SIZE as usize]);
            state
                .with_upper_bound_slot(StorageSlot::WireKv, &clamped, |k, _v| {
                    let (c, t, row_key) = decode_wire_kv_key(k).ok_or_else(|| {
                        StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
                    })?;
                    if c == code && t == tid && row_key.starts_with(&prefix) {
                        Ok(Some(row_key.to_vec()))
                    } else {
                        Ok(None)
                    }
                })?
                .flatten()
        } else {
            let seek_key = encode_wire_kv_key(code, tid, seek_slice);
            state
                .with_lower_bound_slot(StorageSlot::WireKv, &seek_key, |k, _v| {
                    let (c, t, row_key) = decode_wire_kv_key(k).ok_or_else(|| {
                        StateError::InvalidOperation("corrupt wire_kv key encoding".to_owned())
                    })?;
                    if c == code && t == tid && row_key.starts_with(&prefix) {
                        Ok(Some(row_key.to_vec()))
                    } else {
                        Ok(None)
                    }
                })?
                .flatten()
        };

        let slot = self.primary_pool.get_mut(slot_index)?;
        if let Some(row_key) = found {
            slot.status = KvIteratorStatus::Ok;
            slot.current_key = row_key;
        } else {
            slot.status = KvIteratorStatus::End;
            slot.current_key.clear();
        }
        Ok(slot.status)
    }

    /// 11. `kv_it_key(handle, offset, dest) -> KvReadSliceResult` (`apply_context.cpp:1769-1810`).
    pub fn kv_it_key<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
        offset: u32,
        dest: &mut [u8],
    ) -> Result<KvReadSliceResult, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_key")?;
        let slot = self.primary_pool.get_mut(slot_index)?;
        if slot.status != KvIteratorStatus::Ok {
            return Ok(KvReadSliceResult {
                status: slot.status,
                actual_size: 0,
                copied: 0,
            });
        }

        let encoded_key = encode_wire_kv_key(slot.code, slot.table_id, &slot.current_key);
        if !state.slot_exists(StorageSlot::WireKv, &encoded_key)? {
            slot.status = KvIteratorStatus::Erased;
            return Ok(KvReadSliceResult {
                status: KvIteratorStatus::Erased,
                actual_size: 0,
                copied: 0,
            });
        }

        Ok(copy_slice_at_offset(&slot.current_key, offset, dest))
    }

    /// 12. `kv_it_value(handle, offset, dest) -> KvReadSliceResult` (`apply_context.cpp:1812-1853`).
    pub fn kv_it_value<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
        offset: u32,
        dest: &mut [u8],
    ) -> Result<KvReadSliceResult, KvError> {
        let slot_index = validate_primary_handle(handle, "kv_it_value")?;
        let slot = self.primary_pool.get_mut(slot_index)?;
        if slot.status != KvIteratorStatus::Ok {
            return Ok(KvReadSliceResult {
                status: slot.status,
                actual_size: 0,
                copied: 0,
            });
        }

        let encoded_key = encode_wire_kv_key(slot.code, slot.table_id, &slot.current_key);
        let res = state.with_slot_bytes(StorageSlot::WireKv, &encoded_key, |raw| {
            let (_payer, val) = decode_wire_kv_value(raw).ok_or_else(|| {
                StateError::InvalidOperation("corrupt wire_kv value encoding".to_owned())
            })?;
            Ok(copy_slice_at_offset(val, offset, dest))
        })?;

        if let Some(read_res) = res {
            Ok(read_res)
        } else {
            slot.status = KvIteratorStatus::Erased;
            Ok(KvReadSliceResult {
                status: KvIteratorStatus::Erased,
                actual_size: 0,
                copied: 0,
            })
        }
    }

    // =========================================================================
    // Secondary KV Index Operations (10): store, remove, update, find_secondary,
    //                                     lower_bound, next, prev, key,
    //                                     primary_key, destroy
    // =========================================================================

    /// 13. `kv_idx_store(payer, table_id, pri_key, sec_key)` (`apply_context.cpp:1858-1919`).
    ///
    /// Note: Matches upstream `Wire-Network/wire-sysio@6508c9e8` (`kv_database.cpp:94-99` and
    /// `apply_context.cpp:1858-1919`) — enforces `!read_only`, `sec_key <= max_secondary_key_size`,
    /// `pri_key <= max_key_size`, and `payer != 0`, while permitting 0-byte `sec_key` and 0-byte
    /// `pri_key`.
    pub fn kv_idx_store<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        payer: u64,
        table_id: u32,
        pri_key: &[u8],
        sec_key: &[u8],
    ) -> Result<StackRamDeltas, KvError> {
        let tid = checked_table_id(table_id)?;
        if self.read_only {
            return Err(KvError::ReadOnly { op: "kv_idx_store" });
        }
        let max_sec = self.limits.effective_max_secondary_key_size();
        if sec_key.len() > max_sec {
            return Err(KvError::SecondaryKeyTooLarge {
                actual: sec_key.len(),
                limit: max_sec,
            });
        }
        let max_pri = self.limits.effective_max_key_size();
        if pri_key.len() > max_pri {
            return Err(KvError::KeyTooLarge {
                actual: pri_key.len(),
                limit: max_pri,
            });
        }
        if payer == 0 {
            return Err(KvError::InvalidPayer);
        }

        let encoded_key = encode_wire_kv_index_key(self.receiver, tid, sec_key, pri_key);
        if state.slot_exists(StorageSlot::WireKvIndex, &encoded_key)? {
            return Err(KvError::DuplicateKey);
        }

        state.put_slot(
            StorageSlot::WireKvIndex,
            encoded_key,
            payer.to_le_bytes().to_vec(),
        )?;

        let billable = wire_kv_index_object_ram(sec_key.len(), pri_key.len());
        let mut ram_deltas = StackRamDeltas::new();
        ram_deltas.push(payer, billable);
        Ok(ram_deltas)
    }

    /// 14. `kv_idx_remove(table_id, pri_key, sec_key)` (`apply_context.cpp:1921-1956`).
    pub fn kv_idx_remove<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        table_id: u32,
        pri_key: &[u8],
        sec_key: &[u8],
    ) -> Result<StackRamDeltas, KvError> {
        let tid = checked_table_id(table_id)?;
        if self.read_only {
            return Err(KvError::ReadOnly {
                op: "kv_idx_remove",
            });
        }
        if pri_key.len() > KV_HARD_MAX_KEY_SIZE as usize
            || sec_key.len() > KV_HARD_MAX_SECONDARY_KEY_SIZE as usize
        {
            return Err(KvError::KeyNotFound {
                op: "kv_idx_remove",
            });
        }

        let encoded_key = encode_wire_kv_index_key(self.receiver, tid, sec_key, pri_key);
        let payer: Option<u64> =
            state.with_slot_bytes(StorageSlot::WireKvIndex, &encoded_key, |raw| {
                let arr: [u8; 8] = raw.try_into().map_err(|_| {
                    StateError::InvalidOperation("corrupt wire_kv_index payer encoding".to_owned())
                })?;
                Ok(u64::from_le_bytes(arr))
            })?;

        let Some(old_payer) = payer else {
            return Err(KvError::KeyNotFound {
                op: "kv_idx_remove",
            });
        };

        state.delete_slot(StorageSlot::WireKvIndex, &encoded_key)?;

        let delta = -wire_kv_index_object_ram(sec_key.len(), pri_key.len());
        let mut ram_deltas = StackRamDeltas::new();
        ram_deltas.push(old_payer, delta);
        Ok(ram_deltas)
    }

    /// 15. `kv_idx_update(payer, table_id, pri_key, old_sec_key, new_sec_key)` (`apply_context.cpp:1958-2064`).
    pub fn kv_idx_update<B: FinalizedBackend>(
        &mut self,
        state: &mut ChainState<B>,
        payer: u64,
        table_id: u32,
        pri_key: &[u8],
        old_sec_key: &[u8],
        new_sec_key: &[u8],
    ) -> Result<StackRamDeltas, KvError> {
        let tid = checked_table_id(table_id)?;
        if self.read_only {
            return Err(KvError::ReadOnly {
                op: "kv_idx_update",
            });
        }
        let max_sec = self.limits.effective_max_secondary_key_size();
        if new_sec_key.len() > max_sec {
            return Err(KvError::SecondaryKeyTooLarge {
                actual: new_sec_key.len(),
                limit: max_sec,
            });
        }
        if pri_key.len() > KV_HARD_MAX_KEY_SIZE as usize
            || old_sec_key.len() > KV_HARD_MAX_SECONDARY_KEY_SIZE as usize
        {
            return Err(KvError::KeyNotFound {
                op: "kv_idx_update",
            });
        }

        let old_encoded = encode_wire_kv_index_key(self.receiver, tid, old_sec_key, pri_key);
        let old_payer_opt: Option<u64> =
            state.with_slot_bytes(StorageSlot::WireKvIndex, &old_encoded, |raw| {
                let arr: [u8; 8] = raw.try_into().map_err(|_| {
                    StateError::InvalidOperation("corrupt wire_kv_index payer encoding".to_owned())
                })?;
                Ok(u64::from_le_bytes(arr))
            })?;

        let Some(old_payer) = old_payer_opt else {
            return Err(KvError::KeyNotFound {
                op: "kv_idx_update",
            });
        };

        let effective_payer = if payer == 0 { old_payer } else { payer };
        let new_encoded = encode_wire_kv_index_key(self.receiver, tid, new_sec_key, pri_key);

        if new_sec_key != old_sec_key
            && state.slot_exists(StorageSlot::WireKvIndex, &new_encoded)?
        {
            return Err(KvError::DuplicateKey);
        }

        let old_billable = wire_kv_index_object_ram(old_sec_key.len(), pri_key.len());
        let new_billable = wire_kv_index_object_ram(new_sec_key.len(), pri_key.len());
        let mut ram_deltas = StackRamDeltas::new();

        if effective_payer != old_payer {
            ram_deltas.push(old_payer, -old_billable);
            ram_deltas.push(effective_payer, new_billable);
        } else {
            ram_deltas.push(effective_payer, new_billable - old_billable);
        }

        if new_sec_key != old_sec_key {
            state.delete_slot(StorageSlot::WireKvIndex, &old_encoded)?;
        }
        state.put_slot(
            StorageSlot::WireKvIndex,
            new_encoded,
            effective_payer.to_le_bytes().to_vec(),
        )?;

        Ok(ram_deltas)
    }

    /// 16. `kv_idx_find_secondary(code, table_id, sec_key) -> i32` (`apply_context.cpp:2066-2107`).
    ///
    /// Returns `-1` without allocating an iterator slot when no entry matches `sec_key`.
    /// Otherwise allocates a secondary iterator handle positioned at the smallest `pri_key`
    /// for `(code, table_id, sec_key)`.
    pub fn kv_idx_find_secondary<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        code: u64,
        table_id: u32,
        sec_key: &[u8],
    ) -> Result<i32, KvError> {
        let tid = checked_table_id(table_id)?;
        if sec_key.len() > KV_HARD_MAX_SECONDARY_KEY_SIZE as usize {
            return Ok(-1);
        }
        let seek_prefix = encode_wire_kv_index_sec_prefix(code, tid, sec_key);
        let found: Option<(Vec<u8>, Vec<u8>)> = state
            .with_lower_bound_slot(StorageSlot::WireKvIndex, &seek_prefix, |k, _v| {
                let (c, t, sk, pk) = decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
                if c == code && t == tid && sk.as_slice() == sec_key {
                    Ok(Some((sk, pk.to_vec())))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let Some((sk, pk)) = found else {
            return Ok(-1);
        };

        let slot_index =
            self.secondary_pool
                .allocate(self.limits.effective_max_iterators(), code, tid)?;
        let slot = self.secondary_pool.get_mut(slot_index)?;
        slot.status = KvIteratorStatus::Ok;
        slot.current_sec_key = sk;
        slot.current_pri_key = pk;
        Ok(kv_make_secondary_handle(slot_index) as i32)
    }

    /// 17. `kv_idx_lower_bound(code, table_id, sec_key) -> i32` (`apply_context.cpp:2109-2177`).
    ///
    /// - If an entry exists in `(code, table_id)` with `entry.sec_key >= sec_key`: allocates
    ///   a secondary handle in `Ok` state.
    /// - If no such entry exists, checks whether `(code, table_id)` contains any rows at all:
    ///   - Non-empty table: allocates a secondary handle in `End` state (supports `kv_idx_prev`).
    ///   - Empty table: returns `-1` without allocating an iterator slot.
    pub fn kv_idx_lower_bound<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        code: u64,
        table_id: u32,
        sec_key: &[u8],
    ) -> Result<i32, KvError> {
        let tid = checked_table_id(table_id)?;
        let seek_prefix = if sec_key.len() > KV_HARD_MAX_SECONDARY_KEY_SIZE as usize {
            encode_wire_kv_index_sec_strict_after(
                code,
                tid,
                &sec_key[..KV_HARD_MAX_SECONDARY_KEY_SIZE as usize],
            )
        } else {
            encode_wire_kv_index_sec_prefix(code, tid, sec_key)
        };
        let found: Option<(Vec<u8>, Vec<u8>)> = state
            .with_lower_bound_slot(StorageSlot::WireKvIndex, &seek_prefix, |k, _v| {
                let (c, t, sk, pk) = decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
                if c == code && t == tid {
                    Ok(Some((sk, pk.to_vec())))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        if let Some((sk, pk)) = found {
            let slot_index =
                self.secondary_pool
                    .allocate(self.limits.effective_max_iterators(), code, tid)?;
            let slot = self.secondary_pool.get_mut(slot_index)?;
            slot.status = KvIteratorStatus::Ok;
            slot.current_sec_key = sk;
            slot.current_pri_key = pk;
            return Ok(kv_make_secondary_handle(slot_index) as i32);
        }

        // Seek missed inside (code, table_id). Check whether prev(seek_prefix) belongs to (code, table_id).
        let table_has_rows: bool = state
            .with_prev_before_slot(StorageSlot::WireKvIndex, &seek_prefix, |k, _v| {
                let (c, t, _sk, _pk) = decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
                Ok(c == code && t == tid)
            })?
            .unwrap_or(false);

        if table_has_rows {
            let slot_index =
                self.secondary_pool
                    .allocate(self.limits.effective_max_iterators(), code, tid)?;
            let slot = self.secondary_pool.get_mut(slot_index)?;
            slot.status = KvIteratorStatus::End;
            return Ok(kv_make_secondary_handle(slot_index) as i32);
        }

        Ok(-1)
    }

    /// 18. `kv_idx_next(handle) -> KvIteratorStatus` (`apply_context.cpp:2179-2267`).
    pub fn kv_idx_next<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
    ) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_secondary_handle(handle, "kv_idx_next")?;
        let (code, tid, seek_key) = {
            let slot = self.secondary_pool.get_mut(slot_index)?;
            if slot.status == KvIteratorStatus::End {
                return Ok(KvIteratorStatus::End);
            }
            (
                slot.code,
                slot.table_id,
                encode_wire_kv_index_key(
                    slot.code,
                    slot.table_id,
                    &slot.current_sec_key,
                    &slot.current_pri_key,
                ),
            )
        };

        let next_entry: Option<(Vec<u8>, Vec<u8>)> = state
            .with_upper_bound_slot(StorageSlot::WireKvIndex, &seek_key, |k, _v| {
                let (c, t, sk, pk) = decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
                if c == code && t == tid {
                    Ok(Some((sk, pk.to_vec())))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let slot = self.secondary_pool.get_mut(slot_index)?;
        if let Some((sk, pk)) = next_entry {
            slot.status = KvIteratorStatus::Ok;
            slot.current_sec_key = sk;
            slot.current_pri_key = pk;
        } else {
            slot.status = KvIteratorStatus::End;
            slot.current_sec_key.clear();
            slot.current_pri_key.clear();
        }
        Ok(slot.status)
    }

    /// 19. `kv_idx_prev(handle) -> KvIteratorStatus` (`apply_context.cpp:2269-2386`).
    pub fn kv_idx_prev<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
    ) -> Result<KvIteratorStatus, KvError> {
        let slot_index = validate_secondary_handle(handle, "kv_idx_prev")?;
        let (status, code, tid, current_sec, current_pri) = {
            let slot = self.secondary_pool.get_mut(slot_index)?;
            (
                slot.status,
                slot.code,
                slot.table_id,
                slot.current_sec_key.clone(),
                slot.current_pri_key.clone(),
            )
        };

        let upper_target: Vec<u8> = if status == KvIteratorStatus::End {
            if let Some(next_prefix) = next_table_prefix(code, tid) {
                next_prefix.to_vec()
            } else {
                vec![0xFFu8; WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES + 1]
            }
        } else {
            encode_wire_kv_index_key(code, tid, &current_sec, &current_pri)
        };

        let prev_entry: Option<(Vec<u8>, Vec<u8>)> = state
            .with_prev_before_slot(StorageSlot::WireKvIndex, &upper_target, |k, _v| {
                let (c, t, sk, pk) = decode_wire_kv_index_key(k).ok_or_else(|| {
                    StateError::InvalidOperation("corrupt wire_kv_index key encoding".to_owned())
                })?;
                if c == code && t == tid {
                    Ok(Some((sk, pk.to_vec())))
                } else {
                    Ok(None)
                }
            })?
            .flatten();

        let slot = self.secondary_pool.get_mut(slot_index)?;
        if let Some((sk, pk)) = prev_entry {
            slot.status = KvIteratorStatus::Ok;
            slot.current_sec_key = sk;
            slot.current_pri_key = pk;
        } else {
            slot.status = KvIteratorStatus::End;
            slot.current_sec_key.clear();
            slot.current_pri_key.clear();
        }
        Ok(slot.status)
    }

    /// 20. `kv_idx_key(handle, offset, dest) -> KvReadSliceResult` (`apply_context.cpp:2427-2468`).
    pub fn kv_idx_key<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
        offset: u32,
        dest: &mut [u8],
    ) -> Result<KvReadSliceResult, KvError> {
        let slot_index = validate_secondary_handle(handle, "kv_idx_key")?;
        let slot = self.secondary_pool.get_mut(slot_index)?;
        if slot.status != KvIteratorStatus::Ok {
            return Ok(KvReadSliceResult {
                status: slot.status,
                actual_size: 0,
                copied: 0,
            });
        }

        let encoded_key = encode_wire_kv_index_key(
            slot.code,
            slot.table_id,
            &slot.current_sec_key,
            &slot.current_pri_key,
        );
        if !state.slot_exists(StorageSlot::WireKvIndex, &encoded_key)? {
            slot.status = KvIteratorStatus::Erased;
            return Ok(KvReadSliceResult {
                status: KvIteratorStatus::Erased,
                actual_size: 0,
                copied: 0,
            });
        }

        Ok(copy_slice_at_offset(&slot.current_sec_key, offset, dest))
    }

    /// 21. `kv_idx_primary_key(handle, offset, dest) -> KvReadSliceResult` (`apply_context.cpp:2470-2512`).
    pub fn kv_idx_primary_key<B: FinalizedBackend>(
        &mut self,
        state: &ChainState<B>,
        handle: u32,
        offset: u32,
        dest: &mut [u8],
    ) -> Result<KvReadSliceResult, KvError> {
        let slot_index = validate_secondary_handle(handle, "kv_idx_primary_key")?;
        let slot = self.secondary_pool.get_mut(slot_index)?;
        if slot.status != KvIteratorStatus::Ok {
            return Ok(KvReadSliceResult {
                status: slot.status,
                actual_size: 0,
                copied: 0,
            });
        }

        let encoded_key = encode_wire_kv_index_key(
            slot.code,
            slot.table_id,
            &slot.current_sec_key,
            &slot.current_pri_key,
        );
        if !state.slot_exists(StorageSlot::WireKvIndex, &encoded_key)? {
            slot.status = KvIteratorStatus::Erased;
            return Ok(KvReadSliceResult {
                status: KvIteratorStatus::Erased,
                actual_size: 0,
                copied: 0,
            });
        }

        Ok(copy_slice_at_offset(&slot.current_pri_key, offset, dest))
    }

    /// 22. `kv_idx_destroy(handle)` (`apply_context.cpp:2514-2520`).
    pub fn kv_idx_destroy(&mut self, handle: u32) -> Result<(), KvError> {
        let slot_index = validate_secondary_handle(handle, "kv_idx_destroy")?;
        self.secondary_pool.release(slot_index)
    }
}
