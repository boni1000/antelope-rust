//! Scan-resistant, byte-budgeted 64-shard S3-FIFO L1 hot-row cache over a [`FinalizedBackend`].
//!
//! # Architecture & Safety Invariants
//!
//! - **Zero `unsafe` code (`#![forbid(unsafe_code)]`)** and zero external crate dependencies
//!   beyond `antelope-state`'s existing workspace dependencies.
//! - **Exclusive inner handle ownership:** [`CachedFinalizedBackend<B>`] owns the sole `B` handle
//!   with no public `inner()` or `into_inner()` escape hatch. Callers split it via
//!   [`CachedFinalizedBackend::into_split_handles`] into:
//!   - [`WriterFinalizedHandle<B>`] (non-`Clone`, passed to `ChainState`): routes every mutation
//!     (`apply_batch`, `apply_batch_refs`, `clear_all`, `begin_bulk_load`, `sync`) through the
//!     seqlock + synchronous write-through/invalidation path. Reads (`get`, `get_with_bytes`)
//!     **bypass L1 directly to `inner` by default** (`serve_writer_reads = false`) so consensus
//!     execution has zero Phase 1 L1 exposure. Opt-in `serve_writer_reads` and `shadow_verify`
//!     modes support the Phase 1B replay verification gate.
//!   - [`ReaderFinalizedHandle<B>`] (`Clone`, passed to off-thread read-only consumers such as
//!     `FinalizedReadView`, `DeepApiServer`, and `AccountQueryIndex`): serves eligible point reads
//!     (`get`, `get_with_bytes`) through the 64-shard S3-FIFO cache while obeying `FM-06`
//!     (`L1-01`) MVCC watermark isolation. Range/prefix scans always bypass L1 directly to `inner`,
//!     and all mutating methods fail closed with [`StateError::InvalidOperation`].
//! - **Airtight `FM-06` (`L1-01`) MVCC watermark isolation:**
//!   - Thread-local **LIFO stack** (`Vec<(u64, u64, Option<u64>)>`) pushed in `begin_read_scope()`
//!     and popped in reverse order strictly BEFORE dropping the inner MVCC `RO` transaction guard,
//!     preserving exact snapshot isolation across arbitrarily nested `begin_read_scope()` calls
//!     (and conservatively invalidating all remaining frames for that cache on any out-of-order
//!     non-top drop).
//!   - Monotonic seqlock `commit_gen: AtomicU64` (even = quiescent, odd = write in progress)
//!     double-checked with `Acquire` before shard read, after shard read, and under the shard write
//!     lock before miss admission.
//!   - **Mid-commit panic poison guard:** if a panic unwinds between the odd and even `commit_gen`
//!     transitions, `commit_gen` stays permanently odd, `poisoned` latches to `true`, a single
//!     `tracing::error!` is emitted, and every subsequent read permanently bypasses L1 to `inner`.
//! - **DoS & memory-bound hardening:**
//!   - Per-instance OS-seeded [`RandomState`] (SipHash-1-3) for shard selection and per-shard hash
//!     maps, comparing full `(StorageSlot, &[u8])` keys on lookup (64-bit hashes are stored ONLY
//!     in the bounded Ghost FIFO `G`).
//!   - **Negative-cache DoS defense:** 1-hit absent misses only record their 64-bit fingerprint in
//!     Ghost `G` and never enter `S` or `M`; `Absent` entries are admitted into `M` only after a
//!     Ghost hit (`>= 2` misses) and stay capped at `negative_pct` of the data budget (`0`
//!     disables negative caching).
//!   - Honest per-entry structural byte accounting (`Arc<[u8]>`, `Box<[u8]>`, `HashMap` bucket
//!     overhead, S3-FIFO queue slots), plus explicit reservation of Ghost FIFO `G` and the Top-64
//!     warm-contract sketch inside `capacity_bytes`, ensuring `resident_bytes <= capacity_bytes`
//!     at all times.

#![forbid(unsafe_code)]

use std::any::Any;
use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use antelope_primitives::Name;
use serde::{Deserialize, Serialize};

use crate::backend::{
    BulkLoadWriter, DurabilityMode, FinalizedBackend, MvccScanPage, MvccWatermark, SlotScanVisitor,
    SlotVisitor, StorageWriteOp,
};
use crate::slot_map::{ModuleTableCachePolicy, ResolvedSlot, SlotMap, SlotResolveError};
use crate::store::{KeyValuePair, StateError};
use crate::tables::{NUM_STORAGE_SLOTS, StorageSlot};

/// Number of cache-line-padded S3-FIFO shards (power of two).
pub const L1_NUM_SHARDS: usize = 64;

/// Default maximum `key.len() + value.len()` eligible for L1 caching (`64 KiB`).
pub const DEFAULT_L1_MAX_ENTRY_BYTES: usize = 64 * 1024;

/// Default maximum percentage of data budget usable for `Absent` negative entries (`15%`).
pub const DEFAULT_L1_NEGATIVE_PCT: u8 = 15;

/// Hard ceiling for `negative_pct` (`50%`).
pub const MAX_L1_NEGATIVE_PCT: u8 = 50;

/// Maximum number of hot contracts tracked in the Top-K warm-contract sketch.
pub const L1_WARM_CONTRACTS_CAP: usize = 64;

/// Per-shard sampling stride for [`WarmContractSketch`] updates (`1` in `64`, power of two).
///
/// Call `#0` on each shard (`prev == 0`) always samples, then calls `#1..#63` skip the sketch's
/// `try_lock` and `Instant::now()` checks completely, reducing sketch overhead by 98.4% under
/// steady-state traffic while keeping Top-N warm contract ranking accurate and letting single-read
/// callers populate warm contracts immediately.
pub const L1_WARM_SKETCH_SAMPLE_STRIDE: u64 = 64;

/// All 13 physical [`StorageSlot`]s eligible for L1 point-lookup caching.
pub const CACHEABLE_SLOTS: [StorageSlot; 13] = [
    StorageSlot::Account,
    StorageSlot::AccountMetadata,
    StorageSlot::TableId,
    StorageSlot::KeyValue,
    StorageSlot::Index64,
    StorageSlot::Index128,
    StorageSlot::Index256,
    StorageSlot::IndexDouble,
    StorageSlot::IndexLongDouble,
    StorageSlot::Permission,
    StorageSlot::PermissionLink,
    StorageSlot::ResourceLimits,
    StorageSlot::ResourceUsage,
];

/// Compact count of cacheable [`StorageSlot`]s (`13`).
pub const NUM_CACHEABLE_SLOTS: usize = CACHEABLE_SLOTS.len();

const CACHEABLE_SLOT_LUT: [u8; NUM_STORAGE_SLOTS] = {
    let mut lut = [u8::MAX; NUM_STORAGE_SLOTS];
    let mut i = 0;
    while i < NUM_CACHEABLE_SLOTS {
        let slot_idx = CACHEABLE_SLOTS[i] as usize;
        assert!(
            lut[slot_idx] == u8::MAX,
            "duplicate entry in CACHEABLE_SLOTS"
        );
        lut[slot_idx] = i as u8;
        i += 1;
    }
    lut
};

const _: () = {
    assert!(L1_WARM_SKETCH_SAMPLE_STRIDE.is_power_of_two());
    assert!(NUM_CACHEABLE_SLOTS < u8::MAX as usize);
    let mut i = 0;
    while i < NUM_CACHEABLE_SLOTS {
        let slot = CACHEABLE_SLOTS[i];
        match cacheable_slot_index(slot) {
            Some(idx) => assert!(idx == i),
            None => panic!("CACHEABLE_SLOTS entry missing from cacheable_slot_index"),
        }
        i += 1;
    }
};

/// Fixed memory budget reserved inside `capacity_bytes` for the Top-64 Space-Saving warm-contract
/// sketch (`64` entries + index map + struct metadata <= `4 KiB`).
const WARM_SKETCH_RESERVED_BYTES: usize = 4096;

/// Exponential decay cadence for the Top-64 warm-contract sketch (`weight *= 7 / 8` every 60 s).
const WARM_SKETCH_DECAY_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum `get_with_bytes` hit payload copied onto the stack before falling back to a `Vec<u8>`,
/// avoiding heap allocation on the common Antelope row path while never holding shard locks during
/// user callbacks.
const STACK_HIT_COPY_CAP: usize = 1024;

/// Accounted bytes per Ghost FIFO fingerprint (`VecDeque<u64>` ring headroom + `HashSet<u64>`
/// bucket and power-of-2 load-factor headroom).
const GHOST_ENTRY_BYTES: usize = 56;

/// Honest structural byte overhead for a `Live` entry on 64-bit hosts:
/// `Arc<[u8]>` refcount header (16 B)
/// + `HashMap<CacheKey, CacheEntry>` bucket with worst-case power-of-2 load headroom (~2.25x)
/// + `VecDeque<(CacheKey, u64)>` queue slot with worst-case power-of-2 ring headroom (2x).
const LIVE_ENTRY_OVERHEAD_BYTES: usize = 16
    + ((std::mem::size_of::<CacheKey>() + std::mem::size_of::<CacheEntry>() + 1) * 9) / 4
    + std::mem::size_of::<(CacheKey, u64)>() * 2;

/// Honest structural byte overhead for an `Absent` tombstone entry (no value heap allocation,
/// plus one `absent_q` ring slot for `O(1)` negative-cap eviction).
const ABSENT_ENTRY_OVERHEAD_BYTES: usize = 16
    + ((std::mem::size_of::<CacheKey>() + std::mem::size_of::<CacheEntry>() + 1) * 9) / 4
    + std::mem::size_of::<(CacheKey, u64)>() * 4;

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread monotonic sequence number uniquely identifying each `begin_read_scope()` frame
    /// so even out-of-order guard drops remove the exact frame cleanly (`O(1)` in normal LIFO).
    static NEXT_SCOPE_SEQ: Cell<u64> = const { Cell::new(1) };

    /// LIFO stack of active `begin_read_scope()` pins `(scope_seq, cache_id, pinned_commit_gen)`
    /// on this thread.
    ///
    /// - `Some(pg)`: inner MVCC `RO` snapshot was proven to open cleanly at quiescent even generation `pg`.
    /// - `None`: a write was in flight or raced while opening the inner `RO` snapshot (conservative bypass).
    static READ_SCOPE_STACK: RefCell<Vec<(u64, u64, Option<u64>)>> = const { RefCell::new(Vec::new()) };
}

/// Maps a [`StorageSlot`] to its compact `0..NUM_CACHEABLE_SLOTS` counter index (`None` for
/// excluded slots), matching [`CACHEABLE_SLOTS`] 1:1 via a single branch-minimal LUT load.
#[inline]
#[must_use]
pub const fn cacheable_slot_index(slot: StorageSlot) -> Option<usize> {
    let idx = CACHEABLE_SLOT_LUT[slot as usize];
    if idx == u8::MAX {
        None
    } else {
        Some(idx as usize)
    }
}

/// Returns `true` iff `slot` is eligible for L1 point-lookup caching.
///
/// Explicitly excludes `Code` (multi-MB WASM blobs already cached by `WasmModuleCache`),
/// `SnapshotMeta` (watermark keys always read via MVCC `RO` txn), `BlockState`,
/// `Transaction` / `TransactionByExpiration` (write-once/expire-once dedup keys), and
/// secondary range index slots (`27..=31`).
#[inline]
#[must_use]
pub const fn is_slot_cacheable(slot: StorageSlot) -> bool {
    cacheable_slot_index(slot).is_some()
}

/// Returns `true` iff a slot resolved through [`SlotMap::resolve`] is eligible for L1
/// point-lookup caching.
///
/// - Core [`StorageSlot`]s preserve the exact fixed-array [`CACHEABLE_SLOT_LUT`] allowlist.
/// - Module-owned tables default to L1 pass-through ([`ModuleTableCachePolicy::Bypass`]) and
///   are eligible ONLY when explicitly opted in via [`ModuleTableCachePolicy::PointLookupOptIn`].
#[inline]
#[must_use]
pub const fn is_resolved_slot_cacheable(slot: ResolvedSlot<'_>) -> bool {
    match slot {
        ResolvedSlot::Core(core_slot) => is_slot_cacheable(core_slot),
        ResolvedSlot::Module(entry) => {
            matches!(entry.l1_cache, ModuleTableCachePolicy::PointLookupOptIn)
        }
    }
}

/// Extracts the big-endian `code: u64` contract account from eligible contract-table keys
/// (`KeyValue`, `TableId`, and primary `Index64..=IndexLongDouble`).
#[inline]
fn extract_contract_code(slot: StorageSlot, key: &[u8]) -> Option<u64> {
    match slot {
        StorageSlot::TableId
        | StorageSlot::KeyValue
        | StorageSlot::Index64
        | StorageSlot::Index128
        | StorageSlot::Index256
        | StorageSlot::IndexDouble
        | StorageSlot::IndexLongDouble => {
            if key.len() < 8 {
                return None;
            }
            let code = u64::from_be_bytes([
                key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
            ]);
            (code != 0).then_some(code)
        }
        _ => None,
    }
}

/// Configuration for [`CachedFinalizedBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1CacheConfig {
    /// Total hard resident RAM budget in bytes (including entry payloads, per-entry structural
    /// overhead, S3-FIFO queues, Ghost FIFO `G`, and the Top-64 warm-contract sketch).
    pub capacity_bytes: usize,
    /// Maximum `key.len() + value.len()` eligible for L1 caching (default `65536` = 64 KiB).
    pub max_entry_bytes: usize,
    /// Maximum percentage (`0..=50`) of the shard data budget usable for Ghost-gated `Absent`
    /// negative entries (`0` disables negative caching).
    pub negative_pct: u8,
    /// Whether [`WriterFinalizedHandle`] point reads (`get`, `get_with_bytes`) are served through
    /// L1. Defaults to `false` (Phase 1: zero consensus-path exposure).
    #[serde(default)]
    pub serve_writer_reads: bool,
    /// Phase 1B replay verification mode: when `true`, [`WriterFinalizedHandle`] reads both L1
    /// and `inner`, compares byte-for-byte, and on any discrepancy logs an error, increments
    /// `shadow_mismatches_total`, permanently poisons L1 into bypass mode, and returns `inner`'s
    /// authoritative value (`Ok(inner_val)`) so block application is never halted.
    #[serde(default)]
    pub shadow_verify: bool,
}

impl Default for L1CacheConfig {
    fn default() -> Self {
        Self {
            capacity_bytes: 0,
            max_entry_bytes: DEFAULT_L1_MAX_ENTRY_BYTES,
            negative_pct: DEFAULT_L1_NEGATIVE_PCT,
            serve_writer_reads: false,
            shadow_verify: false,
        }
    }
}

impl L1CacheConfig {
    /// Constructs a Phase 1 read-tier L1 cache configuration with the given byte budget and safe
    /// defaults (`serve_writer_reads = false`, `shadow_verify = false`).
    #[must_use]
    pub const fn with_capacity_bytes(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes,
            max_entry_bytes: DEFAULT_L1_MAX_ENTRY_BYTES,
            negative_pct: DEFAULT_L1_NEGATIVE_PCT,
            serve_writer_reads: false,
            shadow_verify: false,
        }
    }

    /// Validates configuration invariants before constructing a [`CachedFinalizedBackend`].
    pub fn validate(&self) -> Result<(), StateError> {
        if self.capacity_bytes == 0 {
            return Err(StateError::InvalidOperation(
                "L1 cache capacity_bytes must be > 0 when enabled".to_owned(),
            ));
        }
        if self.max_entry_bytes == 0 {
            return Err(StateError::InvalidOperation(
                "L1 cache max_entry_bytes must be >= 1".to_owned(),
            ));
        }
        if self.negative_pct > MAX_L1_NEGATIVE_PCT {
            return Err(StateError::InvalidOperation(format!(
                "L1 cache negative_pct ({}) must be in 0..={MAX_L1_NEGATIVE_PCT}",
                self.negative_pct
            )));
        }
        Ok(())
    }
}

/// One hot contract entry reported by the Top-64 Space-Saving warm-contract sketch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmContractEntry {
    /// Raw Antelope `Name` value (`u64` big-endian prefix of contract table keys).
    pub code: u64,
    /// Decoded Antelope account name string (e.g. `"eosio.token"`).
    pub account: String,
    /// Decayed Space-Saving hit weight.
    pub weight: u64,
    /// Estimated hit share in basis points (`0..=10_000`).
    pub share_bps: u16,
}

/// Point-in-time telemetry snapshot for [`CachedFinalizedBackend`], exported via Prometheus
/// `/metrics` (`antelope_state_l1_*`) and `/api/snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1CacheStats {
    /// Total positive row hits across all cacheable slots.
    pub hits_total: u64,
    /// Total bounded-negative (`Absent`) hits across all cacheable slots.
    pub negative_hits_total: u64,
    /// Total L1 misses forwarded to the inner backend across all cacheable slots.
    pub misses_total: u64,
    /// Positive row hits broken down by canonical [`StorageSlot::table_name`].
    pub hits_by_slot: BTreeMap<String, u64>,
    /// Negative (`Absent`) hits broken down by canonical [`StorageSlot::table_name`].
    pub negative_hits_by_slot: BTreeMap<String, u64>,
    /// Misses broken down by canonical [`StorageSlot::table_name`].
    pub misses_by_slot: BTreeMap<String, u64>,
    /// Bypasses due to stale pinned MVCC watermark or concurrent commit in progress.
    pub bypass_mvcc_stale: u64,
    /// Bypasses on range/prefix/full-slot scans.
    pub bypass_scan: u64,
    /// Bypasses for rows exceeding `max_entry_bytes` or shard capacity.
    pub bypass_oversize: u64,
    /// Bypasses while a bulk load is active.
    pub bypass_bulk: u64,
    /// Bypasses on slots excluded from the L1 allowlist.
    pub bypass_slot_excluded: u64,
    /// Bypasses after a mid-commit panic latched the cache into poisoned mode.
    pub bypass_poisoned: u64,
    /// Total bypasses across all reasons.
    pub bypasses_total: u64,
    /// S3-FIFO evictions from the small FIFO (`S`).
    pub evictions_small: u64,
    /// S3-FIFO evictions from the main FIFO (`M`).
    pub evictions_main: u64,
    /// Evictions triggered by enforcing the negative-entry sub-budget cap.
    pub evictions_negative_cap: u64,
    /// Total evictions across all queues.
    pub evictions_total: u64,
    /// Synchronous write-through updates/removals on `Put`.
    pub invalidations_put_update: u64,
    /// Synchronous write-through conversions/removals on `Delete`.
    pub invalidations_delete: u64,
    /// Full-cache purges triggered by `clear_all` or `begin_bulk_load`.
    pub invalidations_clear_all: u64,
    /// Fail-closed entry purges after an inner `apply_batch*` error.
    pub invalidations_error_purge: u64,
    /// Total invalidations across all operations.
    pub invalidations_total: u64,
    /// Current accounted resident bytes (live + absent + ghost + warm-contract sketch; always
    /// `<= capacity_bytes`).
    pub resident_bytes: u64,
    /// Configured hard L1 byte budget.
    pub capacity_bytes: u64,
    /// Current accounted bytes held in `S` queues across all shards.
    pub small_bytes: u64,
    /// Current accounted bytes held in `M` queues across all shards.
    pub main_bytes: u64,
    /// Current accounted bytes held by `Absent` entries across all shards.
    pub negative_bytes: u64,
    /// Current accounted bytes held by Ghost FIFO `G` fingerprints across all shards.
    pub ghost_bytes: u64,
    /// Fixed reserved bytes for the Top-64 warm-contract sketch inside `capacity_bytes`.
    pub sketch_bytes: u64,
    /// Current count of resident `Live` entries across all shards.
    pub live_entries: u64,
    /// Current count of resident `Absent` entries across all shards.
    pub absent_entries: u64,
    /// Current count of resident Ghost FIFO `G` fingerprints across all shards.
    pub ghost_entries: u64,
    /// `true` iff a panic unwound mid-commit, permanently locking `commit_gen` odd so all reads
    /// fail-safe bypass to `inner`.
    pub poisoned: bool,
    /// Number of byte-for-byte mismatches detected in `shadow_verify` mode.
    pub shadow_mismatches_total: u64,
}

#[repr(align(128))]
struct CachePadded<T>(T);

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheKey {
    slot: StorageSlot,
    key: Arc<[u8]>,
}

impl CacheKey {
    #[inline]
    fn new(slot: StorageSlot, key: &[u8]) -> Self {
        Self {
            slot,
            key: Arc::from(key),
        }
    }
}

impl Hash for CacheKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.slot as u8).hash(state);
        self.key.as_ref().hash(state);
    }
}

trait CacheKeyRef {
    fn slot(&self) -> StorageSlot;
    fn key_bytes(&self) -> &[u8];
}

impl CacheKeyRef for CacheKey {
    #[inline]
    fn slot(&self) -> StorageSlot {
        self.slot
    }

    #[inline]
    fn key_bytes(&self) -> &[u8] {
        &self.key
    }
}

struct LookupKey<'a> {
    slot: StorageSlot,
    key: &'a [u8],
}

impl CacheKeyRef for LookupKey<'_> {
    #[inline]
    fn slot(&self) -> StorageSlot {
        self.slot
    }

    #[inline]
    fn key_bytes(&self) -> &[u8] {
        self.key
    }
}

impl PartialEq for dyn CacheKeyRef + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.slot() == other.slot() && self.key_bytes() == other.key_bytes()
    }
}

impl Eq for dyn CacheKeyRef + '_ {}

impl Hash for dyn CacheKeyRef + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.slot() as u8).hash(state);
        self.key_bytes().hash(state);
    }
}

impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    #[inline]
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}

#[inline]
fn hash_slot_key(hasher_builder: &RandomState, slot: StorageSlot, key: &[u8]) -> u64 {
    let mut h = hasher_builder.build_hasher();
    (slot as u8).hash(&mut h);
    key.hash(&mut h);
    h.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Small,
    Main,
}

enum CachedValue {
    Live(Box<[u8]>),
    Absent,
}

struct CacheEntry {
    id: u64,
    /// Monotonic per-shard epoch bumped every time an entry is admitted or converted to `Absent`
    /// (`0` while `Live`), preventing duplicate `absent_q` growth across `Put -> Delete` cycles.
    absent_epoch: u64,
    fingerprint: u64,
    value: CachedValue,
    freq: AtomicU8,
    queue: QueueKind,
    accounted_bytes: usize,
}

impl CacheEntry {
    #[inline]
    fn touch(&self) {
        // Near-lock-free 2-bit saturating counter (`min(v + 1, 3)`) under `RwLock::read`.
        let mut cur = self.freq.load(Ordering::Relaxed);
        while cur < 3 {
            match self.freq.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn is_absent(&self) -> bool {
        matches!(self.value, CachedValue::Absent)
    }
}

#[inline]
fn live_entry_bytes(key_len: usize, val_len: usize) -> usize {
    LIVE_ENTRY_OVERHEAD_BYTES
        .saturating_add(key_len)
        .saturating_add(val_len)
}

#[inline]
fn absent_entry_bytes(key_len: usize) -> usize {
    ABSENT_ENTRY_OVERHEAD_BYTES.saturating_add(key_len)
}

struct ShardStatsAtomics {
    small_bytes: AtomicUsize,
    main_bytes: AtomicUsize,
    negative_bytes: AtomicUsize,
    ghost_bytes: AtomicUsize,
    live_entries: AtomicUsize,
    absent_entries: AtomicUsize,
    ghost_entries: AtomicUsize,
    hits_by_slot: [AtomicU64; NUM_CACHEABLE_SLOTS],
    negative_hits_by_slot: [AtomicU64; NUM_CACHEABLE_SLOTS],
    misses_by_slot: [AtomicU64; NUM_CACHEABLE_SLOTS],
    warm_sample_counter: AtomicU64,
}

impl Default for ShardStatsAtomics {
    fn default() -> Self {
        Self {
            small_bytes: AtomicUsize::new(0),
            main_bytes: AtomicUsize::new(0),
            negative_bytes: AtomicUsize::new(0),
            ghost_bytes: AtomicUsize::new(0),
            live_entries: AtomicUsize::new(0),
            absent_entries: AtomicUsize::new(0),
            ghost_entries: AtomicUsize::new(0),
            hits_by_slot: std::array::from_fn(|_| AtomicU64::new(0)),
            negative_hits_by_slot: std::array::from_fn(|_| AtomicU64::new(0)),
            misses_by_slot: std::array::from_fn(|_| AtomicU64::new(0)),
            warm_sample_counter: AtomicU64::new(0),
        }
    }
}

struct ShardSlot {
    lock: RwLock<S3FifoShard>,
    stats: ShardStatsAtomics,
}

impl ShardSlot {
    fn new(shard_budget_bytes: usize, negative_pct: u8) -> Self {
        Self {
            lock: RwLock::new(S3FifoShard::new(shard_budget_bytes, negative_pct)),
            stats: ShardStatsAtomics::default(),
        }
    }

    #[inline]
    fn should_sample_warm_sketch(&self) -> bool {
        let prev = self
            .stats
            .warm_sample_counter
            .fetch_add(1, Ordering::Relaxed);
        (prev & (L1_WARM_SKETCH_SAMPLE_STRIDE - 1)) == 0
    }

    #[inline]
    fn sync_stats(&self, shard: &S3FifoShard) {
        self.stats
            .small_bytes
            .store(shard.small_bytes, Ordering::Relaxed);
        self.stats
            .main_bytes
            .store(shard.main_bytes, Ordering::Relaxed);
        self.stats
            .negative_bytes
            .store(shard.negative_bytes, Ordering::Relaxed);
        self.stats
            .ghost_bytes
            .store(shard.ghost_bytes, Ordering::Relaxed);
        self.stats
            .live_entries
            .store(shard.live_count, Ordering::Relaxed);
        self.stats
            .absent_entries
            .store(shard.absent_count, Ordering::Relaxed);
        self.stats
            .ghost_entries
            .store(shard.ghost_set.len(), Ordering::Relaxed);
    }
}

struct S3FifoShard {
    entries: HashMap<CacheKey, CacheEntry, RandomState>,
    small_q: VecDeque<(CacheKey, u64)>,
    main_q: VecDeque<(CacheKey, u64)>,
    absent_q: VecDeque<(CacheKey, u64)>,
    ghost_q: VecDeque<u64>,
    ghost_set: HashSet<u64, RandomState>,
    next_entry_id: u64,
    next_absent_epoch: u64,
    small_bytes: usize,
    main_bytes: usize,
    negative_bytes: usize,
    ghost_bytes: usize,
    live_count: usize,
    absent_count: usize,
    small_budget_bytes: usize,
    main_budget_bytes: usize,
    data_budget_bytes: usize,
    negative_budget_bytes: usize,
    ghost_budget_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmitOutcome {
    Admitted,
    Oversize,
    Skipped,
}

#[derive(Default)]
struct EvictCounts {
    small: u64,
    main: u64,
    negative_cap: u64,
}

impl S3FifoShard {
    fn new(shard_budget_bytes: usize, negative_pct: u8) -> Self {
        let ghost_budget_bytes = shard_budget_bytes / 10;
        let data_budget_bytes = shard_budget_bytes.saturating_sub(ghost_budget_bytes);
        let small_budget_bytes = data_budget_bytes / 10;
        let main_budget_bytes = data_budget_bytes.saturating_sub(small_budget_bytes);
        let clamped_neg_pct = usize::from(negative_pct.min(MAX_L1_NEGATIVE_PCT));
        let negative_budget_bytes = (data_budget_bytes.saturating_mul(clamped_neg_pct)) / 100;

        Self {
            entries: HashMap::with_hasher(RandomState::new()),
            small_q: VecDeque::new(),
            main_q: VecDeque::new(),
            absent_q: VecDeque::new(),
            ghost_q: VecDeque::new(),
            ghost_set: HashSet::with_hasher(RandomState::new()),
            next_entry_id: 1,
            next_absent_epoch: 1,
            small_bytes: 0,
            main_bytes: 0,
            negative_bytes: 0,
            ghost_bytes: 0,
            live_count: 0,
            absent_count: 0,
            small_budget_bytes,
            main_budget_bytes,
            data_budget_bytes,
            negative_budget_bytes,
            ghost_budget_bytes,
        }
    }

    #[inline]
    fn alloc_absent_epoch(&mut self) -> u64 {
        let epoch = self.next_absent_epoch;
        self.next_absent_epoch = self.next_absent_epoch.wrapping_add(1).max(1);
        epoch
    }

    #[inline]
    fn data_bytes(&self) -> usize {
        self.small_bytes.saturating_add(self.main_bytes)
    }

    #[inline]
    fn lookup(&self, slot: StorageSlot, key: &[u8]) -> Option<&CacheEntry> {
        let lookup = LookupKey { slot, key };
        self.entries.get(&lookup as &dyn CacheKeyRef)
    }

    #[inline]
    fn ghost_insert(&mut self, fp: u64) {
        if self.ghost_budget_bytes < GHOST_ENTRY_BYTES {
            return;
        }
        if self.ghost_set.contains(&fp) {
            return;
        }
        while self.ghost_bytes.saturating_add(GHOST_ENTRY_BYTES) > self.ghost_budget_bytes {
            let Some(old_fp) = self.ghost_q.pop_front() else {
                break;
            };
            if self.ghost_set.remove(&old_fp) {
                self.ghost_bytes = self.ghost_bytes.saturating_sub(GHOST_ENTRY_BYTES);
            }
        }
        if self.ghost_bytes.saturating_add(GHOST_ENTRY_BYTES) <= self.ghost_budget_bytes
            && self.ghost_set.insert(fp)
        {
            self.ghost_q.push_back(fp);
            self.ghost_bytes = self.ghost_bytes.saturating_add(GHOST_ENTRY_BYTES);
        }
    }

    #[inline]
    fn ghost_take(&mut self, fp: u64) -> bool {
        if self.ghost_set.remove(&fp) {
            self.ghost_bytes = self.ghost_bytes.saturating_sub(GHOST_ENTRY_BYTES);
            // Lazy removal from `ghost_q`; bounded when `ghost_q` outgrows `ghost_set`.
            if self.ghost_q.len() > self.ghost_set.len().saturating_mul(2).saturating_add(32) {
                let set = &self.ghost_set;
                self.ghost_q.retain(|x| set.contains(x));
            }
            true
        } else {
            false
        }
    }

    fn remove_entry_by_key(&mut self, slot: StorageSlot, key: &[u8]) -> bool {
        let lookup = LookupKey { slot, key };
        let Some(removed) = self.entries.remove(&lookup as &dyn CacheKeyRef) else {
            return false;
        };
        self.account_removed(&removed);
        self.maybe_compact_queues();
        true
    }

    #[inline]
    fn account_removed(&mut self, entry: &CacheEntry) {
        match entry.queue {
            QueueKind::Small => {
                self.small_bytes = self.small_bytes.saturating_sub(entry.accounted_bytes);
            }
            QueueKind::Main => {
                self.main_bytes = self.main_bytes.saturating_sub(entry.accounted_bytes);
            }
        }
        if entry.is_absent() {
            self.negative_bytes = self.negative_bytes.saturating_sub(entry.accounted_bytes);
            self.absent_count = self.absent_count.saturating_sub(1);
        } else {
            self.live_count = self.live_count.saturating_sub(1);
        }
    }

    fn maybe_compact_queues(&mut self) {
        let live_total = self.entries.len();
        let data_q_total = self.small_q.len().saturating_add(self.main_q.len());
        if data_q_total > live_total.saturating_mul(2).saturating_add(32) {
            let entries = &self.entries;
            self.small_q.retain(|(ck, id)| {
                entries
                    .get(ck)
                    .is_some_and(|e| e.id == *id && e.queue == QueueKind::Small)
            });
            self.main_q.retain(|(ck, id)| {
                entries
                    .get(ck)
                    .is_some_and(|e| e.id == *id && e.queue == QueueKind::Main)
            });
        }
        if self.absent_q.len() > self.absent_count.saturating_mul(2) {
            let entries = &self.entries;
            self.absent_q.retain(|(ck, epoch)| {
                entries
                    .get(ck)
                    .is_some_and(|e| e.is_absent() && e.absent_epoch == *epoch)
            });
        }
        for q in [&mut self.small_q, &mut self.main_q, &mut self.absent_q] {
            if q.is_empty() && q.capacity() > 0 {
                q.shrink_to_fit();
            } else if q.capacity() > q.len().saturating_mul(2).saturating_add(8) {
                let target = q.len().saturating_add(4);
                q.shrink_to(target);
            }
        }
        if self.ghost_q.is_empty() && self.ghost_q.capacity() > 0 {
            self.ghost_q.shrink_to_fit();
        } else if self.ghost_q.capacity() > self.ghost_q.len().saturating_mul(2).saturating_add(8) {
            let target = self.ghost_q.len().saturating_add(4);
            self.ghost_q.shrink_to(target);
        }
        if self.entries.is_empty() && self.entries.capacity() > 0 {
            self.entries.shrink_to_fit();
        } else if self.entries.capacity() > self.entries.len().saturating_mul(2).saturating_add(8) {
            let target = self.entries.len().saturating_add(4);
            self.entries.shrink_to(target);
        }
        if self.ghost_set.is_empty() && self.ghost_set.capacity() > 0 {
            self.ghost_set.shrink_to_fit();
        } else if self.ghost_set.capacity()
            > self.ghost_set.len().saturating_mul(2).saturating_add(8)
        {
            let target = self.ghost_set.len().saturating_add(4);
            self.ghost_set.shrink_to(target);
        }
    }

    /// Evicts one valid entry from `S` (either promoting it to `M` if `freq > 0` or evicting it
    /// to Ghost `G` if `freq == 0`). Returns `true` if `S` made progress.
    fn step_evict_small(&mut self, protect_id: Option<u64>, counts: &mut EvictCounts) -> bool {
        let mut rotated_protected = false;
        while let Some((ck, id)) = self.small_q.pop_front() {
            let Some(entry) = self.entries.get(&ck) else {
                continue;
            };
            if entry.id != id || entry.queue != QueueKind::Small {
                continue;
            }
            if protect_id == Some(id) {
                self.small_q.push_back((ck, id));
                if rotated_protected {
                    return false;
                }
                rotated_protected = true;
                continue;
            }
            let freq = entry.freq.load(Ordering::Relaxed);
            let bytes = entry.accounted_bytes;
            if freq > 0 && bytes <= self.main_budget_bytes {
                // Promote hot entry from Small FIFO (`S`) to Main FIFO (`M`).
                if let Some(entry_mut) = self.entries.get_mut(&ck) {
                    entry_mut.freq.store(0, Ordering::Relaxed);
                    entry_mut.queue = QueueKind::Main;
                }
                self.small_bytes = self.small_bytes.saturating_sub(bytes);
                self.main_bytes = self.main_bytes.saturating_add(bytes);
                self.main_q.push_back((ck, id));
                return true;
            }
            // Evict cold entry from `S` and push its 64-bit fingerprint into Ghost FIFO `G`.
            if let Some(removed) = self.entries.remove(&ck) {
                self.account_removed(&removed);
                self.ghost_insert(removed.fingerprint);
                counts.small = counts.small.saturating_add(1);
                return true;
            }
        }
        false
    }

    /// Evicts one valid entry from `M` using S3-FIFO Clock-style second chance (`freq -= 1` if
    /// `freq > 0`, else evict). Returns `true` if an entry was evicted.
    fn step_evict_main(&mut self, protect_id: Option<u64>, counts: &mut EvictCounts) -> bool {
        let mut skipped_protected = 0usize;
        while let Some((ck, id)) = self.main_q.pop_front() {
            let Some(entry) = self.entries.get(&ck) else {
                continue;
            };
            if entry.id != id || entry.queue != QueueKind::Main {
                continue;
            }
            if protect_id == Some(id) {
                self.main_q.push_back((ck, id));
                skipped_protected += 1;
                if skipped_protected >= 2 || self.main_q.len() == 1 {
                    return false;
                }
                continue;
            }
            let freq = entry.freq.load(Ordering::Relaxed);
            if freq > 0 {
                entry.freq.store(freq - 1, Ordering::Relaxed);
                self.main_q.push_back((ck, id));
                continue;
            }
            if let Some(removed) = self.entries.remove(&ck) {
                self.account_removed(&removed);
                counts.main = counts.main.saturating_add(1);
                return true;
            }
        }
        false
    }

    /// Enforces `negative_bytes + reserve_neg <= negative_budget_bytes` in `O(1)` amortized time
    /// via `absent_q` keyed by `(CacheKey, absent_epoch)`.
    fn enforce_negative_cap(
        &mut self,
        reserve_neg: usize,
        protect_absent_epoch: Option<u64>,
        counts: &mut EvictCounts,
    ) -> bool {
        let mut skipped_protected = false;
        while self.negative_bytes.saturating_add(reserve_neg) > self.negative_budget_bytes {
            let Some((ck, epoch)) = self.absent_q.pop_front() else {
                break;
            };
            let Some(entry) = self.entries.get(&ck) else {
                continue;
            };
            if !entry.is_absent() || entry.absent_epoch != epoch {
                continue;
            }
            if protect_absent_epoch == Some(epoch) {
                self.absent_q.push_back((ck, epoch));
                if skipped_protected {
                    break;
                }
                skipped_protected = true;
                continue;
            }
            if let Some(removed) = self.entries.remove(&ck) {
                self.account_removed(&removed);
                counts.negative_cap = counts.negative_cap.saturating_add(1);
            }
        }
        if counts.negative_cap > 0 {
            self.maybe_compact_queues();
        }
        self.negative_bytes.saturating_add(reserve_neg) <= self.negative_budget_bytes
    }

    /// Evicts entries from `S` and `M` until `small_bytes + reserve_small <= small_budget_bytes`,
    /// `main_bytes + reserve_main <= main_budget_bytes`, and
    /// `data_bytes() + reserve_small + reserve_main <= data_budget_bytes`.
    fn make_room(
        &mut self,
        reserve_small: usize,
        reserve_main: usize,
        protect_id: Option<u64>,
        counts: &mut EvictCounts,
    ) -> bool {
        let total_reserve = reserve_small.saturating_add(reserve_main);
        if total_reserve > self.data_budget_bytes
            || reserve_small > self.small_budget_bytes
            || reserve_main > self.main_budget_bytes
        {
            return false;
        }
        // Phase 1: Drain `S` until `small_bytes + reserve_small <= small_budget_bytes`.
        // Promotions from `S` to `M` may temporarily push `main_bytes` above `main_budget_bytes`,
        // which Phase 2 immediately drains.
        while self.small_bytes.saturating_add(reserve_small) > self.small_budget_bytes {
            if !self.step_evict_small(protect_id, counts) {
                break;
            }
        }
        // Phase 2: Drain `M` until both `M` and total data bytes fit within budget.
        while self.main_bytes.saturating_add(reserve_main) > self.main_budget_bytes
            || self.data_bytes().saturating_add(total_reserve) > self.data_budget_bytes
        {
            if self.step_evict_main(protect_id, counts) {
                continue;
            }
            // If `M` is empty (or only has protected entry), fall back to evicting from `S`.
            if !self.step_evict_small(protect_id, counts) {
                break;
            }
        }
        if counts.small > 0 || counts.main > 0 {
            self.maybe_compact_queues();
        }
        self.small_bytes.saturating_add(reserve_small) <= self.small_budget_bytes
            && self.main_bytes.saturating_add(reserve_main) <= self.main_budget_bytes
            && self.data_bytes().saturating_add(total_reserve) <= self.data_budget_bytes
    }

    /// Admits a `Live` entry on miss.
    fn admit_live(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: Box<[u8]>,
        fp: u64,
        counts: &mut EvictCounts,
    ) -> AdmitOutcome {
        let entry_bytes = live_entry_bytes(key.len(), value.len());
        if entry_bytes > self.data_budget_bytes || entry_bytes > self.main_budget_bytes {
            return AdmitOutcome::Oversize;
        }
        if self.lookup(slot, key).is_some() {
            // Concurrent reader already admitted this key at the same generation.
            return AdmitOutcome::Skipped;
        }
        let ghost_hit = self.ghost_take(fp);
        let target_queue = if ghost_hit {
            QueueKind::Main
        } else if entry_bytes <= self.small_budget_bytes {
            QueueKind::Small
        } else {
            // Row fits in `M` but exceeds `S` (10% shard sub-budget): record fingerprint in Ghost
            // on 1st miss so 1-hit large-row scans never pollute `M`; promote on 2nd miss!
            self.ghost_insert(fp);
            return AdmitOutcome::Skipped;
        };

        let (res_small, res_main) = match target_queue {
            QueueKind::Small => (entry_bytes, 0),
            QueueKind::Main => (0, entry_bytes),
        };
        if !self.make_room(res_small, res_main, None, counts) {
            return AdmitOutcome::Skipped;
        }

        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1).max(1);
        let ck = CacheKey::new(slot, key);
        self.entries.insert(
            ck.clone(),
            CacheEntry {
                id,
                absent_epoch: 0,
                fingerprint: fp,
                value: CachedValue::Live(value),
                freq: AtomicU8::new(0),
                queue: target_queue,
                accounted_bytes: entry_bytes,
            },
        );
        match target_queue {
            QueueKind::Small => {
                self.small_bytes = self.small_bytes.saturating_add(entry_bytes);
                self.small_q.push_back((ck, id));
            }
            QueueKind::Main => {
                self.main_bytes = self.main_bytes.saturating_add(entry_bytes);
                self.main_q.push_back((ck, id));
            }
        }
        self.live_count = self.live_count.saturating_add(1);
        self.maybe_compact_queues();
        debug_assert!(self.data_bytes() <= self.data_budget_bytes);
        debug_assert!(self.ghost_bytes <= self.ghost_budget_bytes);
        AdmitOutcome::Admitted
    }

    /// Admits an `Absent` tombstone with public-caller DoS defense:
    /// - 1st miss (not in Ghost `G`): records ONLY the 64-bit hash in Ghost `G`, never polluting `S`/`M`.
    /// - 2nd+ miss (Ghost hit): admits `Absent` directly into `M`, strictly capped by
    ///   `negative_budget_bytes`.
    fn admit_absent(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        fp: u64,
        counts: &mut EvictCounts,
    ) -> bool {
        if self.negative_budget_bytes == 0 {
            return false;
        }
        let entry_bytes = absent_entry_bytes(key.len());
        if entry_bytes > self.negative_budget_bytes || entry_bytes > self.main_budget_bytes {
            return false;
        }
        if self.lookup(slot, key).is_some() {
            return false;
        }
        // Require a Ghost hit (>= 2 misses) before admitting Absent into `M`.
        if !self.ghost_take(fp) {
            self.ghost_insert(fp);
            return false;
        }
        if !self.enforce_negative_cap(entry_bytes, None, counts) {
            return false;
        }
        if !self.make_room(0, entry_bytes, None, counts) {
            return false;
        }
        let id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1).max(1);
        let absent_epoch = self.alloc_absent_epoch();
        let ck = CacheKey::new(slot, key);
        self.entries.insert(
            ck.clone(),
            CacheEntry {
                id,
                absent_epoch,
                fingerprint: fp,
                value: CachedValue::Absent,
                freq: AtomicU8::new(0),
                queue: QueueKind::Main,
                accounted_bytes: entry_bytes,
            },
        );
        self.main_bytes = self.main_bytes.saturating_add(entry_bytes);
        self.negative_bytes = self.negative_bytes.saturating_add(entry_bytes);
        self.absent_count = self.absent_count.saturating_add(1);
        self.main_q.push_back((ck.clone(), id));
        self.absent_q.push_back((ck, absent_epoch));
        self.maybe_compact_queues();
        debug_assert!(self.data_bytes() <= self.data_budget_bytes);
        debug_assert!(self.negative_bytes <= self.negative_budget_bytes);
        true
    }

    /// Synchronous write-through on `StorageWriteOp::Put` (write-around for uncached keys).
    /// Returns `true` if a cached entry was updated or removed.
    fn write_through_put(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: &[u8],
        max_entry_bytes: usize,
        counts: &mut EvictCounts,
    ) -> bool {
        let lookup = LookupKey { slot, key };
        let Some(existing) = self.entries.get(&lookup as &dyn CacheKeyRef) else {
            return false;
        };
        let queue = existing.queue;
        let existing_id = existing.id;
        let old_bytes = existing.accounted_bytes;
        let was_absent = existing.is_absent();

        let payload_bytes = key.len().saturating_add(value.len());
        let new_bytes = live_entry_bytes(key.len(), value.len());
        let queue_cap = match queue {
            QueueKind::Small => self.small_budget_bytes,
            QueueKind::Main => self.main_budget_bytes,
        };
        if payload_bytes > max_entry_bytes || new_bytes > queue_cap {
            let _ = self.remove_entry_by_key(slot, key);
            return true;
        }

        if let Some(entry_mut) = self.entries.get_mut(&lookup as &dyn CacheKeyRef) {
            entry_mut.value = CachedValue::Live(Box::from(value));
            entry_mut.absent_epoch = 0;
            entry_mut.accounted_bytes = new_bytes;
        }
        match queue {
            QueueKind::Small => {
                self.small_bytes = self
                    .small_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
            }
            QueueKind::Main => {
                self.main_bytes = self
                    .main_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(new_bytes);
            }
        }
        if was_absent {
            self.negative_bytes = self.negative_bytes.saturating_sub(old_bytes);
            self.absent_count = self.absent_count.saturating_sub(1);
            self.live_count = self.live_count.saturating_add(1);
        }

        if !self.make_room(0, 0, Some(existing_id), counts) {
            // If even protecting this entry couldn't bring shard within budget, drop it safely.
            let _ = self.remove_entry_by_key(slot, key);
        } else {
            self.maybe_compact_queues();
        }
        debug_assert!(self.data_bytes() <= self.data_budget_bytes);
        debug_assert!(self.negative_bytes <= self.negative_budget_bytes);
        true
    }

    /// Synchronous invalidation on `StorageWriteOp::Delete`.
    /// Converts cached `M` entries to `Absent` when negative budget permits; otherwise removes.
    /// Returns `true` if a cached entry was affected.
    fn write_through_delete(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        counts: &mut EvictCounts,
    ) -> bool {
        let lookup = LookupKey { slot, key };
        let Some((existing_ck, existing)) = self.entries.get_key_value(&lookup as &dyn CacheKeyRef)
        else {
            return false;
        };
        if existing.is_absent() {
            return true;
        }
        let ck_clone = existing_ck.clone();
        let queue = existing.queue;
        let existing_id = existing.id;
        let old_bytes = existing.accounted_bytes;
        let new_bytes = absent_entry_bytes(key.len());

        if queue == QueueKind::Main
            && self.negative_budget_bytes > 0
            && new_bytes <= self.negative_budget_bytes
            && new_bytes <= self.main_budget_bytes
        {
            let absent_epoch = self.alloc_absent_epoch();
            if let Some(entry_mut) = self.entries.get_mut(&lookup as &dyn CacheKeyRef) {
                entry_mut.value = CachedValue::Absent;
                entry_mut.absent_epoch = absent_epoch;
                entry_mut.accounted_bytes = new_bytes;
            }
            self.main_bytes = self
                .main_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            self.negative_bytes = self.negative_bytes.saturating_add(new_bytes);
            self.live_count = self.live_count.saturating_sub(1);
            self.absent_count = self.absent_count.saturating_add(1);
            self.absent_q.push_back((ck_clone, absent_epoch));

            if !self.enforce_negative_cap(0, Some(absent_epoch), counts)
                || !self.make_room(0, 0, Some(existing_id), counts)
            {
                let _ = self.remove_entry_by_key(slot, key);
            } else {
                self.maybe_compact_queues();
            }
        } else {
            let _ = self.remove_entry_by_key(slot, key);
        }
        debug_assert!(self.data_bytes() <= self.data_budget_bytes);
        debug_assert!(self.negative_bytes <= self.negative_budget_bytes);
        true
    }

    fn clear(&mut self) -> usize {
        let cleared = self.entries.len();
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.small_q.clear();
        self.small_q.shrink_to_fit();
        self.main_q.clear();
        self.main_q.shrink_to_fit();
        self.absent_q.clear();
        self.absent_q.shrink_to_fit();
        self.ghost_q.clear();
        self.ghost_q.shrink_to_fit();
        self.ghost_set.clear();
        self.ghost_set.shrink_to_fit();
        self.small_bytes = 0;
        self.main_bytes = 0;
        self.negative_bytes = 0;
        self.ghost_bytes = 0;
        self.live_count = 0;
        self.absent_count = 0;
        cleared
    }
}

struct WarmSketchSlot {
    code: u64,
    weight: u64,
}

struct WarmSketchInner {
    slots: Vec<WarmSketchSlot>,
    last_decay: Instant,
}

/// Bounded Top-64 Space-Saving warm-contract sketch (`<= 4 KiB` RAM, non-blocking `try_lock` on
/// read hits, exponential `7/8` decay every 60 s).
struct WarmContractSketch {
    enabled: bool,
    inner: Mutex<WarmSketchInner>,
}

impl WarmContractSketch {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            inner: Mutex::new(WarmSketchInner {
                slots: if enabled {
                    Vec::with_capacity(L1_WARM_CONTRACTS_CAP)
                } else {
                    Vec::new()
                },
                last_decay: Instant::now(),
            }),
        }
    }

    #[inline]
    fn record_code(&self, code: u64) {
        if !self.enabled {
            return;
        }
        // Non-blocking `try_lock` keeps read hits completely contention-free.
        let Ok(mut inner) = self.inner.try_lock() else {
            return;
        };
        Self::maybe_decay(&mut inner);
        if let Some(existing) = inner.slots.iter_mut().find(|s| s.code == code) {
            existing.weight = existing.weight.saturating_add(1);
            return;
        }
        if inner.slots.len() < L1_WARM_CONTRACTS_CAP {
            inner.slots.push(WarmSketchSlot { code, weight: 1 });
            return;
        }
        if let Some(min_slot) = inner.slots.iter_mut().min_by_key(|s| s.weight) {
            min_slot.code = code;
            min_slot.weight = min_slot.weight.saturating_add(1);
        }
    }

    fn maybe_decay(inner: &mut WarmSketchInner) {
        if inner.last_decay.elapsed() < WARM_SKETCH_DECAY_INTERVAL {
            return;
        }
        let periods =
            (inner.last_decay.elapsed().as_secs() / WARM_SKETCH_DECAY_INTERVAL.as_secs()).min(32);
        for s in &mut inner.slots {
            for _ in 0..periods {
                s.weight = (s.weight.saturating_mul(7)) / 8;
            }
        }
        inner.slots.retain(|s| s.weight > 0);
        inner.last_decay = Instant::now();
    }

    fn clear(&self) {
        if !self.enabled {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.slots.clear();
        inner.last_decay = Instant::now();
    }

    fn snapshot(&self) -> Vec<WarmContractEntry> {
        if !self.enabled {
            return Vec::new();
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::maybe_decay(&mut inner);
        let mut items: Vec<(u64, u64)> = inner
            .slots
            .iter()
            .filter(|s| s.weight > 0)
            .map(|s| (s.code, s.weight))
            .collect();
        drop(inner);

        items.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let total: u128 = items.iter().map(|(_, w)| u128::from(*w)).sum();
        items
            .into_iter()
            .map(|(code, weight)| {
                let share_bps = (u128::from(weight) * 10_000)
                    .checked_div(total)
                    .unwrap_or(0)
                    .min(10_000) as u16;
                WarmContractEntry {
                    code,
                    account: Name::from_raw(code).to_string(),
                    weight,
                    share_bps,
                }
            })
            .collect()
    }
}

#[derive(Default)]
struct L1CacheMetrics {
    bypass_mvcc_stale: AtomicU64,
    bypass_scan: AtomicU64,
    bypass_oversize: AtomicU64,
    bypass_bulk: AtomicU64,
    bypass_slot_excluded: AtomicU64,
    bypass_poisoned: AtomicU64,
    evictions_small: AtomicU64,
    evictions_main: AtomicU64,
    evictions_negative_cap: AtomicU64,
    invalidations_put_update: AtomicU64,
    invalidations_delete: AtomicU64,
    invalidations_clear_all: AtomicU64,
    invalidations_error_purge: AtomicU64,
    shadow_mismatches: AtomicU64,
}

impl L1CacheMetrics {
    #[inline]
    fn add_evictions(&self, counts: &EvictCounts) {
        if counts.small > 0 {
            self.evictions_small
                .fetch_add(counts.small, Ordering::Relaxed);
        }
        if counts.main > 0 {
            self.evictions_main
                .fetch_add(counts.main, Ordering::Relaxed);
        }
        if counts.negative_cap > 0 {
            self.evictions_negative_cap
                .fetch_add(counts.negative_cap, Ordering::Relaxed);
        }
    }
}

struct L1CacheCore {
    cache_id: u64,
    /// Even = quiescent at finalized generation `g / 2`; odd = mutation in progress (or poisoned).
    commit_gen: AtomicU64,
    /// Latched to `true` if a panic unwinds mid-commit while `commit_gen` is odd.
    poisoned: AtomicBool,
    /// `true` while a `BulkLoadWriter` session is active.
    bulk_active: AtomicBool,
    /// Serializes writer mutations (`apply_batch*`, `clear_all`, `begin_bulk_load`) so
    /// `commit_gen` strictly alternates even -> odd -> even even under misbehaving callers.
    /// Readers NEVER touch this mutex.
    write_mu: Mutex<()>,
    /// Per-process OS-seeded SipHash-1-3 builder for shard routing and Ghost fingerprints.
    shard_hasher: RandomState,
    /// 64 cache-line-padded S3-FIFO shards.
    shards: Box<[CachePadded<ShardSlot>; L1_NUM_SHARDS]>,
    /// Top-64 warm-contract sketch (reserved inside `capacity_bytes`).
    warm_sketch: WarmContractSketch,
    /// Lock-free Prometheus telemetry counters.
    metrics: L1CacheMetrics,
    /// Sanitized active configuration.
    cfg: L1CacheConfig,
    /// Fixed reserved bytes for the warm-contract sketch inside `capacity_bytes`.
    sketch_reserved_bytes: usize,
}

impl L1CacheCore {
    fn new(mut cfg: L1CacheConfig) -> Self {
        cfg.negative_pct = cfg.negative_pct.min(MAX_L1_NEGATIVE_PCT);
        let sketch_reserved_bytes = if cfg.capacity_bytes >= WARM_SKETCH_RESERVED_BYTES * 2 {
            WARM_SKETCH_RESERVED_BYTES
        } else {
            0
        };
        let shard_budget_bytes =
            cfg.capacity_bytes.saturating_sub(sketch_reserved_bytes) / L1_NUM_SHARDS;
        let shards_vec: Vec<CachePadded<ShardSlot>> = (0..L1_NUM_SHARDS)
            .map(|_| CachePadded(ShardSlot::new(shard_budget_bytes, cfg.negative_pct)))
            .collect();
        let shards: Box<[CachePadded<ShardSlot>; L1_NUM_SHARDS]> = shards_vec
            .into_boxed_slice()
            .try_into()
            .ok()
            .expect("L1_NUM_SHARDS elements");

        Self {
            cache_id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            commit_gen: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            bulk_active: AtomicBool::new(false),
            write_mu: Mutex::new(()),
            shard_hasher: RandomState::new(),
            shards,
            warm_sketch: WarmContractSketch::new(sketch_reserved_bytes > 0),
            metrics: L1CacheMetrics::default(),
            cfg,
            sketch_reserved_bytes,
        }
    }

    #[inline]
    fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    /// Permanently poisons the L1 cache under `write_mu`, guaranteeing `commit_gen` is odd so all
    /// subsequent reads fail-safe bypass directly to `inner`, and logs `tracing::error!` once.
    fn poison_now(&self, reason: &str) {
        let _write_guard = self.lock_write();
        let was_poisoned = self.poisoned.swap(true, Ordering::SeqCst);
        if (self.commit_gen.load(Ordering::SeqCst) & 1) == 0 {
            self.commit_gen.fetch_add(1, Ordering::SeqCst);
        }
        if !was_poisoned {
            tracing::error!(
                cache_id = self.cache_id,
                reason,
                "L1 hot-row cache poisoned; permanently bypassing L1 directly to inner backend"
            );
        }
    }

    #[inline]
    fn lock_write(&self) -> MutexGuard<'_, ()> {
        self.write_mu.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[inline]
    fn shard_for(&self, slot: StorageSlot, key: &[u8]) -> (&ShardSlot, u64) {
        let fp = hash_slot_key(&self.shard_hasher, slot, key);
        let idx = ((fp >> 32) ^ fp) as usize & (L1_NUM_SHARDS - 1);
        (&self.shards[idx].0, fp)
    }

    /// Inspects the top-most active `begin_read_scope()` entry for `self.cache_id` on this thread.
    ///
    /// During thread-local teardown (`try_with` error), fails closed by returning `Some(None)` so
    /// lookups conservatively bypass L1 directly to `inner` without panicking.
    #[inline]
    fn current_scope(&self) -> Option<Option<u64>> {
        READ_SCOPE_STACK
            .try_with(|cell| {
                let stack = cell.borrow();
                stack
                    .iter()
                    .rev()
                    .find(|(_, id, _)| *id == self.cache_id)
                    .map(|(_, _, pg)| *pg)
            })
            .unwrap_or(Some(None))
    }

    /// Determines the quiescent `commit_gen` eligible for L1 lookup/admission, or `None` if L1
    /// must be bypassed (recording the exact bypass reason).
    #[inline]
    fn resolve_read_gen(&self) -> Option<u64> {
        if self.is_poisoned() {
            self.metrics.bypass_poisoned.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self.bulk_active.load(Ordering::Acquire) {
            self.metrics.bypass_bulk.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match self.current_scope() {
            Some(Some(pg)) => {
                let cur = self.commit_gen.load(Ordering::Acquire);
                if cur == pg {
                    Some(pg)
                } else {
                    self.metrics
                        .bypass_mvcc_stale
                        .fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
            Some(None) => {
                self.metrics
                    .bypass_mvcc_stale
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
            None => {
                let cur = self.commit_gen.load(Ordering::Acquire);
                if (cur & 1) == 0 {
                    Some(cur)
                } else {
                    self.metrics
                        .bypass_mvcc_stale
                        .fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        }
    }

    #[inline]
    fn record_warm_sample(&self, shard_slot: &ShardSlot, slot: StorageSlot, key: &[u8]) {
        if !self.warm_sketch.enabled {
            return;
        }
        let Some(code) = extract_contract_code(slot, key) else {
            return;
        };
        if shard_slot.should_sample_warm_sketch() {
            self.warm_sketch.record_code(code);
        }
    }

    fn purge_all_shards(&self, record_clear_metric: bool) {
        for padded in self.shards.iter() {
            let mut shard = padded
                .0
                .lock
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let cleared = shard.clear();
            padded.0.sync_stats(&shard);
            padded
                .0
                .stats
                .warm_sample_counter
                .store(0, Ordering::Relaxed);
            if record_clear_metric && cleared > 0 {
                self.metrics
                    .invalidations_clear_all
                    .fetch_add(cleared as u64, Ordering::Relaxed);
            }
        }
        self.warm_sketch.clear();
    }

    fn apply_write_through<'a>(&self, ops: impl Iterator<Item = &'a StorageWriteOp>) {
        for op in ops {
            match op {
                StorageWriteOp::Put { slot, key, value } => {
                    if !is_slot_cacheable(*slot) {
                        continue;
                    }
                    let (shard_slot, _) = self.shard_for(*slot, key);
                    let mut counts = EvictCounts::default();
                    let updated = {
                        let mut shard = shard_slot
                            .lock
                            .write()
                            .unwrap_or_else(PoisonError::into_inner);
                        let updated = shard.write_through_put(
                            *slot,
                            key,
                            value,
                            self.cfg.max_entry_bytes,
                            &mut counts,
                        );
                        shard_slot.sync_stats(&shard);
                        updated
                    };
                    self.metrics.add_evictions(&counts);
                    if updated {
                        self.metrics
                            .invalidations_put_update
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                StorageWriteOp::Delete { slot, key } => {
                    if !is_slot_cacheable(*slot) {
                        continue;
                    }
                    let (shard_slot, _) = self.shard_for(*slot, key);
                    let mut counts = EvictCounts::default();
                    let updated = {
                        let mut shard = shard_slot
                            .lock
                            .write()
                            .unwrap_or_else(PoisonError::into_inner);
                        let updated = shard.write_through_delete(*slot, key, &mut counts);
                        shard_slot.sync_stats(&shard);
                        updated
                    };
                    self.metrics.add_evictions(&counts);
                    if updated {
                        self.metrics
                            .invalidations_delete
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    fn purge_touched_on_error<'a>(&self, ops: impl Iterator<Item = &'a StorageWriteOp>) {
        for op in ops {
            let (slot, key) = match op {
                StorageWriteOp::Put { slot, key, .. } | StorageWriteOp::Delete { slot, key } => {
                    (*slot, key.as_slice())
                }
            };
            if !is_slot_cacheable(slot) {
                continue;
            }
            let (shard_slot, _) = self.shard_for(slot, key);
            let removed = {
                let mut shard = shard_slot
                    .lock
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let removed = shard.remove_entry_by_key(slot, key);
                shard_slot.sync_stats(&shard);
                removed
            };
            if removed {
                self.metrics
                    .invalidations_error_purge
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn stats(&self) -> L1CacheStats {
        let mut hits_by_slot = BTreeMap::new();
        let mut negative_hits_by_slot = BTreeMap::new();
        let mut misses_by_slot = BTreeMap::new();
        let mut hits_total = 0u64;
        let mut negative_hits_total = 0u64;
        let mut misses_total = 0u64;

        let mut shard_hits = [0u64; NUM_CACHEABLE_SLOTS];
        let mut shard_neg_hits = [0u64; NUM_CACHEABLE_SLOTS];
        let mut shard_misses = [0u64; NUM_CACHEABLE_SLOTS];

        let mut small_bytes = 0u64;
        let mut main_bytes = 0u64;
        let mut negative_bytes = 0u64;
        let mut ghost_bytes = 0u64;
        let mut live_entries = 0u64;
        let mut absent_entries = 0u64;
        let mut ghost_entries = 0u64;

        for padded in self.shards.iter() {
            let st = &padded.0.stats;
            small_bytes = small_bytes.saturating_add(st.small_bytes.load(Ordering::Relaxed) as u64);
            main_bytes = main_bytes.saturating_add(st.main_bytes.load(Ordering::Relaxed) as u64);
            negative_bytes =
                negative_bytes.saturating_add(st.negative_bytes.load(Ordering::Relaxed) as u64);
            ghost_bytes = ghost_bytes.saturating_add(st.ghost_bytes.load(Ordering::Relaxed) as u64);
            live_entries =
                live_entries.saturating_add(st.live_entries.load(Ordering::Relaxed) as u64);
            absent_entries =
                absent_entries.saturating_add(st.absent_entries.load(Ordering::Relaxed) as u64);
            ghost_entries =
                ghost_entries.saturating_add(st.ghost_entries.load(Ordering::Relaxed) as u64);
            for cidx in 0..NUM_CACHEABLE_SLOTS {
                shard_hits[cidx] =
                    shard_hits[cidx].saturating_add(st.hits_by_slot[cidx].load(Ordering::Relaxed));
                shard_neg_hits[cidx] = shard_neg_hits[cidx]
                    .saturating_add(st.negative_hits_by_slot[cidx].load(Ordering::Relaxed));
                shard_misses[cidx] = shard_misses[cidx]
                    .saturating_add(st.misses_by_slot[cidx].load(Ordering::Relaxed));
            }
        }

        for (cidx, slot) in CACHEABLE_SLOTS.iter().copied().enumerate() {
            let h = shard_hits[cidx];
            let nh = shard_neg_hits[cidx];
            let m = shard_misses[cidx];
            hits_total = hits_total.saturating_add(h);
            negative_hits_total = negative_hits_total.saturating_add(nh);
            misses_total = misses_total.saturating_add(m);
            let name = slot.table_name().to_owned();
            hits_by_slot.insert(name.clone(), h);
            negative_hits_by_slot.insert(name.clone(), nh);
            misses_by_slot.insert(name, m);
        }

        let bypass_mvcc_stale = self.metrics.bypass_mvcc_stale.load(Ordering::Relaxed);
        let bypass_scan = self.metrics.bypass_scan.load(Ordering::Relaxed);
        let bypass_oversize = self.metrics.bypass_oversize.load(Ordering::Relaxed);
        let bypass_bulk = self.metrics.bypass_bulk.load(Ordering::Relaxed);
        let bypass_slot_excluded = self.metrics.bypass_slot_excluded.load(Ordering::Relaxed);
        let bypass_poisoned = self.metrics.bypass_poisoned.load(Ordering::Relaxed);
        let bypasses_total = bypass_mvcc_stale
            .saturating_add(bypass_scan)
            .saturating_add(bypass_oversize)
            .saturating_add(bypass_bulk)
            .saturating_add(bypass_slot_excluded)
            .saturating_add(bypass_poisoned);

        let evictions_small = self.metrics.evictions_small.load(Ordering::Relaxed);
        let evictions_main = self.metrics.evictions_main.load(Ordering::Relaxed);
        let evictions_negative_cap = self.metrics.evictions_negative_cap.load(Ordering::Relaxed);
        let evictions_total = evictions_small
            .saturating_add(evictions_main)
            .saturating_add(evictions_negative_cap);

        let invalidations_put_update = self
            .metrics
            .invalidations_put_update
            .load(Ordering::Relaxed);
        let invalidations_delete = self.metrics.invalidations_delete.load(Ordering::Relaxed);
        let invalidations_clear_all = self.metrics.invalidations_clear_all.load(Ordering::Relaxed);
        let invalidations_error_purge = self
            .metrics
            .invalidations_error_purge
            .load(Ordering::Relaxed);
        let invalidations_total = invalidations_put_update
            .saturating_add(invalidations_delete)
            .saturating_add(invalidations_clear_all)
            .saturating_add(invalidations_error_purge);

        let sketch_bytes = self.sketch_reserved_bytes as u64;
        let resident_bytes = small_bytes
            .saturating_add(main_bytes)
            .saturating_add(ghost_bytes)
            .saturating_add(sketch_bytes);

        L1CacheStats {
            hits_total,
            negative_hits_total,
            misses_total,
            hits_by_slot,
            negative_hits_by_slot,
            misses_by_slot,
            bypass_mvcc_stale,
            bypass_scan,
            bypass_oversize,
            bypass_bulk,
            bypass_slot_excluded,
            bypass_poisoned,
            bypasses_total,
            evictions_small,
            evictions_main,
            evictions_negative_cap,
            evictions_total,
            invalidations_put_update,
            invalidations_delete,
            invalidations_clear_all,
            invalidations_error_purge,
            invalidations_total,
            resident_bytes,
            capacity_bytes: self.cfg.capacity_bytes as u64,
            small_bytes,
            main_bytes,
            negative_bytes,
            ghost_bytes,
            sketch_bytes,
            live_entries,
            absent_entries,
            ghost_entries,
            poisoned: self.is_poisoned(),
            shadow_mismatches_total: self.metrics.shadow_mismatches.load(Ordering::Relaxed),
        }
    }
}

/// Non-generic telemetry handle for observing [`CachedFinalizedBackend`] stats and warm-contract
/// sketches without holding a reference to the underlying storage backend `B`.
#[derive(Clone)]
pub struct L1CacheStatsHandle {
    core: Arc<L1CacheCore>,
}

impl L1CacheStatsHandle {
    /// Captures a lock-free point-in-time [`L1CacheStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> L1CacheStats {
        self.core.stats()
    }

    /// Captures the current Top-64 hot contracts sorted descending by decayed hit weight.
    #[must_use]
    pub fn warm_contracts(&self) -> Vec<WarmContractEntry> {
        self.core.warm_sketch.snapshot()
    }

    /// Returns `true` iff a mid-commit panic permanently poisoned this L1 cache into bypass mode.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.core.is_poisoned()
    }
}

impl std::fmt::Debug for L1CacheStatsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L1CacheStatsHandle")
            .field("cache_id", &self.core.cache_id)
            .field("capacity_bytes", &self.core.cfg.capacity_bytes)
            .field("poisoned", &self.core.is_poisoned())
            .finish()
    }
}

/// RAII seqlock guard wrapping a finalized write (`apply_batch*`, `clear_all`, `begin_bulk_load`).
///
/// If dropped while armed (i.e. a panic unwound between the odd and even transitions), leaves
/// `commit_gen` permanently odd, sets `poisoned = true`, and logs `tracing::error!` once so every
/// reader permanently fail-safe bypasses L1 directly to `inner`.
struct CommitSeqlockGuard<'a> {
    core: &'a L1CacheCore,
    disarmed: bool,
    is_bulk: bool,
}

impl<'a> CommitSeqlockGuard<'a> {
    fn begin(core: &'a L1CacheCore, is_bulk: bool) -> Option<Self> {
        if core.is_poisoned() {
            return None;
        }
        if is_bulk {
            core.bulk_active.store(true, Ordering::Release);
        }
        let prev = core.commit_gen.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(prev & 1, 0, "commit_gen must be even before write starts");
        Some(Self {
            core,
            disarmed: false,
            is_bulk,
        })
    }

    fn finish(mut self) {
        self.disarmed = true;
        if self.is_bulk {
            self.core.bulk_active.store(false, Ordering::Release);
        }
        let prev = self.core.commit_gen.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(prev & 1, 1, "commit_gen must be odd before write finishes");
    }
}

impl Drop for CommitSeqlockGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            if self.is_bulk {
                self.core.bulk_active.store(false, Ordering::Release);
            }
            let was_poisoned = self.core.poisoned.swap(true, Ordering::SeqCst);
            if !was_poisoned {
                tracing::error!(
                    cache_id = self.core.cache_id,
                    "L1 hot-row cache poisoned after mid-commit panic unwind; permanently bypassing L1 directly to inner backend"
                );
            }
        }
    }
}

/// RAII read-scope guard ensuring the exact thread-local scope frame (`scope_seq`) is removed
/// strictly BEFORE dropping the underlying backend's MVCC `RO` transaction guard (`O(1)` in LIFO).
///
/// If a guard is dropped out of order (not the top-most frame for `self.cache_id`), the inner
/// backend's `RO` guard drop may restore an older MVCC snapshot into thread-local storage while
/// newer scopes remain open on the same thread. Per RFC §2.4 rule 2, all remaining frames for
/// `self.cache_id` on this thread are conservatively invalidated (`pinned_gen = None`) so they
/// bypass L1 directly to the inner MVCC transaction and never admit stale bytes at a newer gen.
struct L1ReadScopeGuard {
    scope_seq: u64,
    cache_id: u64,
    // Field drop runs strictly AFTER `L1ReadScopeGuard::drop(&mut self)`.
    _inner_guard: Option<Box<dyn Any>>,
}

impl Drop for L1ReadScopeGuard {
    fn drop(&mut self) {
        if self.scope_seq == 0 {
            return;
        }
        let _ = READ_SCOPE_STACK.try_with(|cell| {
            let mut stack = cell.borrow_mut();
            if let Some(pos) = stack.iter().rposition(|(seq, _, _)| *seq == self.scope_seq) {
                let is_top_for_cache = !stack[pos + 1..]
                    .iter()
                    .any(|(_, id, _)| *id == self.cache_id);
                stack.remove(pos);
                if !is_top_for_cache {
                    for (_, id, pg) in stack.iter_mut() {
                        if *id == self.cache_id {
                            *pg = None;
                        }
                    }
                }
            }
        });
    }
}

/// Wrapped [`BulkLoadWriter`] keeping `commit_gen` odd and L1 purged across the entire bulk load.
struct CachedBulkLoadWriter<'a> {
    inner: Option<Box<dyn BulkLoadWriter + 'a>>,
    core: &'a L1CacheCore,
    seqlock: Option<CommitSeqlockGuard<'a>>,
    _write_guard: MutexGuard<'a, ()>,
}

impl BulkLoadWriter for CachedBulkLoadWriter<'_> {
    fn append_sorted(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StateError> {
        self.inner
            .as_mut()
            .expect("bulk load writer active")
            .append_sorted(slot, key, value)
    }

    fn put_unsorted(
        &mut self,
        slot: StorageSlot,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StateError> {
        self.inner
            .as_mut()
            .expect("bulk load writer active")
            .put_unsorted(slot, key, value)
    }

    fn finish(mut self: Box<Self>) -> Result<(), StateError> {
        let inner = self.inner.take().expect("bulk load writer active");
        let res = inner.finish();
        // L1 remained empty while `commit_gen` was odd; purge again defensively before advancing
        // `commit_gen` back to even.
        self.core.purge_all_shards(false);
        if let Some(seqlock) = self.seqlock.take() {
            seqlock.finish();
        }
        res
    }
}

impl Drop for CachedBulkLoadWriter<'_> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            // Release inner bulk-load writer first so any env flags/locks restore cleanly.
            drop(inner);
            if !std::thread::panicking() {
                // Normal drop (e.g. caller returned early on an `append_sorted` error): L1 is
                // already completely purged, so advancing `commit_gen` back to even is safe.
                self.core.purge_all_shards(false);
                if let Some(seqlock) = self.seqlock.take() {
                    seqlock.finish();
                }
            }
            // If unwinding from a panic, leave `self.seqlock` armed so `CommitSeqlockGuard::drop`
            // permanently poisons the L1 cache!
        }
    }
}

enum ShardProbeResult {
    HitLive(Vec<u8>),
    HitAbsent,
    Miss,
    StaleGen,
}

enum ShardProbeBytesResult {
    HitLiveStack(usize),
    HitLiveHeap(Vec<u8>),
    HitAbsent,
    Miss,
    StaleGen,
}

/// Sole owner of an underlying [`FinalizedBackend`] wrapped by a 64-shard S3-FIFO L1 hot-row
/// cache with strict MVCC watermark isolation (`FM-06` / `L1-01`).
///
/// # Exclusive Backend Ownership Invariant
///
/// Callers MUST pass an owned concrete backend `B` (such as [`crate::MdbxBackend`],
/// [`crate::RedbBackend`], or [`crate::MemBackend`]) — **NOT** a shared handle like `Arc<X>`
/// where another clone is retained outside the cache. Writing around the wrapper would bypass the
/// `commit_gen` seqlock and violate `FM-06` MVCC watermark isolation.
///
/// Intentionally exposes **NO** `inner()` or `into_inner()` accessor so callers cannot obtain an
/// unguarded handle to `B`:
///
/// ```compile_fail,E0599
/// use antelope_state::{CachedFinalizedBackend, L1CacheConfig, MemBackend};
///
/// let cache = CachedFinalizedBackend::new(
///     MemBackend::new(),
///     L1CacheConfig::with_capacity_bytes(64 * 1024),
/// );
/// let _raw = cache.inner();
/// ```
///
/// ```compile_fail,E0599
/// use antelope_state::{CachedFinalizedBackend, L1CacheConfig, MemBackend};
///
/// let cache = CachedFinalizedBackend::new(
///     MemBackend::new(),
///     L1CacheConfig::with_capacity_bytes(64 * 1024),
/// );
/// let _raw = cache.into_inner();
/// ```
pub struct CachedFinalizedBackend<B: FinalizedBackend> {
    inner: B,
    core: Arc<L1CacheCore>,
    slot_map: SlotMap,
}

impl<B: FinalizedBackend> CachedFinalizedBackend<B> {
    /// Creates a new [`CachedFinalizedBackend`] taking exclusive ownership of `inner` using the
    /// canonical Spring core-only [`SlotMap`].
    ///
    /// `inner` MUST be an owned concrete backend (e.g. `MdbxBackend`, `RedbBackend`, `MemBackend`)
    /// with no external `Arc` clones or separate processes writing directly to the underlying store.
    #[must_use]
    pub fn new(inner: B, cfg: L1CacheConfig) -> Arc<Self> {
        Self::new_with_slot_map(inner, cfg, SlotMap::spring())
    }

    /// Creates a new [`CachedFinalizedBackend`] bound to a specific startup-validated [`SlotMap`]
    /// so module-table L1 pass-through defaults vs. explicit point-lookup opt-ins are resolved
    /// through [`SlotMap::resolve`] while keeping core `NUM_STORAGE_SLOTS` hot-path arrays
    /// strictly core-sized.
    #[must_use]
    pub fn new_with_slot_map(inner: B, cfg: L1CacheConfig, slot_map: SlotMap) -> Arc<Self> {
        Arc::new(Self {
            inner,
            core: Arc::new(L1CacheCore::new(cfg)),
            slot_map,
        })
    }

    /// Returns the active startup [`SlotMap`] governing slot-ID resolution and module-table L1
    /// pass-through policies.
    #[must_use]
    pub const fn slot_map(&self) -> &SlotMap {
        &self.slot_map
    }

    /// Resolves `raw_slot_id` strictly through [`SlotMap::resolve`] and reports whether point
    /// lookups on that slot are eligible for L1 caching (module tables bypass L1 by default
    /// unless explicitly opted in).
    pub fn is_raw_slot_cacheable(&self, raw_slot_id: u8) -> Result<bool, SlotResolveError> {
        self.slot_map
            .resolve(raw_slot_id)
            .map(is_resolved_slot_cacheable)
    }

    /// Splits ownership into:
    /// - one non-`Clone` [`WriterFinalizedHandle<B>`] (for `ChainState` single-writer mutations;
    ///   bypasses L1 on reads by default), and
    /// - one `Clone` [`ReaderFinalizedHandle<B>`] (for off-thread read-only consumers; serves
    ///   eligible point reads via L1 and fails closed on writes).
    #[must_use]
    pub fn into_split_handles(
        self: Arc<Self>,
    ) -> (WriterFinalizedHandle<B>, ReaderFinalizedHandle<B>) {
        let reader = ReaderFinalizedHandle {
            shared: Arc::clone(&self),
        };
        let writer = WriterFinalizedHandle { shared: self };
        (writer, reader)
    }

    /// Captures a lock-free point-in-time [`L1CacheStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> L1CacheStats {
        self.core.stats()
    }

    /// Captures the current Top-64 hot contracts sorted descending by decayed hit weight.
    #[must_use]
    pub fn warm_contracts(&self) -> Vec<WarmContractEntry> {
        self.core.warm_sketch.snapshot()
    }

    /// Returns a non-generic [`L1CacheStatsHandle`] for telemetry hubs without retaining `B`.
    #[must_use]
    pub fn stats_handle(&self) -> L1CacheStatsHandle {
        L1CacheStatsHandle {
            core: Arc::clone(&self.core),
        }
    }

    /// Returns `true` iff a mid-commit panic permanently poisoned this L1 cache into bypass mode.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.core.is_poisoned()
    }

    /// Returns the active sanitized [`L1CacheConfig`].
    #[must_use]
    pub fn config(&self) -> &L1CacheConfig {
        &self.core.cfg
    }

    fn begin_read_scope_impl(&self) -> Result<Option<Box<dyn Any>>, StateError> {
        let g1 = self.core.commit_gen.load(Ordering::SeqCst);
        let inner_guard = self.inner.begin_read_scope()?;
        let g2 = self.core.commit_gen.load(Ordering::SeqCst);
        let pinned_gen = if g1 == g2 && (g1 & 1) == 0 && !self.core.is_poisoned() {
            Some(g1)
        } else {
            None
        };
        let scope_seq = NEXT_SCOPE_SEQ
            .try_with(|seq| {
                let cur = seq.get();
                seq.set(cur.wrapping_add(1).max(1));
                cur
            })
            .unwrap_or(0);
        let pushed_seq = if scope_seq != 0
            && READ_SCOPE_STACK
                .try_with(|cell| {
                    cell.borrow_mut()
                        .push((scope_seq, self.core.cache_id, pinned_gen));
                })
                .is_ok()
        {
            scope_seq
        } else {
            0
        };
        Ok(Some(Box::new(L1ReadScopeGuard {
            scope_seq: pushed_seq,
            cache_id: self.core.cache_id,
            _inner_guard: inner_guard,
        })))
    }

    fn get_cached(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let Some(cidx) = cacheable_slot_index(slot) else {
            self.core
                .metrics
                .bypass_slot_excluded
                .fetch_add(1, Ordering::Relaxed);
            return self.inner.get(slot, key);
        };
        let Some(expected_gen) = self.core.resolve_read_gen() else {
            return self.inner.get(slot, key);
        };

        let (shard_slot, fp) = self.core.shard_for(slot, key);
        let probe = {
            let shard = shard_slot
                .lock
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.lookup(slot, key) {
                Some(entry) => {
                    // Re-check `commit_gen` while holding `shard.read()` (Acquire) BEFORE
                    // accepting the cached value.
                    if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
                        ShardProbeResult::StaleGen
                    } else {
                        entry.touch();
                        match &entry.value {
                            CachedValue::Live(bytes) => ShardProbeResult::HitLive(bytes.to_vec()),
                            CachedValue::Absent => ShardProbeResult::HitAbsent,
                        }
                    }
                }
                None => ShardProbeResult::Miss,
            }
        };

        // Post-read Acquire verification against `expected_gen`.
        if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
            self.core
                .metrics
                .bypass_mvcc_stale
                .fetch_add(1, Ordering::Relaxed);
            return self.inner.get(slot, key);
        }

        match probe {
            ShardProbeResult::HitLive(bytes) => {
                shard_slot.stats.hits_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
                self.core.record_warm_sample(shard_slot, slot, key);
                return Ok(Some(bytes));
            }
            ShardProbeResult::HitAbsent => {
                shard_slot.stats.negative_hits_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            ShardProbeResult::StaleGen => {
                self.core
                    .metrics
                    .bypass_mvcc_stale
                    .fetch_add(1, Ordering::Relaxed);
                return self.inner.get(slot, key);
            }
            ShardProbeResult::Miss => {}
        }

        shard_slot.stats.misses_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
        let val = self.inner.get(slot, key)?;

        // Admit only if `commit_gen` still equals `expected_gen` both before and under the shard
        // write lock.
        if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
            return Ok(val);
        }
        match &val {
            Some(bytes) => {
                if key.len().saturating_add(bytes.len()) > self.core.cfg.max_entry_bytes {
                    self.core
                        .metrics
                        .bypass_oversize
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(val);
                }
                let mut counts = EvictCounts::default();
                let outcome = {
                    let mut shard = shard_slot
                        .lock
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    if self.core.commit_gen.load(Ordering::Acquire) == expected_gen
                        && !self.core.is_poisoned()
                    {
                        let res = shard.admit_live(
                            slot,
                            key,
                            Box::from(bytes.as_slice()),
                            fp,
                            &mut counts,
                        );
                        shard_slot.sync_stats(&shard);
                        res
                    } else {
                        AdmitOutcome::Skipped
                    }
                };
                self.core.metrics.add_evictions(&counts);
                match outcome {
                    AdmitOutcome::Admitted => self.core.record_warm_sample(shard_slot, slot, key),
                    AdmitOutcome::Oversize => {
                        self.core
                            .metrics
                            .bypass_oversize
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    AdmitOutcome::Skipped => {}
                }
            }
            None => {
                if self.core.cfg.negative_pct > 0 {
                    let mut counts = EvictCounts::default();
                    {
                        let mut shard = shard_slot
                            .lock
                            .write()
                            .unwrap_or_else(PoisonError::into_inner);
                        if self.core.commit_gen.load(Ordering::Acquire) == expected_gen
                            && !self.core.is_poisoned()
                        {
                            let _ = shard.admit_absent(slot, key, fp, &mut counts);
                            shard_slot.sync_stats(&shard);
                        }
                    }
                    self.core.metrics.add_evictions(&counts);
                }
            }
        }
        Ok(val)
    }

    fn get_with_bytes_cached(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        let Some(cidx) = cacheable_slot_index(slot) else {
            self.core
                .metrics
                .bypass_slot_excluded
                .fetch_add(1, Ordering::Relaxed);
            return self.inner.get_with_bytes(slot, key, f);
        };
        let Some(expected_gen) = self.core.resolve_read_gen() else {
            return self.inner.get_with_bytes(slot, key, f);
        };

        let (shard_slot, fp) = self.core.shard_for(slot, key);
        let mut stack_buf = [0u8; STACK_HIT_COPY_CAP];
        let probe = {
            let shard = shard_slot
                .lock
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            match shard.lookup(slot, key) {
                Some(entry) => {
                    if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
                        ShardProbeBytesResult::StaleGen
                    } else {
                        entry.touch();
                        match &entry.value {
                            CachedValue::Live(bytes) => {
                                if bytes.len() <= STACK_HIT_COPY_CAP {
                                    stack_buf[..bytes.len()].copy_from_slice(bytes);
                                    ShardProbeBytesResult::HitLiveStack(bytes.len())
                                } else {
                                    ShardProbeBytesResult::HitLiveHeap(bytes.to_vec())
                                }
                            }
                            CachedValue::Absent => ShardProbeBytesResult::HitAbsent,
                        }
                    }
                }
                None => ShardProbeBytesResult::Miss,
            }
        };

        if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
            self.core
                .metrics
                .bypass_mvcc_stale
                .fetch_add(1, Ordering::Relaxed);
            return self.inner.get_with_bytes(slot, key, f);
        }

        match probe {
            ShardProbeBytesResult::HitLiveStack(len) => {
                shard_slot.stats.hits_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
                self.core.record_warm_sample(shard_slot, slot, key);
                f(&stack_buf[..len]);
                return Ok(true);
            }
            ShardProbeBytesResult::HitLiveHeap(bytes) => {
                shard_slot.stats.hits_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
                self.core.record_warm_sample(shard_slot, slot, key);
                f(&bytes);
                return Ok(true);
            }
            ShardProbeBytesResult::HitAbsent => {
                shard_slot.stats.negative_hits_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
                return Ok(false);
            }
            ShardProbeBytesResult::StaleGen => {
                self.core
                    .metrics
                    .bypass_mvcc_stale
                    .fetch_add(1, Ordering::Relaxed);
                return self.inner.get_with_bytes(slot, key, f);
            }
            ShardProbeBytesResult::Miss => {}
        }

        shard_slot.stats.misses_by_slot[cidx].fetch_add(1, Ordering::Relaxed);
        let max_entry = self.core.cfg.max_entry_bytes;
        let mut captured: Option<Box<[u8]>> = None;
        let mut oversize = false;
        let found = self.inner.get_with_bytes(slot, key, &mut |bytes| {
            f(bytes);
            if key.len().saturating_add(bytes.len()) <= max_entry {
                if self.core.commit_gen.load(Ordering::Acquire) == expected_gen {
                    captured = Some(Box::from(bytes));
                }
            } else {
                oversize = true;
            }
        })?;

        if oversize {
            self.core
                .metrics
                .bypass_oversize
                .fetch_add(1, Ordering::Relaxed);
            return Ok(found);
        }
        if self.core.commit_gen.load(Ordering::Acquire) != expected_gen {
            return Ok(found);
        }

        if found {
            if let Some(boxed) = captured {
                let mut counts = EvictCounts::default();
                let outcome = {
                    let mut shard = shard_slot
                        .lock
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    if self.core.commit_gen.load(Ordering::Acquire) == expected_gen
                        && !self.core.is_poisoned()
                    {
                        let res = shard.admit_live(slot, key, boxed, fp, &mut counts);
                        shard_slot.sync_stats(&shard);
                        res
                    } else {
                        AdmitOutcome::Skipped
                    }
                };
                self.core.metrics.add_evictions(&counts);
                match outcome {
                    AdmitOutcome::Admitted => self.core.record_warm_sample(shard_slot, slot, key),
                    AdmitOutcome::Oversize => {
                        self.core
                            .metrics
                            .bypass_oversize
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    AdmitOutcome::Skipped => {}
                }
            }
        } else if self.core.cfg.negative_pct > 0 {
            let mut counts = EvictCounts::default();
            {
                let mut shard = shard_slot
                    .lock
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if self.core.commit_gen.load(Ordering::Acquire) == expected_gen
                    && !self.core.is_poisoned()
                {
                    let _ = shard.admit_absent(slot, key, fp, &mut counts);
                    shard_slot.sync_stats(&shard);
                }
            }
            self.core.metrics.add_evictions(&counts);
        }
        Ok(found)
    }

    fn apply_batch_impl(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if ops.is_empty() {
            return self.inner.apply_batch(ops, durability_override);
        }
        let _write_guard = self.core.lock_write();
        let seqlock = CommitSeqlockGuard::begin(&self.core, false);
        let res = self.inner.apply_batch(ops, durability_override);
        match res {
            Ok(()) => {
                if let Some(seqlock) = seqlock {
                    self.core.apply_write_through(ops.iter());
                    seqlock.finish();
                }
                Ok(())
            }
            Err(err) => {
                if let Some(seqlock) = seqlock {
                    self.core.purge_touched_on_error(ops.iter());
                    seqlock.finish();
                }
                Err(err)
            }
        }
    }

    fn apply_batch_refs_impl(
        &self,
        ops: &[&StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        if ops.is_empty() {
            return self.inner.apply_batch_refs(ops, durability_override);
        }
        let _write_guard = self.core.lock_write();
        let seqlock = CommitSeqlockGuard::begin(&self.core, false);
        let res = self.inner.apply_batch_refs(ops, durability_override);
        match res {
            Ok(()) => {
                if let Some(seqlock) = seqlock {
                    self.core.apply_write_through(ops.iter().copied());
                    seqlock.finish();
                }
                Ok(())
            }
            Err(err) => {
                if let Some(seqlock) = seqlock {
                    self.core.purge_touched_on_error(ops.iter().copied());
                    seqlock.finish();
                }
                Err(err)
            }
        }
    }

    fn clear_all_impl(&self) -> Result<(), StateError> {
        let _write_guard = self.core.lock_write();
        let seqlock = CommitSeqlockGuard::begin(&self.core, false);
        self.core.purge_all_shards(true);
        let res = self.inner.clear_all();
        if let Some(seqlock) = seqlock {
            seqlock.finish();
        }
        res
    }

    fn begin_bulk_load_impl(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
        let write_guard = self.core.lock_write();
        let seqlock = CommitSeqlockGuard::begin(&self.core, true);
        self.core.purge_all_shards(true);
        match self.inner.begin_bulk_load() {
            Ok(inner_writer) => Ok(Box::new(CachedBulkLoadWriter {
                inner: Some(inner_writer),
                core: &self.core,
                seqlock,
                _write_guard: write_guard,
            })),
            Err(err) => {
                if let Some(seqlock) = seqlock {
                    seqlock.finish();
                }
                Err(err)
            }
        }
    }

    fn shadow_verify_get(
        &self,
        slot: StorageSlot,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StateError> {
        if self.core.is_poisoned() {
            self.core
                .metrics
                .bypass_poisoned
                .fetch_add(1, Ordering::Relaxed);
            return self.inner.get(slot, key);
        }
        let l1_val = self.get_cached(slot, key)?;
        let inner_val = self.inner.get(slot, key)?;
        if l1_val != inner_val {
            self.core
                .metrics
                .shadow_mismatches
                .fetch_add(1, Ordering::Relaxed);
            self.core.poison_now(&format!(
                "shadow_verify mismatch in slot {} (key_len={})",
                slot.table_name(),
                key.len()
            ));
        }
        Ok(inner_val)
    }

    #[cfg(test)]
    pub(crate) fn corrupt_cached_value_for_test(
        &self,
        slot: StorageSlot,
        key: &[u8],
        bogus: Vec<u8>,
    ) {
        let (shard_slot, _) = self.core.shard_for(slot, key);
        let mut shard = shard_slot
            .lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let lookup = LookupKey { slot, key };
        if let Some(entry) = shard.entries.get_mut(&lookup as &dyn CacheKeyRef) {
            entry.value = CachedValue::Live(bogus.into_boxed_slice());
        }
    }

    #[cfg(test)]
    pub(crate) fn shard_absent_q_len_for_test(&self, slot: StorageSlot, key: &[u8]) -> usize {
        let (shard_slot, _) = self.core.shard_for(slot, key);
        let shard = shard_slot
            .lock
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        shard.absent_q.len()
    }

    #[cfg(test)]
    pub(crate) fn shard_index_for_test(&self, slot: StorageSlot, key: &[u8]) -> usize {
        let fp = hash_slot_key(&self.core.shard_hasher, slot, key);
        ((fp >> 32) ^ fp) as usize & (L1_NUM_SHARDS - 1)
    }
}

/// Single-writer handle passed to `ChainState` (non-`Clone`).
///
/// All mutations update/invalidate the shared L1 cache synchronously under the `commit_gen`
/// seqlock. All reads bypass L1 directly to `inner` by default (`serve_writer_reads = false`) so
/// consensus execution has zero Phase 1 L1 exposure.
///
/// Intentionally does **NOT** implement [`Clone`] to enforce the single-writer invariant at
/// compile time:
///
/// ```compile_fail,E0599
/// use antelope_state::{CachedFinalizedBackend, L1CacheConfig, MemBackend};
///
/// let (writer, _reader) = CachedFinalizedBackend::new(
///     MemBackend::new(),
///     L1CacheConfig::with_capacity_bytes(64 * 1024),
/// )
/// .into_split_handles();
/// let _dup = writer.clone();
/// ```
pub struct WriterFinalizedHandle<B: FinalizedBackend> {
    shared: Arc<CachedFinalizedBackend<B>>,
}

impl<B: FinalizedBackend> WriterFinalizedHandle<B> {
    /// Captures a lock-free point-in-time [`L1CacheStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> L1CacheStats {
        self.shared.stats()
    }

    /// Captures the current Top-64 hot contracts sorted descending by decayed hit weight.
    #[must_use]
    pub fn warm_contracts(&self) -> Vec<WarmContractEntry> {
        self.shared.warm_contracts()
    }

    /// Returns a non-generic [`L1CacheStatsHandle`] for telemetry hubs without retaining `B`.
    #[must_use]
    pub fn stats_handle(&self) -> L1CacheStatsHandle {
        self.shared.stats_handle()
    }

    /// Returns `true` iff a mid-commit panic permanently poisoned this L1 cache into bypass mode.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.shared.is_poisoned()
    }

    #[cfg(test)]
    pub(crate) fn corrupt_cached_value_for_test(
        &self,
        slot: StorageSlot,
        key: &[u8],
        bogus: Vec<u8>,
    ) {
        self.shared.corrupt_cached_value_for_test(slot, key, bogus);
    }
}

impl<B: FinalizedBackend> FinalizedBackend for WriterFinalizedHandle<B> {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if self.shared.core.cfg.shadow_verify {
            return self.shared.shadow_verify_get(slot, key);
        }
        if self.shared.core.cfg.serve_writer_reads {
            return self.shared.get_cached(slot, key);
        }
        self.shared.inner.get(slot, key)
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        if self.shared.core.cfg.shadow_verify {
            return match self.shared.shadow_verify_get(slot, key)? {
                Some(bytes) => {
                    f(&bytes);
                    Ok(true)
                }
                None => Ok(false),
            };
        }
        if self.shared.core.cfg.serve_writer_reads {
            return self.shared.get_with_bytes_cached(slot, key, f);
        }
        self.shared.inner.get_with_bytes(slot, key, f)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared.inner.prev_le(slot, target)
    }

    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared.inner.lower_bound_with_bytes(slot, target, f)
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared.inner.upper_bound_with_bytes(slot, target, f)
    }

    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared.inner.prev_before_with_bytes(slot, target, f)
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared.inner.prev_le_with_bytes(slot, target, f)
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared.inner.lower_bound_while(slot, target, f)
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared.inner.upper_bound_while(slot, target, f)
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared.inner.prev_before_while(slot, target, f)
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared.inner.prev_le_while(slot, target, f)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.shared.inner.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.shared.inner.for_each_in_slot(slot, f)
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.shared.inner.read_watermark()
    }

    fn supports_snapshot_reads(&self) -> bool {
        self.shared.inner.supports_snapshot_reads()
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        self.shared
            .inner
            .scan_prefix_at_watermark(slot, prefix, after_key, limit)
    }

    fn scan_prefix_at_watermark_bounded(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<MvccScanPage, StateError> {
        self.shared
            .inner
            .scan_prefix_at_watermark_bounded(slot, prefix, after_key, limit, max_bytes)
    }

    fn begin_read_scope(&self) -> Result<Option<Box<dyn Any>>, StateError> {
        self.shared.begin_read_scope_impl()
    }

    fn apply_batch(
        &self,
        ops: &[StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.shared.apply_batch_impl(ops, durability_override)
    }

    fn apply_batch_refs(
        &self,
        ops: &[&StorageWriteOp],
        durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        self.shared.apply_batch_refs_impl(ops, durability_override)
    }

    fn begin_bulk_load(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
        self.shared.begin_bulk_load_impl()
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.shared.clear_all_impl()
    }

    fn sync(&self) -> Result<(), StateError> {
        self.shared.inner.sync()
    }

    fn sync_async(&self) -> Result<(), StateError> {
        self.shared.inner.sync_async()
    }

    fn disk_bytes(&self) -> u64 {
        self.shared.inner.disk_bytes()
    }

    fn read_persisted_identity(
        &self,
    ) -> Result<Option<antelope_primitives::PersistedIdentity>, StateError> {
        self.shared.inner.read_persisted_identity()
    }

    fn write_persisted_identity(
        &self,
        identity: &antelope_primitives::PersistedIdentity,
    ) -> Result<(), StateError> {
        self.shared.inner.write_persisted_identity(identity)
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        self.shared.inner.is_empty_finalized()
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        self.shared.inner.has_non_empty_reserved_wire_slots()
    }

    fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
        self.shared.inner.read_persisted_slot_map()
    }

    fn write_persisted_slot_map(&self, slot_map: &SlotMap) -> Result<(), StateError> {
        self.shared.inner.write_persisted_slot_map(slot_map)
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        identity: &antelope_primitives::PersistedIdentity,
        slot_map: &SlotMap,
    ) -> Result<(), StateError> {
        self.shared
            .inner
            .write_persisted_identity_and_slot_map(identity, slot_map)
    }
}

/// Read-only handle passed to off-thread finalized state consumers (`FinalizedReadView`,
/// `DeepApiServer`, `AccountQueryIndex`, SHiP delta read scopes).
///
/// Serves eligible point lookups (`get`, `get_with_bytes`) via the 64-shard S3-FIFO L1 cache
/// obeying `FM-06` (`L1-01`), bypasses L1 on all scans, and fails closed on every write method.
pub struct ReaderFinalizedHandle<B: FinalizedBackend> {
    shared: Arc<CachedFinalizedBackend<B>>,
}

impl<B: FinalizedBackend> Clone for ReaderFinalizedHandle<B> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<B: FinalizedBackend> ReaderFinalizedHandle<B> {
    /// Captures a lock-free point-in-time [`L1CacheStats`] snapshot.
    #[must_use]
    pub fn stats(&self) -> L1CacheStats {
        self.shared.stats()
    }

    /// Captures the current Top-64 hot contracts sorted descending by decayed hit weight.
    #[must_use]
    pub fn warm_contracts(&self) -> Vec<WarmContractEntry> {
        self.shared.warm_contracts()
    }

    /// Returns a non-generic [`L1CacheStatsHandle`] for telemetry hubs without retaining `B`.
    #[must_use]
    pub fn stats_handle(&self) -> L1CacheStatsHandle {
        self.shared.stats_handle()
    }

    /// Returns `true` iff a mid-commit panic permanently poisoned this L1 cache into bypass mode.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.shared.is_poisoned()
    }

    #[cfg(test)]
    pub(crate) fn shard_absent_q_len_for_test(&self, slot: StorageSlot, key: &[u8]) -> usize {
        self.shared.shard_absent_q_len_for_test(slot, key)
    }

    #[cfg(test)]
    pub(crate) fn shard_index_for_test(&self, slot: StorageSlot, key: &[u8]) -> usize {
        self.shared.shard_index_for_test(slot, key)
    }
}

fn read_only_write_err(op: &str) -> StateError {
    StateError::InvalidOperation(format!(
        "ReaderFinalizedHandle is read-only and refuses mutating operation '{op}'"
    ))
}

impl<B: FinalizedBackend> FinalizedBackend for ReaderFinalizedHandle<B> {
    fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.shared.get_cached(slot, key)
    }

    fn get_with_bytes(
        &self,
        slot: StorageSlot,
        key: &[u8],
        f: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, StateError> {
        self.shared.get_with_bytes_cached(slot, key, f)
    }

    fn lower_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.lower_bound(slot, target)
    }

    fn upper_bound(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.upper_bound(slot, target)
    }

    fn prev_before(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_before(slot, target)
    }

    fn prev_le(
        &self,
        slot: StorageSlot,
        target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_le(slot, target)
    }

    fn lower_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.lower_bound_with_bytes(slot, target, f)
    }

    fn upper_bound_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.upper_bound_with_bytes(slot, target, f)
    }

    fn prev_before_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_before_with_bytes(slot, target, f)
    }

    fn prev_le_with_bytes(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_le_with_bytes(slot, target, f)
    }

    fn lower_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.lower_bound_while(slot, target, f)
    }

    fn upper_bound_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.upper_bound_while(slot, target, f)
    }

    fn prev_before_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_before_while(slot, target, f)
    }

    fn prev_le_while(
        &self,
        slot: StorageSlot,
        target: &[u8],
        f: SlotScanVisitor<'_>,
    ) -> Result<(), StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.prev_le_while(slot, target, f)
    }

    fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
        self.shared.inner.slot_len(slot)
    }

    fn for_each_in_slot(&self, slot: StorageSlot, f: SlotVisitor<'_>) -> Result<(), StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inner.for_each_in_slot(slot, f)
    }

    fn read_watermark(&self) -> Result<MvccWatermark, StateError> {
        self.shared.inner.read_watermark()
    }

    fn supports_snapshot_reads(&self) -> bool {
        self.shared.inner.supports_snapshot_reads()
    }

    fn scan_prefix_at_watermark(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<MvccScanPage, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared
            .inner
            .scan_prefix_at_watermark(slot, prefix, after_key, limit)
    }

    fn scan_prefix_at_watermark_bounded(
        &self,
        slot: StorageSlot,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<MvccScanPage, StateError> {
        self.shared
            .core
            .metrics
            .bypass_scan
            .fetch_add(1, Ordering::Relaxed);
        self.shared
            .inner
            .scan_prefix_at_watermark_bounded(slot, prefix, after_key, limit, max_bytes)
    }

    fn begin_read_scope(&self) -> Result<Option<Box<dyn Any>>, StateError> {
        self.shared.begin_read_scope_impl()
    }

    fn apply_batch(
        &self,
        _ops: &[StorageWriteOp],
        _durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        Err(read_only_write_err("apply_batch"))
    }

    fn apply_batch_refs(
        &self,
        _ops: &[&StorageWriteOp],
        _durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        Err(read_only_write_err("apply_batch_refs"))
    }

    fn begin_bulk_load(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
        Err(read_only_write_err("begin_bulk_load"))
    }

    fn clear_all(&self) -> Result<(), StateError> {
        Err(read_only_write_err("clear_all"))
    }

    fn sync(&self) -> Result<(), StateError> {
        Err(read_only_write_err("sync"))
    }

    fn sync_async(&self) -> Result<(), StateError> {
        Err(read_only_write_err("sync_async"))
    }

    fn disk_bytes(&self) -> u64 {
        self.shared.inner.disk_bytes()
    }

    fn read_persisted_identity(
        &self,
    ) -> Result<Option<antelope_primitives::PersistedIdentity>, StateError> {
        self.shared.inner.read_persisted_identity()
    }

    fn write_persisted_identity(
        &self,
        _identity: &antelope_primitives::PersistedIdentity,
    ) -> Result<(), StateError> {
        Err(read_only_write_err("write_persisted_identity"))
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        self.shared.inner.is_empty_finalized()
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        self.shared.inner.has_non_empty_reserved_wire_slots()
    }

    fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
        self.shared.inner.read_persisted_slot_map()
    }

    fn write_persisted_slot_map(&self, _slot_map: &SlotMap) -> Result<(), StateError> {
        Err(read_only_write_err("write_persisted_slot_map"))
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        _identity: &antelope_primitives::PersistedIdentity,
        _slot_map: &SlotMap,
    ) -> Result<(), StateError> {
        Err(read_only_write_err("write_persisted_identity_and_slot_map"))
    }
}

impl<B: FinalizedBackend> ReaderFinalizedHandle<B> {
    /// Returns the active [`SlotMap`] bound to this cached backend.
    #[must_use]
    pub fn slot_map(&self) -> &SlotMap {
        self.shared.slot_map()
    }

    /// Resolves `raw_slot_id` through [`SlotMap::resolve`] and reports whether point lookups
    /// are eligible for L1 caching (module tables default to L1 pass-through `Bypass`).
    pub fn is_raw_slot_cacheable(&self, raw_slot_id: u8) -> Result<bool, SlotResolveError> {
        self.shared.is_raw_slot_cacheable(raw_slot_id)
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::str::FromStr;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    use tempfile::tempdir;

    use super::*;
    use crate::backend::{DurabilityMode, MemBackend, RedbBackend};
    use crate::keys::{encode_primary_row_key, encode_table_key, encode_u64_key};
    use crate::mdbx_backend::MdbxBackend;
    use crate::state::{FinalizedCheckpoint, META_CHECKPOINT_KEY};

    /// Fault-injecting backend wrapper used to test error purges and mid-commit panic poisoning.
    struct FaultBackend<B: FinalizedBackend> {
        inner: B,
        fail_next_write: AtomicBool,
        panic_next_write: AtomicBool,
        mutate_before_fault: AtomicBool,
        panic_on_bulk_finish: AtomicBool,
        read_calls: AtomicUsize,
    }

    impl<B: FinalizedBackend> FaultBackend<B> {
        fn new(inner: B) -> Arc<Self> {
            Arc::new(Self {
                inner,
                fail_next_write: AtomicBool::new(false),
                panic_next_write: AtomicBool::new(false),
                mutate_before_fault: AtomicBool::new(false),
                panic_on_bulk_finish: AtomicBool::new(false),
                read_calls: AtomicUsize::new(0),
            })
        }
    }

    struct FaultBulkWriter<'a> {
        inner: Box<dyn BulkLoadWriter + 'a>,
        panic_on_finish: bool,
    }

    impl BulkLoadWriter for FaultBulkWriter<'_> {
        fn append_sorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.inner.append_sorted(slot, key, value)
        }

        fn put_unsorted(
            &mut self,
            slot: StorageSlot,
            key: &[u8],
            value: &[u8],
        ) -> Result<(), StateError> {
            self.inner.put_unsorted(slot, key, value)
        }

        fn finish(self: Box<Self>) -> Result<(), StateError> {
            if self.panic_on_finish {
                panic!("injected bulk finish panic");
            }
            self.inner.finish()
        }
    }

    impl<B: FinalizedBackend> FinalizedBackend for FaultBackend<B> {
        fn get(&self, slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.get(slot, key)
        }

        fn get_with_bytes(
            &self,
            slot: StorageSlot,
            key: &[u8],
            f: &mut dyn FnMut(&[u8]),
        ) -> Result<bool, StateError> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.get_with_bytes(slot, key, f)
        }

        fn lower_bound(
            &self,
            slot: StorageSlot,
            target: &[u8],
        ) -> Result<Option<KeyValuePair>, StateError> {
            self.inner.lower_bound(slot, target)
        }

        fn upper_bound(
            &self,
            slot: StorageSlot,
            target: &[u8],
        ) -> Result<Option<KeyValuePair>, StateError> {
            self.inner.upper_bound(slot, target)
        }

        fn prev_before(
            &self,
            slot: StorageSlot,
            target: &[u8],
        ) -> Result<Option<KeyValuePair>, StateError> {
            self.inner.prev_before(slot, target)
        }

        fn prev_le(
            &self,
            slot: StorageSlot,
            target: &[u8],
        ) -> Result<Option<KeyValuePair>, StateError> {
            self.inner.prev_le(slot, target)
        }

        fn slot_len(&self, slot: StorageSlot) -> Result<u64, StateError> {
            self.inner.slot_len(slot)
        }

        fn for_each_in_slot(
            &self,
            slot: StorageSlot,
            f: SlotVisitor<'_>,
        ) -> Result<(), StateError> {
            self.inner.for_each_in_slot(slot, f)
        }

        fn supports_snapshot_reads(&self) -> bool {
            self.inner.supports_snapshot_reads()
        }

        fn begin_read_scope(&self) -> Result<Option<Box<dyn Any>>, StateError> {
            self.inner.begin_read_scope()
        }

        fn apply_batch(
            &self,
            ops: &[StorageWriteOp],
            durability_override: Option<DurabilityMode>,
        ) -> Result<(), StateError> {
            let panic_now = self.panic_next_write.swap(false, Ordering::SeqCst);
            let fail_now = self.fail_next_write.swap(false, Ordering::SeqCst);
            if (panic_now || fail_now) && self.mutate_before_fault.load(Ordering::SeqCst) {
                let _ = self.inner.apply_batch(ops, durability_override);
            }
            if panic_now {
                panic!("injected mid-commit panic");
            }
            if fail_now {
                return Err(StateError::Backend("injected apply_batch failure".into()));
            }
            self.inner.apply_batch(ops, durability_override)
        }

        fn apply_batch_refs(
            &self,
            ops: &[&StorageWriteOp],
            durability_override: Option<DurabilityMode>,
        ) -> Result<(), StateError> {
            let panic_now = self.panic_next_write.swap(false, Ordering::SeqCst);
            let fail_now = self.fail_next_write.swap(false, Ordering::SeqCst);
            if (panic_now || fail_now) && self.mutate_before_fault.load(Ordering::SeqCst) {
                let _ = self.inner.apply_batch_refs(ops, durability_override);
            }
            if panic_now {
                panic!("injected mid-commit panic refs");
            }
            if fail_now {
                return Err(StateError::Backend(
                    "injected apply_batch_refs failure".into(),
                ));
            }
            self.inner.apply_batch_refs(ops, durability_override)
        }

        fn begin_bulk_load(&self) -> Result<Box<dyn BulkLoadWriter + '_>, StateError> {
            let inner = self.inner.begin_bulk_load()?;
            let panic_on_finish = self.panic_on_bulk_finish.swap(false, Ordering::SeqCst);
            Ok(Box::new(FaultBulkWriter {
                inner,
                panic_on_finish,
            }))
        }

        fn clear_all(&self) -> Result<(), StateError> {
            self.inner.clear_all()
        }

        fn sync(&self) -> Result<(), StateError> {
            self.inner.sync()
        }

        fn disk_bytes(&self) -> u64 {
            self.inner.disk_bytes()
        }

        fn read_persisted_identity(
            &self,
        ) -> Result<Option<antelope_primitives::PersistedIdentity>, StateError> {
            self.inner.read_persisted_identity()
        }

        fn write_persisted_identity(
            &self,
            identity: &antelope_primitives::PersistedIdentity,
        ) -> Result<(), StateError> {
            self.inner.write_persisted_identity(identity)
        }

        fn is_empty_finalized(&self) -> Result<bool, StateError> {
            self.inner.is_empty_finalized()
        }

        fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
            self.inner.has_non_empty_reserved_wire_slots()
        }

        fn read_persisted_slot_map(&self) -> Result<Option<SlotMap>, StateError> {
            self.inner.read_persisted_slot_map()
        }

        fn write_persisted_slot_map(&self, slot_map: &SlotMap) -> Result<(), StateError> {
            self.inner.write_persisted_slot_map(slot_map)
        }

        fn write_persisted_identity_and_slot_map(
            &self,
            identity: &antelope_primitives::PersistedIdentity,
            slot_map: &SlotMap,
        ) -> Result<(), StateError> {
            self.inner
                .write_persisted_identity_and_slot_map(identity, slot_map)
        }
    }

    fn kv_key(code: &str, scope: u64, table: u64, pk: u64) -> Vec<u8> {
        let code_raw = Name::from_str(code).expect("valid name").as_u64();
        encode_primary_row_key(code_raw, scope, table, pk).to_vec()
    }

    fn make_ckpt_op(block_num: u32) -> StorageWriteOp {
        let mut block_id = [0u8; 32];
        block_id[0..4].copy_from_slice(&block_num.to_be_bytes());
        StorageWriteOp::Put {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_KEY.to_vec(),
            value: FinalizedCheckpoint {
                block_num,
                block_id,
            }
            .encode()
            .to_vec(),
        }
    }

    #[test]
    fn split_handles_zero_consensus_exposure_and_read_only_fail_closed() {
        let fault = FaultBackend::new(MemBackend::new());
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        assert!(!cfg.serve_writer_reads);
        assert!(!cfg.shadow_verify);
        let cache = CachedFinalizedBackend::new(Arc::clone(&fault), cfg);
        let (writer, reader) = cache.into_split_handles();

        let key = kv_key("eosio.token", 1, 2, 42);
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: key.clone(),
                    value: b"v1".to_vec(),
                }],
                None,
            )
            .unwrap();

        // Phase 1 default: writer reads bypass L1 completely (zero consensus-path exposure).
        assert_eq!(
            writer.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"v1".as_slice())
        );
        let mut seen = Vec::new();
        assert!(
            writer
                .get_with_bytes(StorageSlot::KeyValue, &key, &mut |b| seen
                    .extend_from_slice(b))
                .unwrap()
        );
        assert_eq!(seen, b"v1");
        assert_eq!(fault.read_calls.load(Ordering::Relaxed), 2);
        let st = writer.stats();
        assert_eq!(st.hits_total, 0);
        assert_eq!(st.misses_total, 0);
        assert_eq!(st.live_entries, 0);

        // Reader serves through L1: 1st call misses + admits, 2nd & 3rd hit L1 without touching inner.
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(fault.read_calls.load(Ordering::Relaxed), 3);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"v1".as_slice())
        );
        let mut seen_reader = Vec::new();
        assert!(
            reader
                .get_with_bytes(StorageSlot::KeyValue, &key, &mut |b| {
                    seen_reader.extend_from_slice(b)
                })
                .unwrap()
        );
        assert_eq!(seen_reader, b"v1");
        assert_eq!(
            fault.read_calls.load(Ordering::Relaxed),
            3,
            "L1 hits must not call inner backend"
        );
        assert_eq!(reader.stats().hits_total, 2);
        assert_eq!(reader.stats().misses_total, 1);

        // Write-through via writer updates cached value synchronously.
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: key.clone(),
                    value: b"v2".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"v2".as_slice())
        );
        assert_eq!(fault.read_calls.load(Ordering::Relaxed), 3);
        assert_eq!(reader.stats().invalidations_put_update, 1);

        // ReaderFinalizedHandle fails closed on EVERY mutating method.
        let op = StorageWriteOp::Delete {
            slot: StorageSlot::KeyValue,
            key: key.clone(),
        };
        assert!(matches!(
            reader.apply_batch(std::slice::from_ref(&op), None),
            Err(StateError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.apply_batch_refs(&[&op], None),
            Err(StateError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.clear_all(),
            Err(StateError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.begin_bulk_load(),
            Err(StateError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.sync(),
            Err(StateError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.sync_async(),
            Err(StateError::InvalidOperation(_))
        ));

        // Phase 1B opt-in: `serve_writer_reads` and `shadow_verify` mismatch detection.
        let mut shadow_cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        shadow_cfg.serve_writer_reads = true;
        shadow_cfg.shadow_verify = true;
        let (w2, r2) =
            CachedFinalizedBackend::new(MemBackend::new(), shadow_cfg).into_split_handles();
        w2.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: key.clone(),
                value: b"truth".to_vec(),
            }],
            None,
        )
        .unwrap();
        // Warm L1 and verify shadow match succeeds.
        assert_eq!(
            w2.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"truth".as_slice())
        );
        assert_eq!(
            w2.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"truth".as_slice())
        );
        assert_eq!(w2.stats().shadow_mismatches_total, 0);
        assert!(!w2.is_poisoned());

        // Inject an artificial L1 corruption and prove shadow_verify logs, counts, poisons L1,
        // and returns inner's authoritative value (`Ok(Some(b"truth"))`) without halting execution.
        w2.corrupt_cached_value_for_test(StorageSlot::KeyValue, &key, b"corrupt".to_vec());
        assert_eq!(
            w2.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"truth".as_slice())
        );
        assert_eq!(w2.stats().shadow_mismatches_total, 1);
        assert!(w2.is_poisoned());
        assert!(w2.stats().poisoned);

        // Subsequent reads through both writer and reader bypass L1 cleanly without incrementing
        // `shadow_mismatches_total` further.
        let bypass_before = w2.stats().bypass_poisoned;
        assert_eq!(
            w2.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"truth".as_slice())
        );
        assert_eq!(
            r2.get(StorageSlot::KeyValue, &key).unwrap().as_deref(),
            Some(b"truth".as_slice())
        );
        let st_after_poison = w2.stats();
        assert_eq!(st_after_poison.shadow_mismatches_total, 1);
        assert!(st_after_poison.bypass_poisoned >= bypass_before + 2);
    }

    #[test]
    fn slot_allowlist_and_max_entry_bytes_enforced() {
        let mut cfg = L1CacheConfig::with_capacity_bytes(2 * 1024 * 1024);
        cfg.max_entry_bytes = 256;
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        let small_key = encode_u64_key(7).to_vec();
        let small_val = vec![0xAB; 32];
        let mut ops = Vec::new();
        for slot in StorageSlot::ALL {
            ops.push(StorageWriteOp::Put {
                slot,
                key: small_key.clone(),
                value: small_val.clone(),
            });
        }
        // Oversized row in cacheable slot (`key.len() + val.len() > 256`).
        let big_key = kv_key("eosio.token", 1, 2, 999);
        ops.push(StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: big_key.clone(),
            value: vec![0xCD; 300],
        });
        writer.apply_batch(&ops, None).unwrap();

        for slot in StorageSlot::ALL {
            let v1 = reader.get(slot, &small_key).unwrap();
            let v2 = reader.get(slot, &small_key).unwrap();
            assert_eq!(v1.as_deref(), Some(small_val.as_slice()));
            assert_eq!(v2.as_deref(), Some(small_val.as_slice()));
        }

        let st = reader.stats();
        assert_eq!(st.live_entries, CACHEABLE_SLOTS.len() as u64);
        assert_eq!(st.hits_total, CACHEABLE_SLOTS.len() as u64);
        assert_eq!(st.misses_total, CACHEABLE_SLOTS.len() as u64);
        let excluded_slots = (NUM_STORAGE_SLOTS - CACHEABLE_SLOTS.len()) as u64;
        assert_eq!(st.bypass_slot_excluded, excluded_slots * 2);

        // Oversized row must bypass admission and increment `bypass_oversize`.
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &big_key)
                .unwrap()
                .unwrap()
                .len(),
            300
        );
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &big_key)
                .unwrap()
                .unwrap()
                .len(),
            300
        );
        let st2 = reader.stats();
        assert_eq!(st2.bypass_oversize, 2);
        assert_eq!(st2.live_entries, CACHEABLE_SLOTS.len() as u64);
    }

    #[test]
    fn g03_mvcc_concurrency_stress_mdbx_16_readers_vs_500_commits() {
        let dir = tempdir().unwrap();
        let mdbx = MdbxBackend::open_or_create(dir.path(), DurabilityMode::NoMetaSync).unwrap();
        // Tight 128 KiB cache with 256 keys of 256 B each (~145 KiB accounted > ~102 KiB M budget)
        // so real S3-FIFO evictions fire heavily alongside concurrent MVCC reads and commits.
        let cfg = L1CacheConfig::with_capacity_bytes(128 * 1024);
        let (writer, reader) = CachedFinalizedBackend::new(mdbx, cfg).into_split_handles();

        const NUM_KEYS: usize = 256;
        const VAL_LEN: usize = 256;
        const NUM_COMMITS: u32 = 500;
        const BASE_LIB: u32 = 100;
        const PINNED_READERS: usize = 8;
        const DYNAMIC_READERS: usize = 8;

        let make_val = |lib: u32, idx: usize| -> Vec<u8> {
            let fill = (lib as u8) ^ (idx as u8);
            let mut val = vec![fill; VAL_LEN];
            val[0..4].copy_from_slice(&lib.to_be_bytes());
            val[4..8].copy_from_slice(&(idx as u32).to_be_bytes());
            val
        };

        let keys: Vec<Vec<u8>> = (0..NUM_KEYS)
            .map(|i| kv_key("eosio.token", 1, 1, i as u64))
            .collect();

        // Seed block 100 state (`LIB = 100`).
        let mut init_ops = Vec::with_capacity(NUM_KEYS + 1);
        init_ops.push(make_ckpt_op(BASE_LIB));
        for (i, k) in keys.iter().enumerate() {
            init_ops.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k.clone(),
                value: make_val(BASE_LIB, i),
            });
        }
        writer.apply_batch(&init_ops, None).unwrap();

        // Warm keys into L1 (3 reads per key so rows promote through Ghost into `M` and force real
        // evictions once `NUM_KEYS` exceeds the 128 KiB budget).
        for k in &keys {
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
        }
        assert!(reader.stats().live_entries > 0);
        assert!(reader.stats().evictions_total > 0);

        let pinned_barrier = Arc::new(Barrier::new(PINNED_READERS + DYNAMIC_READERS + 1));
        let writer_done = Arc::new(AtomicBool::new(false));
        let keys_arc = Arc::new(keys);
        let mut handles = Vec::with_capacity(PINNED_READERS + DYNAMIC_READERS);

        // 8 long-lived readers pinned strictly at LIB = 100 across all 500 concurrent commits.
        for _ in 0..PINNED_READERS {
            let r = reader.clone();
            let ks = Arc::clone(&keys_arc);
            let bar = Arc::clone(&pinned_barrier);
            let done = Arc::clone(&writer_done);
            handles.push(thread::spawn(move || {
                let _scope = r.begin_read_scope().unwrap();
                let wm = r.read_watermark().unwrap();
                assert_eq!(wm.lib_block_num, BASE_LIB);
                bar.wait();
                let mut checks = 0u64;
                while !done.load(Ordering::Acquire) || checks < 20 {
                    for (i, k) in ks.iter().enumerate() {
                        let val = r
                            .get(StorageSlot::KeyValue, k)
                            .unwrap()
                            .expect("block 100 row must never disappear inside pinned scope");
                        assert_eq!(val.len(), VAL_LEN);
                        let seen_lib = u32::from_be_bytes(val[0..4].try_into().unwrap());
                        let seen_idx = u32::from_be_bytes(val[4..8].try_into().unwrap());
                        assert_eq!(
                            seen_lib, BASE_LIB,
                            "torn read in pinned LIB=100 scope for key {i}: saw LIB {seen_lib}"
                        );
                        assert_eq!(seen_idx, i as u32);
                        assert_eq!(val[VAL_LEN - 1], (BASE_LIB as u8) ^ (i as u8));
                    }
                    checks += 1;
                }
            }));
        }

        // 8 dynamic readers continuously opening fresh MVCC scopes (before, during, and after
        // commits) and asserting every key in a scope matches `read_watermark().lib_block_num`.
        for tid in 0..DYNAMIC_READERS {
            let r = reader.clone();
            let ks = Arc::clone(&keys_arc);
            let bar = Arc::clone(&pinned_barrier);
            let done = Arc::clone(&writer_done);
            handles.push(thread::spawn(move || {
                // Verify a pinned scope opened BEFORE commits sees BASE_LIB cleanly with L1 hits.
                {
                    let _pre_scope = r.begin_read_scope().unwrap();
                    let wm = r.read_watermark().unwrap();
                    assert_eq!(wm.lib_block_num, BASE_LIB);
                    for i in 0..16 {
                        let val = r.get(StorageSlot::KeyValue, &ks[i]).unwrap().unwrap();
                        assert_eq!(u32::from_be_bytes(val[0..4].try_into().unwrap()), BASE_LIB);
                    }
                }
                bar.wait();
                let mut post_commit_pass = false;
                loop {
                    let is_done = done.load(Ordering::Acquire);
                    let _scope = r.begin_read_scope().unwrap();
                    let wm = r.read_watermark().unwrap();
                    let lib = wm.lib_block_num;
                    // Read a rotating slice + hot prefix twice per scope to exercise L1 hits,
                    // admissions, evictions, and concurrent bypasses under contention.
                    let start = (tid * 32) % NUM_KEYS;
                    for offset in 0..NUM_KEYS {
                        let i = (start + offset) % NUM_KEYS;
                        let k = &ks[i];
                        let expected_deleted = lib > BASE_LIB && (i % 8 == 7) && (lib % 2 == 1);
                        let mut got = None;
                        let found = r
                            .get_with_bytes(StorageSlot::KeyValue, k, &mut |b| {
                                got = Some(b.to_vec());
                            })
                            .unwrap();
                        if expected_deleted {
                            assert!(
                                !found,
                                "torn read: key {i} should be deleted at LIB {lib}, saw {got:?}"
                            );
                        } else {
                            let bytes = got.unwrap_or_else(|| {
                                panic!("torn read: key {i} missing at LIB {lib}")
                            });
                            assert_eq!(bytes.len(), VAL_LEN);
                            let seen_lib = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
                            let seen_idx = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
                            assert_eq!(
                                seen_lib, lib,
                                "torn read: key {i} had LIB {seen_lib} inside watermark LIB {lib}"
                            );
                            assert_eq!(seen_idx, i as u32);
                            assert_eq!(bytes[VAL_LEN - 1], (lib as u8) ^ (i as u8));
                        }
                    }
                    if is_done {
                        if post_commit_pass {
                            break;
                        }
                        post_commit_pass = true;
                    }
                }
            }));
        }

        // Wait until all 16 readers are initialized before applying 500 commits.
        pinned_barrier.wait();

        for step in 1..=NUM_COMMITS {
            let lib = BASE_LIB + step;
            let mut batch = Vec::with_capacity(NUM_KEYS + 1);
            batch.push(make_ckpt_op(lib));
            for (i, k) in keys_arc.iter().enumerate() {
                if i % 8 == 7 && lib % 2 == 1 {
                    batch.push(StorageWriteOp::Delete {
                        slot: StorageSlot::KeyValue,
                        key: k.clone(),
                    });
                } else {
                    batch.push(StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k.clone(),
                        value: make_val(lib, i),
                    });
                }
            }
            let refs: Vec<&StorageWriteOp> = batch.iter().collect();
            writer.apply_batch_refs(&refs, None).unwrap();
        }
        writer_done.store(true, Ordering::Release);

        for h in handles {
            h.join().expect("reader thread panicked");
        }

        // After all 500 commits finish, fresh/unpinned readers must see final LIB = 600.
        let final_lib = BASE_LIB + NUM_COMMITS;
        for (i, k) in keys_arc.iter().enumerate() {
            let got = reader.get(StorageSlot::KeyValue, k).unwrap().unwrap();
            assert_eq!(got.len(), VAL_LEN);
            let seen_lib = u32::from_be_bytes(got[0..4].try_into().unwrap());
            assert_eq!(seen_lib, final_lib, "key {i} must reflect final LIB");
        }
        let st = reader.stats();
        assert!(!st.poisoned);
        assert!(st.bypass_mvcc_stale > 0);
        assert!(st.hits_total > 0);
        assert!(st.evictions_total > 0);
        assert!(st.resident_bytes <= st.capacity_bytes);
    }

    #[test]
    fn g03_mvcc_concurrency_stress_mem_backend() {
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        const NUM_KEYS: usize = 32;
        const NUM_READERS: usize = 16;
        let keys: Arc<Vec<Vec<u8>>> = Arc::new(
            (0..NUM_KEYS as u64)
                .map(|i| kv_key("eosio", 1, 2, i))
                .collect(),
        );
        let init_ops: Vec<StorageWriteOp> = keys
            .iter()
            .map(|k| StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k.clone(),
                value: 0u32.to_be_bytes().to_vec(),
            })
            .collect();
        writer.apply_batch(&init_ops, None).unwrap();
        // Warm all 32 keys into L1 (2 reads each -> hit on 2nd read and promotion).
        for k in keys.iter() {
            assert_eq!(
                reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                Some(&0u32.to_be_bytes()[..])
            );
            assert_eq!(
                reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                Some(&0u32.to_be_bytes()[..])
            );
        }

        let start_barrier = Arc::new(Barrier::new(NUM_READERS + 1));
        let done = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(NUM_READERS);
        for _ in 0..NUM_READERS {
            let r = reader.clone();
            let ks = Arc::clone(&keys);
            let bar = Arc::clone(&start_barrier);
            let d = Arc::clone(&done);
            handles.push(thread::spawn(move || {
                let mut last_epoch = [0u32; NUM_KEYS];
                bar.wait();
                while !d.load(Ordering::Acquire) {
                    for (i, k) in ks.iter().enumerate() {
                        if let Some(val) = r.get(StorageSlot::KeyValue, k).unwrap() {
                            assert_eq!(val.len(), 4);
                            let seen_epoch = u32::from_be_bytes(val.try_into().unwrap());
                            assert!(seen_epoch <= 500);
                            assert!(
                                seen_epoch >= last_epoch[i],
                                "non-monotonic / stale L1 read on key {i}: saw epoch {seen_epoch} after {}",
                                last_epoch[i]
                            );
                            last_epoch[i] = seen_epoch;
                        }
                    }
                }
            }));
        }

        start_barrier.wait();
        for epoch in 1..=500u32 {
            let ops: Vec<StorageWriteOp> = keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    if i % 4 == 0 && epoch % 2 == 1 {
                        StorageWriteOp::Delete {
                            slot: StorageSlot::KeyValue,
                            key: k.clone(),
                        }
                    } else {
                        StorageWriteOp::Put {
                            slot: StorageSlot::KeyValue,
                            key: k.clone(),
                            value: epoch.to_be_bytes().to_vec(),
                        }
                    }
                })
                .collect();
            writer.apply_batch(&ops, None).unwrap();
        }
        done.store(true, Ordering::Release);
        for h in handles {
            h.join().unwrap();
        }
        for k in keys.iter() {
            assert_eq!(
                reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                Some(&500u32.to_be_bytes()[..])
            );
        }
        let st = reader.stats();
        assert!(st.hits_total > 0);
        assert!(st.invalidations_total > 0);
        assert!(st.resident_bytes <= st.capacity_bytes);
    }

    #[test]
    fn g03_nested_begin_read_scope_lifo_stack_mdbx() {
        let dir = tempdir().unwrap();
        let mdbx = MdbxBackend::open_or_create(dir.path(), DurabilityMode::NoMetaSync).unwrap();
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) = CachedFinalizedBackend::new(mdbx, cfg).into_split_handles();

        let k = kv_key("eosio.token", 1, 1, 7);
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k.clone(),
                    value: b"gen1".to_vec(),
                }],
                None,
            )
            .unwrap();
        // Warm L1 at gen1.
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen1".as_slice())
        );

        // Depth 1 (outer): pinned at gen1.
        let scope1 = reader.begin_read_scope().unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen1".as_slice())
        );

        // Writer commits gen2 on another thread (so MDBX does not unpin this thread's RO txn!).
        let writer = Arc::new(Mutex::new(writer));
        {
            let w = Arc::clone(&writer);
            let k2 = k.clone();
            thread::spawn(move || {
                w.lock()
                    .unwrap()
                    .apply_batch(
                        &[StorageWriteOp::Put {
                            slot: StorageSlot::KeyValue,
                            key: k2,
                            value: b"gen2".to_vec(),
                        }],
                        None,
                    )
                    .unwrap();
            })
            .join()
            .unwrap();
        }

        // Depth 2 (middle, nested on SAME thread): pins gen2!
        let scope2 = reader.begin_read_scope().unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen2".as_slice())
        );

        // Writer commits gen3 on another thread.
        {
            let w = Arc::clone(&writer);
            let k3 = k.clone();
            thread::spawn(move || {
                w.lock()
                    .unwrap()
                    .apply_batch(
                        &[StorageWriteOp::Put {
                            slot: StorageSlot::KeyValue,
                            key: k3,
                            value: b"gen3".to_vec(),
                        }],
                        None,
                    )
                    .unwrap();
            })
            .join()
            .unwrap();
        }

        // Depth 3 (innermost): pins gen3!
        let scope3 = reader.begin_read_scope().unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen3".as_slice())
        );

        // Pop depth 3 -> depth 2 MUST observe gen2 (NOT gen3 from L1!).
        drop(scope3);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen2".as_slice())
        );

        // Pop depth 2 -> depth 1 MUST STILL observe gen1 (NOT gen2 or gen3!).
        drop(scope2);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen1".as_slice())
        );

        // Pop depth 1 -> unpinned read sees latest gen3 via L1!
        drop(scope1);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"gen3".as_slice())
        );
    }

    #[test]
    fn g03_writer_thread_unpin_during_apply_batch_mdbx() {
        let dir = tempdir().unwrap();
        let mdbx = MdbxBackend::open_or_create(dir.path(), DurabilityMode::NoMetaSync).unwrap();
        let mut cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        cfg.serve_writer_reads = true;
        let (writer, reader) = CachedFinalizedBackend::new(mdbx, cfg).into_split_handles();

        let k = kv_key("eosio", 1, 1, 9);
        let k_uncached = kv_key("eosio", 1, 1, 10);
        writer
            .apply_batch(
                &[
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k.clone(),
                        value: b"before".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k_uncached.clone(),
                        value: b"u_before".to_vec(),
                    },
                ],
                None,
            )
            .unwrap();

        // Open a read scope on the writer thread and warm ONLY `k` (leave `k_uncached` uncached).
        let scope = writer.begin_read_scope().unwrap();
        assert_eq!(
            writer.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"before".as_slice())
        );
        assert_eq!(
            writer.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"before".as_slice())
        );
        assert_eq!(writer.stats().live_entries, 1);

        // Calling `apply_batch` on the SAME thread unpins MDBX's thread-local RO txn and bumps
        // `commit_gen`. Any read while `scope` is still open sees stale `pg != commit_gen` and
        // MUST genuinely bypass L1 directly to `inner` (without hitting L1 or admitting new rows).
        writer
            .apply_batch(
                &[
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k.clone(),
                        value: b"after".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k_uncached.clone(),
                        value: b"u_after".to_vec(),
                    },
                ],
                None,
            )
            .unwrap();

        let st_before = writer.stats();
        assert_eq!(
            writer.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"after".as_slice())
        );
        let st_after_cached_writer = writer.stats();
        assert_eq!(
            st_after_cached_writer.bypass_mvcc_stale,
            st_before.bypass_mvcc_stale + 1,
            "stale scope read on cached key via writer must bypass L1"
        );
        assert_eq!(
            st_after_cached_writer.hits_total, st_before.hits_total,
            "stale scope read must not count as an L1 hit"
        );

        assert_eq!(
            writer
                .get(StorageSlot::KeyValue, &k_uncached)
                .unwrap()
                .as_deref(),
            Some(b"u_after".as_slice())
        );
        let st_after_uncached = writer.stats();
        assert_eq!(
            st_after_uncached.bypass_mvcc_stale,
            st_before.bypass_mvcc_stale + 2,
            "stale scope read on uncached key must bypass L1"
        );
        assert_eq!(
            st_after_uncached.live_entries, 1,
            "stale scope bypass must not admit uncached key into L1"
        );

        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"after".as_slice())
        );
        let st_after_reader = reader.stats();
        assert_eq!(
            st_after_reader.bypass_mvcc_stale,
            st_before.bypass_mvcc_stale + 3
        );
        assert_eq!(st_after_reader.hits_total, st_before.hits_total);

        drop(scope);
        // Once the stale scope drops, unpinned reads hit L1 cleanly and admit `k_uncached`.
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(b"after".as_slice())
        );
        assert_eq!(reader.stats().hits_total, st_before.hits_total + 1);
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_uncached)
                .unwrap()
                .as_deref(),
            Some(b"u_after".as_slice())
        );
        assert_eq!(reader.stats().live_entries, 2);
    }

    #[test]
    fn g03_injected_apply_batch_error_purges_touched_keys() {
        let fault = FaultBackend::new(MemBackend::new());
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(Arc::clone(&fault), cfg).into_split_handles();

        let k1 = kv_key("eosio.token", 1, 1, 1);
        let k2 = kv_key("eosio.token", 1, 1, 2);
        let k3 = kv_key("eosio.token", 1, 1, 3);
        writer
            .apply_batch(
                &[
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k1.clone(),
                        value: b"orig1".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k2.clone(),
                        value: b"orig2".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k3.clone(),
                        value: b"orig3".to_vec(),
                    },
                ],
                None,
            )
            .unwrap();
        // Warm all 3 keys into L1.
        for k in [&k1, &k2, &k3] {
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
        }
        assert_eq!(reader.stats().live_entries, 3);

        // Simulate a partial backend write followed by an error on `apply_batch` for `k1`.
        fault.mutate_before_fault.store(true, Ordering::SeqCst);
        fault.fail_next_write.store(true, Ordering::SeqCst);
        let err = writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k1.clone(),
                    value: b"partial1".to_vec(),
                }],
                None,
            )
            .expect_err("injected error must propagate");
        assert!(matches!(err, StateError::Backend(_)));
        assert!(!writer.is_poisoned());
        assert_eq!(reader.stats().invalidations_error_purge, 1);
        // `k1` was purged from L1 so the next read fetches true backend bytes (`"partial1"`).
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"partial1".as_slice())
        );

        // Same test for `apply_batch_refs` on `k2`.
        fault.fail_next_write.store(true, Ordering::SeqCst);
        let op2 = StorageWriteOp::Delete {
            slot: StorageSlot::KeyValue,
            key: k2.clone(),
        };
        assert!(writer.apply_batch_refs(&[&op2], None).is_err());
        assert!(!writer.is_poisoned());
        assert_eq!(reader.stats().invalidations_error_purge, 2);
        assert_eq!(reader.get(StorageSlot::KeyValue, &k2).unwrap(), None);

        // Untouched `k3` stayed cached!
        let reads_before = fault.read_calls.load(Ordering::Relaxed);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k3).unwrap().as_deref(),
            Some(b"orig3".as_slice())
        );
        assert_eq!(fault.read_calls.load(Ordering::Relaxed), reads_before);
    }

    #[test]
    fn g03_mid_commit_panic_poisons_cache_permanently() {
        let fault = FaultBackend::new(MemBackend::new());
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(Arc::clone(&fault), cfg).into_split_handles();

        let k1 = kv_key("eosio.token", 1, 1, 100);
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k1.clone(),
                    value: b"old".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"old".as_slice())
        );
        assert!(!writer.is_poisoned());

        // Trigger a panic inside `inner.apply_batch` AFTER mutating inner to `"mutated"`.
        fault.mutate_before_fault.store(true, Ordering::SeqCst);
        fault.panic_next_write.store(true, Ordering::SeqCst);
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let _ = writer.apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k1.clone(),
                    value: b"mutated".to_vec(),
                }],
                None,
            );
        }));
        assert!(panicked.is_err(), "expected injected panic");

        // Cache must be permanently poisoned and expose `poisoned == true`.
        assert!(writer.is_poisoned());
        assert!(reader.is_poisoned());
        assert!(reader.stats().poisoned);

        // All reads must fail-safe bypass L1 directly to `inner` (seeing `"mutated"`, never `"old"`).
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"mutated".as_slice())
        );
        assert!(reader.stats().bypass_poisoned >= 1);

        // Subsequent writes MUST NOT un-poison the cache (commit_gen stays permanently odd).
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k1.clone(),
                    value: b"after_poison".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert!(writer.is_poisoned());
        assert!(reader.stats().poisoned);
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"after_poison".as_slice())
        );
    }

    #[test]
    fn g03_public_one_hit_absent_spray_rejected_and_negative_cap_enforced() {
        let fault = FaultBackend::new(MemBackend::new());
        // 1 MiB budget across 64 shards (~16 KiB/shard, ~2.2 KiB negative cap/shard).
        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(Arc::clone(&fault), cfg).into_split_handles();

        // Seed 100 hot live keys and warm them into `M` (2+ reads so freq > 0).
        let hot_keys: Vec<Vec<u8>> = (0..100u64)
            .map(|i| kv_key("eosio.token", 1, 1, i))
            .collect();
        let ops: Vec<StorageWriteOp> = hot_keys
            .iter()
            .map(|k| StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k.clone(),
                value: vec![0x55; 48],
            })
            .collect();
        writer.apply_batch(&ops, None).unwrap();
        for k in &hot_keys {
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
        }
        assert_eq!(reader.stats().live_entries, 100);

        // Public HTTP attacker sprays 10,000 unique 1-hit absent keys!
        for i in 0..10_000u64 {
            let absent_key = kv_key("attacker", 99, 1, i);
            assert_eq!(
                reader.get(StorageSlot::KeyValue, &absent_key).unwrap(),
                None
            );
        }

        let st_after_spray = reader.stats();
        assert_eq!(
            st_after_spray.absent_entries, 0,
            "1-hit absent spray must NEVER admit entries into S or M"
        );
        assert_eq!(st_after_spray.negative_hits_total, 0);
        assert!(
            st_after_spray.resident_bytes <= st_after_spray.capacity_bytes,
            "resident_bytes {} exceeded capacity_bytes {}",
            st_after_spray.resident_bytes,
            st_after_spray.capacity_bytes
        );

        // All 100 hot live keys must STILL be resident and hit L1!
        let reads_before = fault.read_calls.load(Ordering::Relaxed);
        for k in &hot_keys {
            assert!(reader.get(StorageSlot::KeyValue, k).unwrap().is_some());
        }
        assert_eq!(
            fault.read_calls.load(Ordering::Relaxed),
            reads_before,
            "1-hit absent spray must not evict hot live rows"
        );

        // Now repeat 20 absent keys in distinct shards twice each -> 2nd miss hits Ghost `G` and
        // admits `Absent` into `M`; 3rd lookup serves directly from negative L1 cache without
        // hitting `inner`!
        let mut used_shards = [false; L1_NUM_SHARDS];
        let mut repeated_absent = Vec::with_capacity(20);
        for pk in 0..10_000u64 {
            let candidate = kv_key("zero.balance", 1, 1, pk);
            let idx = reader.shard_index_for_test(StorageSlot::KeyValue, &candidate);
            if !used_shards[idx] {
                used_shards[idx] = true;
                repeated_absent.push(candidate);
                if repeated_absent.len() == 20 {
                    break;
                }
            }
        }
        assert_eq!(repeated_absent.len(), 20);
        for k in &repeated_absent {
            assert_eq!(reader.get(StorageSlot::KeyValue, k).unwrap(), None); // 1st miss -> Ghost G
            assert_eq!(reader.get(StorageSlot::KeyValue, k).unwrap(), None); // 2nd miss -> Ghost hit -> M
        }
        let reads_before_neg_hits = fault.read_calls.load(Ordering::Relaxed);
        for k in &repeated_absent {
            assert_eq!(reader.get(StorageSlot::KeyValue, k).unwrap(), None); // 3rd -> negative L1 hit!
        }
        assert_eq!(
            fault.read_calls.load(Ordering::Relaxed),
            reads_before_neg_hits,
            "3rd lookup on repeated absent key must hit L1 negative cache"
        );
        let st_neg = reader.stats();
        assert!(st_neg.absent_entries >= 20);
        assert_eq!(st_neg.negative_hits_total, 20);
        assert!(st_neg.resident_bytes <= st_neg.capacity_bytes);

        // Writing a `Put` for a cached `Absent` key must immediately replace it with `Live`!
        let target = repeated_absent[0].clone();
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: target.clone(),
                    value: b"now_exists".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &target)
                .unwrap()
                .as_deref(),
            Some(b"now_exists".as_slice())
        );

        // Verify `negative_pct = 0` disables negative caching completely.
        let mut no_neg_cfg = L1CacheConfig::with_capacity_bytes(256 * 1024);
        no_neg_cfg.negative_pct = 0;
        let (_w0, r0) =
            CachedFinalizedBackend::new(MemBackend::new(), no_neg_cfg).into_split_handles();
        let miss_k = kv_key("nobody", 1, 1, 1);
        for _ in 0..5 {
            assert_eq!(r0.get(StorageSlot::KeyValue, &miss_k).unwrap(), None);
        }
        assert_eq!(r0.stats().absent_entries, 0);
        assert_eq!(r0.stats().negative_hits_total, 0);
    }

    #[test]
    fn g03_bulk_load_and_clear_all_purge_and_drop_safety() {
        let fault = FaultBackend::new(MemBackend::new());
        let cfg = L1CacheConfig::with_capacity_bytes(512 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(Arc::clone(&fault), cfg).into_split_handles();

        let k1 = kv_key("eosio.token", 1, 1, 1);
        let k2 = kv_key("eosio.token", 1, 1, 2);
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k1.clone(),
                    value: b"a".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"a".as_slice())
        );
        assert_eq!(reader.stats().live_entries, 1);
        assert!(!reader.warm_contracts().is_empty());

        // `clear_all` purges all shards and warm-contract sketch.
        writer.clear_all().unwrap();
        assert_eq!(reader.stats().live_entries, 0);
        assert!(reader.warm_contracts().is_empty());
        assert_eq!(reader.get(StorageSlot::KeyValue, &k1).unwrap(), None);

        // `begin_bulk_load`: while open, reads bypass L1 (`bypass_bulk > 0`).
        {
            let mut bulk = writer.begin_bulk_load().unwrap();
            assert_eq!(reader.get(StorageSlot::KeyValue, &k1).unwrap(), None);
            assert!(reader.stats().bypass_bulk >= 1);
            bulk.append_sorted(StorageSlot::KeyValue, &k1, b"bulk1")
                .unwrap();
            bulk.append_sorted(StorageSlot::KeyValue, &k2, b"bulk2")
                .unwrap();
            bulk.finish().unwrap();
        }
        assert!(!writer.is_poisoned());
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"bulk1".as_slice())
        );
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k2).unwrap().as_deref(),
            Some(b"bulk2".as_slice())
        );

        // Normal early drop of BulkLoadWriter (without finish) restores even commit_gen safely.
        {
            let _aborted_bulk = writer.begin_bulk_load().unwrap();
            assert_eq!(reader.stats().live_entries, 0);
        }
        assert!(!writer.is_poisoned());
        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k1).unwrap().as_deref(),
            Some(b"bulk1".as_slice())
        );

        // Panic during `BulkLoadWriter::finish` permanently poisons L1.
        fault.panic_on_bulk_finish.store(true, Ordering::SeqCst);
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let bulk = writer.begin_bulk_load().unwrap();
            let _ = bulk.finish();
        }));
        assert!(panicked.is_err());
        assert!(writer.is_poisoned());
        assert!(reader.stats().poisoned);
    }

    #[test]
    fn g04_scan_resistance_zipfian_workload_and_strict_memory_budget() {
        let dir = tempdir().unwrap();
        let mdbx = MdbxBackend::open_or_create(dir.path(), DurabilityMode::NoMetaSync).unwrap();
        // Tight 512 KiB budget across 64 shards (~8 KiB/shard; ~7.2 KiB data + ~800 B ghost + 4 KiB sketch).
        // 80 hot rows (~20 KiB total) fit easily in M, while 3,000 cold rows (~800 KiB) exceed the cache.
        let cfg = L1CacheConfig::with_capacity_bytes(512 * 1024);
        let (writer, reader) = CachedFinalizedBackend::new(mdbx, cfg).into_split_handles();

        let hot_contracts = ["eosio.token", "eosio", "hotdex", "hotgame"];
        let mut hot_keys = Vec::with_capacity(80);
        let mut seed_ops = Vec::with_capacity(3200);
        seed_ops.push(make_ckpt_op(500));

        for (ci, &acct) in hot_contracts.iter().enumerate() {
            for pk in 0..20u64 {
                let k = kv_key(acct, 1, 1, pk);
                let val = vec![(ci as u8).wrapping_add(1); 64];
                hot_keys.push((k.clone(), val.clone()));
                seed_ops.push(StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k,
                    value: val,
                });
            }
        }

        // Seed 3,000 cold rows across cold contracts + table_id entries.
        let mut cold_keys = Vec::with_capacity(3000);
        for pk in 0..3000u64 {
            let code_raw = Name::from_str("coldscan").unwrap().as_u64() + (pk % 30);
            let k = encode_primary_row_key(code_raw, 1, 1, pk).to_vec();
            let val = vec![0xEE; 96];
            cold_keys.push(k.clone());
            seed_ops.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: k,
                value: val,
            });
        }
        let table_k =
            encode_table_key(Name::from_str("eosio.token").unwrap().as_u64(), 1, 1).to_vec();
        seed_ops.push(StorageWriteOp::Put {
            slot: StorageSlot::TableId,
            key: table_k,
            value: vec![1u8; 32],
        });
        writer.apply_batch(&seed_ops, None).unwrap();

        // Warm hot working set into M (3 passes so freq > 0 on every hot row).
        for _ in 0..3 {
            for (k, expected) in &hot_keys {
                assert_eq!(
                    reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                    Some(expected.as_slice())
                );
            }
        }

        let hits_before = reader.stats().hits_total;
        let misses_before = reader.stats().misses_total;

        // Interleave Zipfian-weighted hot reads with heavy full-slot scans and cold 1-hit sweeps!
        for round in 0..10usize {
            // 1. Full-slot snapshot-style scan (must bypass L1 completely).
            let mut scanned = 0usize;
            reader
                .for_each_in_slot(StorageSlot::KeyValue, &mut |_k, _v| {
                    scanned += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(scanned, 3080);

            // 2. Bounded watermark prefix scan (DeepApi style; must bypass L1).
            let page = reader
                .scan_prefix_at_watermark_bounded(StorageSlot::KeyValue, &[], None, 256, 16 * 1024)
                .unwrap();
            assert_eq!(page.watermark.lib_block_num, 500);
            assert!(!page.rows.is_empty());

            // 3. Cursor range scan (`lower_bound_while`; must bypass L1).
            let mut range_seen = 0usize;
            reader
                .lower_bound_while(StorageSlot::KeyValue, &[], &mut |_k, _v| {
                    range_seen += 1;
                    if range_seen >= 50 {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                })
                .unwrap();
            assert_eq!(range_seen, 50);

            // 4. Cold 1-hit point sweep (300 cold keys per round -> 3,000 total cold keys > budget!).
            let start = round * 300;
            for ck in &cold_keys[start..start + 300] {
                assert!(reader.get(StorageSlot::KeyValue, ck).unwrap().is_some());
            }

            // 5. Zipfian hot-contract reads (heaviest weight on `eosio.token` and `eosio`).
            for rep in 0..20usize {
                for (idx, (k, expected)) in hot_keys.iter().enumerate() {
                    // Skew access frequency toward earlier contracts (`eosio.token` hottest).
                    if idx < 20 || (idx < 40 && rep % 2 == 0) || rep % 4 == 0 {
                        assert_eq!(
                            reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                            Some(expected.as_slice())
                        );
                    }
                }
            }

            let snap = reader.stats();
            assert_eq!(
                snap.resident_bytes,
                snap.small_bytes + snap.main_bytes + snap.ghost_bytes + snap.sketch_bytes
            );
            assert!(
                snap.resident_bytes <= snap.capacity_bytes,
                "round {round}: resident_bytes {} exceeded capacity_bytes {}",
                snap.resident_bytes,
                snap.capacity_bytes
            );
        }

        // Measure pure hot-key hit rate AFTER all 10 scan + cold-sweep rounds!
        let hot_hits_start = reader.stats().hits_total;
        let hot_misses_start = reader.stats().misses_total;
        for _ in 0..5 {
            for (k, expected) in &hot_keys {
                assert_eq!(
                    reader.get(StorageSlot::KeyValue, k).unwrap().as_deref(),
                    Some(expected.as_slice())
                );
            }
        }
        let st = reader.stats();
        let hot_hits = st.hits_total - hot_hits_start;
        let hot_misses = st.misses_total - hot_misses_start;
        let hit_rate = (hot_hits as f64) / ((hot_hits + hot_misses) as f64);
        assert!(
            hit_rate >= 0.90,
            "hot-key hit rate after interleaved full scans & cold sweeps dropped to {:.2}% (hits={hot_hits}, misses={hot_misses})",
            hit_rate * 100.0
        );
        assert!(st.hits_total > hits_before);
        assert!(st.misses_total > misses_before);
        assert!(st.bypass_scan >= 30);
        assert!(st.resident_bytes <= st.capacity_bytes);

        // Verify Top-64 warm-contract sketch tracks `eosio.token` at the top and stays <= 64 entries.
        let warm = reader.warm_contracts();
        assert!(!warm.is_empty());
        assert!(warm.len() <= L1_WARM_CONTRACTS_CAP);
        assert_eq!(warm[0].account, "eosio.token");
    }

    #[test]
    fn absent_q_bounded_under_5000_put_delete_toggles_and_evicts_older_absents() {
        // 512 KiB cache -> ~8 KiB/shard, ~7.2 KiB data budget, 15% negative cap ≈ 1,080 B/shard
        // (~3-4 absent entries fit in one shard before `enforce_negative_cap` must evict older ones).
        let cfg = L1CacheConfig::with_capacity_bytes(512 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        let k_hot = kv_key("eosio.token", 1, 1, 1);
        let target_shard = reader.shard_index_for_test(StorageSlot::KeyValue, &k_hot);

        // Admit `k_hot` directly into `M` as `Absent` (2 misses -> Ghost hit), then `Put` it so
        // it sits in `M` as `Live`.
        assert_eq!(reader.get(StorageSlot::KeyValue, &k_hot).unwrap(), None);
        assert_eq!(reader.get(StorageSlot::KeyValue, &k_hot).unwrap(), None);
        assert_eq!(reader.stats().absent_entries, 1);

        // Toggle `Put -> Delete` 5,000 times on `k_hot` in `M`.
        for i in 0..5_000u32 {
            writer
                .apply_batch(
                    &[StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k_hot.clone(),
                        value: i.to_be_bytes().to_vec(),
                    }],
                    None,
                )
                .unwrap();
            assert!(
                reader.shard_absent_q_len_for_test(StorageSlot::KeyValue, &k_hot) <= 2,
                "absent_q leaked after Put #{i}"
            );
            writer
                .apply_batch(
                    &[StorageWriteOp::Delete {
                        slot: StorageSlot::KeyValue,
                        key: k_hot.clone(),
                    }],
                    None,
                )
                .unwrap();
            assert!(
                reader.shard_absent_q_len_for_test(StorageSlot::KeyValue, &k_hot) <= 2,
                "absent_q leaked after Delete #{i}"
            );
        }
        assert_eq!(
            reader.shard_absent_q_len_for_test(StorageSlot::KeyValue, &k_hot),
            1
        );
        assert_eq!(reader.get(StorageSlot::KeyValue, &k_hot).unwrap(), None);
        assert_eq!(reader.stats().negative_hits_total, 1);

        // Put `k_hot` back to `Live` in `M`, then admit older absent keys into the EXACT SAME
        // shard until the negative sub-budget is full.
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k_hot.clone(),
                    value: b"live_again".to_vec(),
                }],
                None,
            )
            .unwrap();
        let mut same_shard_absents = Vec::new();
        for pk in 10..10_000u64 {
            let candidate = kv_key("absent.fill", 1, 1, pk);
            if reader.shard_index_for_test(StorageSlot::KeyValue, &candidate) == target_shard {
                // 2 misses -> Ghost hit -> admitted into `M` as `Absent`.
                assert_eq!(reader.get(StorageSlot::KeyValue, &candidate).unwrap(), None);
                assert_eq!(reader.get(StorageSlot::KeyValue, &candidate).unwrap(), None);
                same_shard_absents.push(candidate);
                if same_shard_absents.len() == 8 {
                    break;
                }
            }
        }
        assert_eq!(same_shard_absents.len(), 8);
        let evictions_before = reader.stats().evictions_negative_cap;
        assert!(evictions_before > 0);

        // Deleting `k_hot` now must cleanly evict an older absent entry from the same shard via
        // `enforce_negative_cap` (never tripping `skipped_protected` prematurely!) and keep
        // `k_hot` cached as `Absent`.
        writer
            .apply_batch(
                &[StorageWriteOp::Delete {
                    slot: StorageSlot::KeyValue,
                    key: k_hot.clone(),
                }],
                None,
            )
            .unwrap();
        let st_after = reader.stats();
        assert!(
            st_after.evictions_negative_cap > evictions_before,
            "write_through_delete must evict older absent entries when negative budget is full"
        );
        assert!(st_after.resident_bytes <= st_after.capacity_bytes);
        let neg_hits_before = st_after.negative_hits_total;
        assert_eq!(reader.get(StorageSlot::KeyValue, &k_hot).unwrap(), None);
        assert_eq!(reader.stats().negative_hits_total, neg_hits_before + 1);
    }

    #[test]
    fn shard_budget_oversize_increments_bypass_oversize() {
        // 128 KiB total cache -> ~1,984 B/shard, ~1,607 B main_budget_bytes.
        // Keep `max_entry_bytes` at 64 KiB so a 4 KiB row passes `max_entry_bytes` but exceeds
        // the per-shard budget in `admit_live`.
        let cfg = L1CacheConfig::with_capacity_bytes(128 * 1024);
        assert_eq!(cfg.max_entry_bytes, 64 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        let k = kv_key("eosio.token", 1, 1, 77);
        let val = vec![0x42; 4096];
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k.clone(),
                    value: val.clone(),
                }],
                None,
            )
            .unwrap();

        assert_eq!(
            reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
            Some(val.as_slice())
        );
        assert_eq!(reader.stats().bypass_oversize, 1);
        assert_eq!(reader.stats().live_entries, 0);

        let mut got_len = 0usize;
        assert!(
            reader
                .get_with_bytes(StorageSlot::KeyValue, &k, &mut |b| got_len = b.len())
                .unwrap()
        );
        assert_eq!(got_len, val.len());
        assert_eq!(reader.stats().bypass_oversize, 2);
        assert_eq!(reader.stats().live_entries, 0);
    }

    fn assert_out_of_order_drop_poisons_remaining_scopes<B: FinalizedBackend + 'static>(
        backend: B,
    ) {
        let cfg = L1CacheConfig::with_capacity_bytes(512 * 1024);
        let (writer, reader) = CachedFinalizedBackend::new(backend, cfg).into_split_handles();

        let k_uncached = kv_key("eosio.token", 1, 1, 501);
        let k_cached = kv_key("eosio.token", 1, 1, 502);

        // Commit gen 2 (`old`), warming ONLY `k_cached` into L1 while leaving `k_uncached` cold.
        writer
            .apply_batch(
                &[
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k_uncached.clone(),
                        value: b"old".to_vec(),
                    },
                    StorageWriteOp::Put {
                        slot: StorageSlot::KeyValue,
                        key: k_cached.clone(),
                        value: b"old_cached".to_vec(),
                    },
                ],
                None,
            )
            .unwrap();
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_cached)
                .unwrap()
                .as_deref(),
            Some(b"old_cached".as_slice())
        );
        assert_eq!(reader.stats().live_entries, 1);

        // Scope `A` pins gen 2 (`k_uncached = old`, `k_cached = old_cached`) on this thread.
        let scope_a = reader.begin_read_scope().unwrap();

        // Writer commits gen 4 (`new`) on another thread so this thread's pinned RO txn stays at gen 2.
        let writer = Arc::new(Mutex::new(writer));
        {
            let w = Arc::clone(&writer);
            let ku = k_uncached.clone();
            let kc = k_cached.clone();
            thread::spawn(move || {
                w.lock()
                    .unwrap()
                    .apply_batch(
                        &[
                            StorageWriteOp::Put {
                                slot: StorageSlot::KeyValue,
                                key: ku,
                                value: b"new".to_vec(),
                            },
                            StorageWriteOp::Put {
                                slot: StorageSlot::KeyValue,
                                key: kc,
                                value: b"new_cached".to_vec(),
                            },
                        ],
                        None,
                    )
                    .unwrap();
            })
            .join()
            .unwrap();
        }

        // Open scopes `B` and `C` pinned at gen 4 on the SAME thread as `A`.
        let scope_b = reader.begin_read_scope().unwrap();
        let scope_c = reader.begin_read_scope().unwrap();

        // Out-of-order drop of `B` (non-top for this cache!):
        // The underlying backend's `RO` guard restores `A`'s gen 2 snapshot into TLS.
        // Per RFC §2.4 rule 2, `L1ReadScopeGuard::drop` MUST invalidate `pinned_gen = None` on all
        // remaining frames (`A` and `C`) so `C` bypasses L1 and NEVER admits `old` at gen 4!
        drop(scope_b);

        let st_before = reader.stats();
        let c_val = reader.get(StorageSlot::KeyValue, &k_uncached).unwrap();
        assert_eq!(
            c_val.as_deref(),
            Some(b"old".as_slice()),
            "inner backend RO guard restored A's gen 2 snapshot on out-of-order drop"
        );
        let st_after_uncached = reader.stats();
        assert_eq!(
            st_after_uncached.bypass_mvcc_stale,
            st_before.bypass_mvcc_stale + 1,
            "C.get(k_uncached) must bypass L1 after non-top drop of B"
        );
        assert_eq!(
            st_after_uncached.misses_total, st_before.misses_total,
            "C.get(k_uncached) must bypass before shard lookup"
        );
        assert_eq!(
            st_after_uncached.live_entries, 1,
            "C.get(k_uncached) must NOT admit stale gen 2 bytes into L1 at gen 4"
        );

        // Reading `k_cached` inside `C` must ALSO bypass L1 (no torn read mixing gen 4 L1 with gen 2 RO).
        let c_cached_val = reader.get(StorageSlot::KeyValue, &k_cached).unwrap();
        assert_eq!(c_cached_val.as_deref(), Some(b"old_cached".as_slice()));
        let st_after_cached = reader.stats();
        assert_eq!(
            st_after_cached.bypass_mvcc_stale,
            st_before.bypass_mvcc_stale + 2
        );
        assert_eq!(st_after_cached.hits_total, st_before.hits_total);

        // An independent reader thread MUST observe `k_uncached = new` (never poisoned with `old`).
        {
            let r2 = reader.clone();
            let ku = k_uncached.clone();
            let kc = k_cached.clone();
            thread::spawn(move || {
                assert_eq!(
                    r2.get(StorageSlot::KeyValue, &ku).unwrap().as_deref(),
                    Some(b"new".as_slice())
                );
                assert_eq!(
                    r2.get(StorageSlot::KeyValue, &ku).unwrap().as_deref(),
                    Some(b"new".as_slice())
                );
                assert_eq!(
                    r2.get(StorageSlot::KeyValue, &kc).unwrap().as_deref(),
                    Some(b"new_cached".as_slice())
                );
            })
            .join()
            .unwrap();
        }

        // Drop `C` and `A` and verify thread-local stack is empty and unpinned reads see `new`.
        drop(scope_c);
        drop(scope_a);
        assert!(
            READ_SCOPE_STACK
                .try_with(|cell| cell.borrow().is_empty())
                .unwrap_or(false),
            "thread-local read scope stack must be empty after all guards drop"
        );
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_uncached)
                .unwrap()
                .as_deref(),
            Some(b"new".as_slice())
        );
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_cached)
                .unwrap()
                .as_deref(),
            Some(b"new_cached".as_slice())
        );
    }

    #[test]
    fn g03_out_of_order_read_scope_drop_poisons_remaining_scopes_mdbx() {
        let dir = tempdir().unwrap();
        let mdbx = MdbxBackend::open_or_create(dir.path(), DurabilityMode::NoMetaSync).unwrap();
        assert_out_of_order_drop_poisons_remaining_scopes(mdbx);
    }

    #[test]
    fn g03_out_of_order_read_scope_drop_poisons_remaining_scopes_redb() {
        let dir = tempdir().unwrap();
        let redb =
            RedbBackend::open_or_create(dir.path().join("state.redb"), DurabilityMode::Deferred)
                .unwrap();
        assert_out_of_order_drop_poisons_remaining_scopes(redb);
    }

    #[test]
    fn cacheable_slot_index_bijects_cacheable_slots_and_excludes_others() {
        assert_eq!(NUM_CACHEABLE_SLOTS, CACHEABLE_SLOTS.len());
        assert_eq!(NUM_CACHEABLE_SLOTS, 13);

        let mut seen = [false; NUM_CACHEABLE_SLOTS];
        for (expected_idx, slot) in CACHEABLE_SLOTS.iter().copied().enumerate() {
            let idx = cacheable_slot_index(slot).expect("cacheable slot must map to Some(idx)");
            assert_eq!(idx, expected_idx);
            assert_eq!(CACHEABLE_SLOTS[idx], slot);
            assert!(is_slot_cacheable(slot));
            assert!(!seen[idx], "duplicate index {idx}");
            seen[idx] = true;
        }
        assert!(seen.into_iter().all(|v| v));

        let mut cacheable_count = 0usize;
        let mut excluded_count = 0usize;
        for slot in StorageSlot::ALL {
            if CACHEABLE_SLOTS.contains(&slot) {
                let idx = cacheable_slot_index(slot).unwrap();
                assert_eq!(CACHEABLE_SLOTS[idx], slot);
                assert!(is_slot_cacheable(slot));
                cacheable_count += 1;
            } else {
                assert_eq!(cacheable_slot_index(slot), None);
                assert!(!is_slot_cacheable(slot));
                excluded_count += 1;
            }
        }
        assert_eq!(cacheable_count, NUM_CACHEABLE_SLOTS);
        assert_eq!(excluded_count, NUM_STORAGE_SLOTS - NUM_CACHEABLE_SLOTS);
    }

    #[test]
    fn sharded_slot_counters_aggregate_exact_totals_across_shards_and_threads() {
        let cfg = L1CacheConfig::with_capacity_bytes(4 * 1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        let tested_slots = [
            StorageSlot::Account,
            StorageSlot::TableId,
            StorageSlot::KeyValue,
            StorageSlot::Permission,
            StorageSlot::ResourceLimits,
        ];

        // Pick 32 keys per slot spanning many distinct shards.
        const KEYS_PER_SLOT: usize = 32;
        const ABSENT_KEYS_PER_SLOT: usize = 8;
        let mut live_keys: Vec<(StorageSlot, Vec<Vec<u8>>)> = Vec::new();
        let mut absent_keys: Vec<(StorageSlot, Vec<Vec<u8>>)> = Vec::new();
        let mut ops = Vec::new();
        let mut touched_shards = [false; L1_NUM_SHARDS];

        for (si, &slot) in tested_slots.iter().enumerate() {
            let mut slot_live = Vec::with_capacity(KEYS_PER_SLOT);
            for i in 0..KEYS_PER_SLOT {
                let k = kv_key("eosio.token", si as u64 + 1, 1, i as u64);
                touched_shards[reader.shard_index_for_test(slot, &k)] = true;
                ops.push(StorageWriteOp::Put {
                    slot,
                    key: k.clone(),
                    value: vec![(si as u8).wrapping_add(1); 32],
                });
                slot_live.push(k);
            }
            live_keys.push((slot, slot_live));

            let mut slot_absent = Vec::with_capacity(ABSENT_KEYS_PER_SLOT);
            for i in 0..ABSENT_KEYS_PER_SLOT {
                let k = kv_key("absent.acct", si as u64 + 1, 2, i as u64);
                touched_shards[reader.shard_index_for_test(slot, &k)] = true;
                slot_absent.push(k);
            }
            absent_keys.push((slot, slot_absent));
        }
        let distinct_shards = touched_shards.into_iter().filter(|&used| used).count();
        assert!(
            distinct_shards >= 32,
            "expected keys to span many shards, got only {distinct_shards}"
        );
        writer.apply_batch(&ops, None).unwrap();

        // Warm live keys (1 miss + admit each) and absent keys (2 misses -> Ghost -> Absent each).
        for (slot, keys) in &live_keys {
            for k in keys {
                assert!(reader.get(*slot, k).unwrap().is_some());
            }
        }
        for (slot, keys) in &absent_keys {
            for k in keys {
                assert_eq!(reader.get(*slot, k).unwrap(), None);
                assert_eq!(reader.get(*slot, k).unwrap(), None);
            }
        }

        const NUM_THREADS: usize = 8;
        const ROUNDS_PER_THREAD: usize = 4;
        const ONE_SHOT_MISSES_PER_THREAD_SLOT: usize = 6;

        let barrier = Arc::new(Barrier::new(NUM_THREADS));
        let live_arc = Arc::new(live_keys);
        let absent_arc = Arc::new(absent_keys);
        let mut handles = Vec::with_capacity(NUM_THREADS);

        for tid in 0..NUM_THREADS {
            let r = reader.clone();
            let bar = Arc::clone(&barrier);
            let live = Arc::clone(&live_arc);
            let absent = Arc::clone(&absent_arc);
            handles.push(thread::spawn(move || {
                bar.wait();
                for round in 0..ROUNDS_PER_THREAD {
                    for (slot, keys) in live.iter() {
                        for k in keys {
                            if round % 2 == 0 {
                                assert!(r.get(*slot, k).unwrap().is_some());
                            } else {
                                let mut seen = false;
                                assert!(
                                    r.get_with_bytes(*slot, k, &mut |b| {
                                        seen = !b.is_empty();
                                    })
                                    .unwrap()
                                );
                                assert!(seen);
                            }
                        }
                    }
                    for (slot, keys) in absent.iter() {
                        for k in keys {
                            if round % 2 == 0 {
                                assert_eq!(r.get(*slot, k).unwrap(), None);
                            } else {
                                assert!(!r.get_with_bytes(*slot, k, &mut |_| {}).unwrap());
                            }
                        }
                    }
                }
                for (si, &slot) in tested_slots.iter().enumerate() {
                    for m in 0..ONE_SHOT_MISSES_PER_THREAD_SLOT {
                        let miss_key = kv_key(
                            "oneshot.miss",
                            (tid as u64 + 1) * 100 + si as u64,
                            3,
                            m as u64,
                        );
                        if m % 2 == 0 {
                            assert_eq!(r.get(slot, &miss_key).unwrap(), None);
                        } else {
                            assert!(!r.get_with_bytes(slot, &miss_key, &mut |_| {}).unwrap());
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("reader thread panicked");
        }

        let st = reader.stats();
        assert_eq!(st.hits_by_slot.len(), NUM_CACHEABLE_SLOTS);
        assert_eq!(st.negative_hits_by_slot.len(), NUM_CACHEABLE_SLOTS);
        assert_eq!(st.misses_by_slot.len(), NUM_CACHEABLE_SLOTS);

        let expected_hits_per_slot = (NUM_THREADS * ROUNDS_PER_THREAD * KEYS_PER_SLOT) as u64;
        let expected_neg_hits_per_slot =
            (NUM_THREADS * ROUNDS_PER_THREAD * ABSENT_KEYS_PER_SLOT) as u64;
        let expected_misses_per_slot = (KEYS_PER_SLOT
            + 2 * ABSENT_KEYS_PER_SLOT
            + NUM_THREADS * ONE_SHOT_MISSES_PER_THREAD_SLOT)
            as u64;

        for slot in CACHEABLE_SLOTS {
            let name = slot.table_name();
            if tested_slots.contains(&slot) {
                assert_eq!(st.hits_by_slot[name], expected_hits_per_slot, "slot {name}");
                assert_eq!(
                    st.negative_hits_by_slot[name], expected_neg_hits_per_slot,
                    "slot {name}"
                );
                assert_eq!(
                    st.misses_by_slot[name], expected_misses_per_slot,
                    "slot {name}"
                );
            } else {
                assert_eq!(st.hits_by_slot[name], 0, "untouched slot {name}");
                assert_eq!(st.negative_hits_by_slot[name], 0, "untouched slot {name}");
                assert_eq!(st.misses_by_slot[name], 0, "untouched slot {name}");
            }
        }

        assert_eq!(st.hits_total, st.hits_by_slot.values().sum::<u64>());
        assert_eq!(
            st.negative_hits_total,
            st.negative_hits_by_slot.values().sum::<u64>()
        );
        assert_eq!(st.misses_total, st.misses_by_slot.values().sum::<u64>());
        assert_eq!(
            st.hits_total,
            expected_hits_per_slot * tested_slots.len() as u64
        );
        assert_eq!(
            st.negative_hits_total,
            expected_neg_hits_per_slot * tested_slots.len() as u64
        );
        assert_eq!(
            st.misses_total,
            expected_misses_per_slot * tested_slots.len() as u64
        );
    }

    #[test]
    fn warm_sketch_1_in_64_sampling_clear_all_reset_and_top_n_ranking() {
        assert_eq!(L1_WARM_SKETCH_SAMPLE_STRIDE, 64);

        let cfg = L1CacheConfig::with_capacity_bytes(1024 * 1024);
        let (writer, reader) =
            CachedFinalizedBackend::new(MemBackend::new(), cfg).into_split_handles();

        let k_one = kv_key("eosio.token", 1, 1, 1);
        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k_one.clone(),
                    value: b"row".to_vec(),
                }],
                None,
            )
            .unwrap();

        // Call #0 on this shard (miss + admit) MUST sample immediately (`prev == 0`).
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_one)
                .unwrap()
                .as_deref(),
            Some(b"row".as_slice())
        );
        let warm1 = reader.warm_contracts();
        assert_eq!(warm1.len(), 1);
        assert_eq!(warm1[0].account, "eosio.token");
        assert_eq!(warm1[0].weight, 1);

        // 639 more hits on the exact same shard -> total 640 calls (`prev = 0..=639`) =>
        // samples on `0, 64, 128, 192, 256, 320, 384, 448, 512, 576` = exact weight `10`.
        for i in 0..639usize {
            if i % 2 == 0 {
                assert_eq!(
                    reader
                        .get(StorageSlot::KeyValue, &k_one)
                        .unwrap()
                        .as_deref(),
                    Some(b"row".as_slice())
                );
            } else {
                let mut len = 0usize;
                assert!(
                    reader
                        .get_with_bytes(StorageSlot::KeyValue, &k_one, &mut |b| len = b.len())
                        .unwrap()
                );
                assert_eq!(len, 3);
            }
        }
        let warm640 = reader.warm_contracts();
        assert_eq!(warm640.len(), 1);
        assert_eq!(warm640[0].account, "eosio.token");
        assert_eq!(warm640[0].weight, 10);

        // Next call (`prev == 640`) samples (weight = 11); following 5 calls (`641..=645`) skip.
        assert!(reader.get(StorageSlot::KeyValue, &k_one).unwrap().is_some());
        assert_eq!(reader.warm_contracts()[0].weight, 11);
        for _ in 0..5 {
            assert!(reader.get(StorageSlot::KeyValue, &k_one).unwrap().is_some());
        }
        assert_eq!(reader.warm_contracts()[0].weight, 11);

        // `clear_all()` must reset every shard's `warm_sample_counter` back to `0` so the very
        // next read samples immediately instead of waiting for `counter % 64 == 0`.
        writer.clear_all().unwrap();
        assert!(reader.warm_contracts().is_empty());

        writer
            .apply_batch(
                &[StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k_one.clone(),
                    value: b"after_clear".to_vec(),
                }],
                None,
            )
            .unwrap();
        assert_eq!(
            reader
                .get(StorageSlot::KeyValue, &k_one)
                .unwrap()
                .as_deref(),
            Some(b"after_clear".as_slice())
        );
        let warm_after_clear = reader.warm_contracts();
        assert_eq!(warm_after_clear.len(), 1);
        assert_eq!(warm_after_clear[0].account, "eosio.token");
        assert_eq!(warm_after_clear[0].weight, 1);

        // Verify Top-N ranking puts the hottest contract first under 1-in-64 sampling.
        writer.clear_all().unwrap();
        let contracts = [
            ("hot.first", 1280usize, 20u64),
            ("warm.second", 640usize, 10u64),
            ("cool.third", 192usize, 3u64),
        ];
        // Pick one key per contract on distinct shards so each contract gets exact sample counts.
        let mut used_shards = [false; L1_NUM_SHARDS];
        let mut contract_keys = Vec::new();
        let mut seed_ops = Vec::new();
        for &(name, reads, expected_weight) in &contracts {
            let mut chosen = None;
            for pk in 0..10_000u64 {
                let candidate = kv_key(name, 1, 1, pk);
                let sidx = reader.shard_index_for_test(StorageSlot::KeyValue, &candidate);
                if !used_shards[sidx] {
                    used_shards[sidx] = true;
                    chosen = Some(candidate);
                    break;
                }
            }
            let key = chosen.expect("distinct shard found");
            seed_ops.push(StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: key.clone(),
                value: b"v".to_vec(),
            });
            contract_keys.push((name, key, reads, expected_weight));
        }
        writer.apply_batch(&seed_ops, None).unwrap();

        for &(_, ref key, reads, _) in &contract_keys {
            for _ in 0..reads {
                assert_eq!(
                    reader.get(StorageSlot::KeyValue, key).unwrap().as_deref(),
                    Some(b"v".as_slice())
                );
            }
        }

        let ranked = reader.warm_contracts();
        assert_eq!(ranked.len(), 3);
        assert_eq!(ranked[0].account, "hot.first");
        assert_eq!(ranked[0].weight, 20);
        assert_eq!(ranked[1].account, "warm.second");
        assert_eq!(ranked[1].weight, 10);
        assert_eq!(ranked[2].account, "cool.third");
        assert_eq!(ranked[2].weight, 3);
    }
}
