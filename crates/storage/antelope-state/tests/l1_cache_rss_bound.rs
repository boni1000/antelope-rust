//! Counting-allocator integration test proving `CachedFinalizedBackend` stays strictly within
//! `capacity_bytes * 105 / 100` real live heap across small-row saturation, small->large row
//! transitions (hash-table & deque shrinking), and `clear_all()`.
//!
//! `crates/storage/antelope-state/src/l1_cache.rs` keeps `#![forbid(unsafe_code)]`; this
//! standalone test binary isolates the minimal `#[global_allocator]` counting wrapper.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use antelope_state::{
    CachedFinalizedBackend, DurabilityMode, FinalizedBackend, KeyValuePair, L1CacheConfig,
    SlotVisitor, StateError, StorageSlot, StorageWriteOp, encode_primary_row_key,
};

struct CountingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Thin pass-through to `std::alloc::System` that updates an atomic counter without
// allocating or modifying memory layouts/pointers.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let ret = unsafe { System.realloc(ptr, layout, new_size) };
        if !ret.is_null() {
            LIVE_BYTES.fetch_add(new_size, Ordering::Relaxed);
            LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        ret
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

#[inline]
fn live_bytes() -> usize {
    LIVE_BYTES.load(Ordering::SeqCst)
}

/// Zero-storage synthetic backend that generates deterministic values on demand so the global
/// counting allocator measures ONLY `CachedFinalizedBackend`'s live heap footprint.
struct SyntheticBackend {
    value_len: Arc<AtomicUsize>,
    cleared: Arc<AtomicBool>,
}

impl SyntheticBackend {
    fn new(value_len: Arc<AtomicUsize>, cleared: Arc<AtomicBool>) -> Self {
        Self { value_len, cleared }
    }
}

impl FinalizedBackend for SyntheticBackend {
    fn get(&self, _slot: StorageSlot, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if self.cleared.load(Ordering::Acquire) {
            return Ok(None);
        }
        let len = self.value_len.load(Ordering::Acquire);
        let fill = key.last().copied().unwrap_or(0x5A);
        Ok(Some(vec![fill; len]))
    }

    fn lower_bound(
        &self,
        _slot: StorageSlot,
        _target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(None)
    }

    fn upper_bound(
        &self,
        _slot: StorageSlot,
        _target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(None)
    }

    fn prev_before(
        &self,
        _slot: StorageSlot,
        _target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(None)
    }

    fn prev_le(
        &self,
        _slot: StorageSlot,
        _target: &[u8],
    ) -> Result<Option<KeyValuePair>, StateError> {
        Ok(None)
    }

    fn slot_len(&self, _slot: StorageSlot) -> Result<u64, StateError> {
        Ok(0)
    }

    fn for_each_in_slot(&self, _slot: StorageSlot, _f: SlotVisitor<'_>) -> Result<(), StateError> {
        Ok(())
    }

    fn apply_batch(
        &self,
        _ops: &[StorageWriteOp],
        _durability_override: Option<DurabilityMode>,
    ) -> Result<(), StateError> {
        Ok(())
    }

    fn clear_all(&self) -> Result<(), StateError> {
        self.cleared.store(true, Ordering::Release);
        Ok(())
    }

    fn sync(&self) -> Result<(), StateError> {
        Ok(())
    }

    fn disk_bytes(&self) -> u64 {
        0
    }

    fn read_persisted_identity(
        &self,
    ) -> Result<Option<antelope_state::PersistedIdentity>, StateError> {
        Ok(None)
    }

    fn write_persisted_identity(
        &self,
        _identity: &antelope_state::PersistedIdentity,
    ) -> Result<(), StateError> {
        Ok(())
    }

    fn is_empty_finalized(&self) -> Result<bool, StateError> {
        Ok(true)
    }

    fn has_non_empty_reserved_wire_slots(&self) -> Result<bool, StateError> {
        Ok(false)
    }

    fn read_persisted_slot_map(&self) -> Result<Option<antelope_state::SlotMap>, StateError> {
        Ok(None)
    }

    fn write_persisted_slot_map(
        &self,
        _slot_map: &antelope_state::SlotMap,
    ) -> Result<(), StateError> {
        Ok(())
    }

    fn write_persisted_identity_and_slot_map(
        &self,
        _identity: &antelope_state::PersistedIdentity,
        _slot_map: &antelope_state::SlotMap,
    ) -> Result<(), StateError> {
        Ok(())
    }
}

#[test]
fn l1_cache_real_heap_bounded_small_to_large_and_clear() {
    const CAPACITY_BYTES: usize = 2 * 1024 * 1024;
    const MAX_ALLOWED_BYTES: usize = CAPACITY_BYTES * 105 / 100;
    const MAX_CLEARED_BYTES: usize = 64 * 1024;

    let value_len = Arc::new(AtomicUsize::new(32));
    let cleared = Arc::new(AtomicBool::new(false));
    let backend = SyntheticBackend::new(Arc::clone(&value_len), Arc::clone(&cleared));

    // Warm one-time allocator/TLS state before snapshotting baseline heap.
    drop(vec![0u8; 4096]);
    let baseline = live_bytes();

    let cfg = L1CacheConfig::with_capacity_bytes(CAPACITY_BYTES);
    let (writer, reader) = CachedFinalizedBackend::new(backend, cfg).into_split_handles();

    // Phase (a): Fill the 2 MiB cache with 20,000 small (32 B) rows so S, M, and Ghost G are all
    // saturated under heavy eviction.
    for pk in 0..20_000u64 {
        let code = 1 + (pk % 32);
        let key = encode_primary_row_key(code, 1, 1, pk);
        let v1 = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v1.len(), 32);
        drop(v1);
        // Second read bumps `freq` so hot entries promote from `S` into `M` and fill `M`.
        let v2 = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v2.len(), 32);
        drop(v2);
    }
    // Additional 1-hit small sweep to fill `S` and Ghost `G` simultaneously with `M`.
    for pk in 20_000..25_000u64 {
        let key = encode_primary_row_key(99, 1, 1, pk);
        let v = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v.len(), 32);
        drop(v);
    }

    let small_live_entries;
    let small_heap_delta = live_bytes().saturating_sub(baseline);
    {
        let st_small = reader.stats();
        small_live_entries = st_small.live_entries;
        assert!(st_small.resident_bytes <= CAPACITY_BYTES as u64);
        assert!(st_small.live_entries > 1_000);
        assert!(st_small.evictions_total > 0);
        assert!(
            small_heap_delta <= MAX_ALLOWED_BYTES,
            "phase (a) small-row real heap delta {small_heap_delta} B exceeded budget+5% ({MAX_ALLOWED_BYTES} B); accounted resident={} B (small={}, main={}, ghost={}, sketch={}, live_entries={}, ghost_entries={})",
            st_small.resident_bytes,
            st_small.small_bytes,
            st_small.main_bytes,
            st_small.ghost_bytes,
            st_small.sketch_bytes,
            st_small.live_entries,
            st_small.ghost_entries,
        );
    }

    // Phase (b): Transition the SAME 2 MiB cache directly from 32 B rows to 4 KiB rows (forcing
    // eviction of all small rows from `M` and shrinking HashMap/VecDeque buffers), then flush `S`
    // with 2 KiB rows so every shard drops its small-row capacity.
    value_len.store(4096, Ordering::Release);
    for pk in 100_000..102_000u64 {
        let code = 1 + (pk % 32);
        let key = encode_primary_row_key(code, 2, 2, pk);
        // 4 KiB rows exceed `S` (10% shard sub-budget) so 1st miss records Ghost, 2nd promotes to `M`.
        let v1 = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v1.len(), 4096);
        drop(v1);
        let v2 = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v2.len(), 4096);
        drop(v2);
    }

    let large_m_heap_delta = live_bytes().saturating_sub(baseline);
    {
        let st_large_m = reader.stats();
        assert!(st_large_m.resident_bytes <= CAPACITY_BYTES as u64);
        assert!(
            large_m_heap_delta <= MAX_ALLOWED_BYTES,
            "phase (b1) 32B->4KiB real heap delta {large_m_heap_delta} B exceeded budget+5% ({MAX_ALLOWED_BYTES} B); accounted resident={} B (small={}, main={}, ghost={}, sketch={}, live_entries={}, ghost_entries={})",
            st_large_m.resident_bytes,
            st_large_m.small_bytes,
            st_large_m.main_bytes,
            st_large_m.ghost_bytes,
            st_large_m.sketch_bytes,
            st_large_m.live_entries,
            st_large_m.ghost_entries,
        );
    }

    value_len.store(2048, Ordering::Release);
    for pk in 50_000..50_512u64 {
        let code = 1 + (pk % 32);
        let key = encode_primary_row_key(code, 2, 1, pk);
        let v = reader.get(StorageSlot::KeyValue, &key).unwrap().unwrap();
        assert_eq!(v.len(), 2048);
        drop(v);
    }

    let large_heap_delta = live_bytes().saturating_sub(baseline);
    {
        let st_large = reader.stats();
        assert!(st_large.resident_bytes <= CAPACITY_BYTES as u64);
        assert!(
            st_large.live_entries > 100
                && st_large.live_entries < 600
                && st_large.live_entries * 5 < small_live_entries,
            "expected small rows evicted and replaced by large rows (small={small_live_entries}, now={})",
            st_large.live_entries
        );
        assert!(
            large_heap_delta <= MAX_ALLOWED_BYTES,
            "phase (b2) small->large real heap delta {large_heap_delta} B exceeded budget+5% ({MAX_ALLOWED_BYTES} B); accounted resident={} B (small={}, main={}, ghost={}, sketch={}, live_entries={}, ghost_entries={})",
            st_large.resident_bytes,
            st_large.small_bytes,
            st_large.main_bytes,
            st_large.ghost_bytes,
            st_large.sketch_bytes,
            st_large.live_entries,
            st_large.ghost_entries,
        );
    }

    // Phase (c): `clear_all()` must drop real heap back near baseline (`<= 64 KiB` for the 64
    // empty shard slots + warm-contract sketch).
    writer.clear_all().unwrap();
    let cleared_heap_delta = live_bytes().saturating_sub(baseline);
    {
        let st_cleared = reader.stats();
        assert_eq!(st_cleared.live_entries, 0);
        assert_eq!(st_cleared.absent_entries, 0);
        assert_eq!(st_cleared.ghost_entries, 0);
        assert!(
            cleared_heap_delta <= MAX_CLEARED_BYTES,
            "phase (c) post-clear_all real heap delta {cleared_heap_delta} B exceeded {MAX_CLEARED_BYTES} B"
        );
    }

    drop(reader);
    drop(writer);
}
