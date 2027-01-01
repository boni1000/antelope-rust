//! Counting-allocator test proving `TrxFinalityStatusTracker` keeps its live heap within the
//! budget it reports: while the table grows, and while no block arrives.
//!
//! One test function in its own binary, so no other test allocates during a measurement.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use antelope_node::trx_finality_status::{ESTIMATED_ENTRY_BYTES, TrxFinalityStatusTracker};
use antelope_primitives::Checksum256;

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

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

const T0_US: i64 = 1_700_000_000_000_000;
const EXPIRY_US: i64 = T0_US + 60_000_000;

fn live_bytes() -> usize {
    LIVE_BYTES.load(Ordering::SeqCst)
}

fn tracker(max_entries: u64) -> TrxFinalityStatusTracker {
    TrxFinalityStatusTracker::with_max_storage_bytes(
        ESTIMATED_ENTRY_BYTES * max_entries,
        Duration::from_secs(180),
        Duration::from_secs(180),
        Arc::new(|| T0_US),
    )
}

/// Unique, well-spread ID (odd multiplier, so distinct inputs stay distinct).
fn trx_id(n: u64) -> Checksum256 {
    let mut raw = [0x5A; 32];
    raw[..8].copy_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
    Checksum256(raw)
}

fn block_id(block_num: u32) -> Checksum256 {
    let mut raw = [0xB1; 32];
    raw[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256(raw)
}

#[test]
fn live_heap_stays_within_the_reported_budget() {
    // 1. Each step ends one entry past a hash table doubling, the least dense the table gets.
    let baseline = live_bytes();
    let growing = tracker(1 << 20);
    let mut added = 0u64;
    for doubling in [14_336u64, 57_344, 229_376] {
        while added <= doubling {
            let block_num = u32::try_from(added / 500 + 1).unwrap();
            growing.on_applied_transaction(
                trx_id(added),
                EXPIRY_US,
                Some((block_id(block_num), T0_US)),
                true,
                false,
                false,
            );
            added += 1;
        }
        let live = (live_bytes() - baseline) as u64;
        println!("{added} entries: {} live bytes per entry", live / added);
        assert_eq!(growing.used_bytes(), added * ESTIMATED_ENTRY_BYTES);
        assert!(
            live <= growing.used_bytes(),
            "{added} entries: {live} live bytes exceed the reported {}",
            growing.used_bytes()
        );
    }
    drop(growing);

    // 2. No block arrives: accepted transactions keep coming, but only 16 fit the budget.
    let baseline = live_bytes();
    let stalled = tracker(16);
    for n in 0..100_000 {
        stalled.on_applied_transaction(trx_id(n), EXPIRY_US, None, true, false, false);
    }
    let live = live_bytes() - baseline;
    println!("stall: {live} live bytes for {} entries", stalled.len());
    assert!(stalled.len() <= 16);
    assert!(
        live <= 32 * 1024,
        "memory grew outside the storage budget while no block arrived: {live} live bytes"
    );
}
