//! External-crate API & MVCC verification tests for `antelope_state::l1_cache`.
//!
//! Because this integration test sits outside `antelope_state`, it can only access the public API
//! surface: `CachedFinalizedBackend::new` -> `into_split_handles` -> `(WriterFinalizedHandle,
//! ReaderFinalizedHandle)` and `L1CacheStatsHandle` (proving no public `inner()` / `into_inner()`
//! escape hatch is required or exposed).

use std::sync::{Arc, Barrier};
use std::thread;

use antelope_primitives::Name;
use antelope_state::{
    CACHEABLE_SLOTS, CachedFinalizedBackend, DurabilityMode, FinalizedBackend, FinalizedCheckpoint,
    L1_WARM_SKETCH_SAMPLE_STRIDE, L1CacheConfig, META_CHECKPOINT_KEY, MemBackend,
    NUM_CACHEABLE_SLOTS, RedbBackend, StateError, StorageSlot, StorageWriteOp,
    cacheable_slot_index, encode_primary_row_key, is_slot_cacheable,
};
use std::str::FromStr;
use tempfile::tempdir;

#[test]
fn redb_split_handles_mvcc_isolation_and_public_api_boundary() {
    let dir = tempdir().expect("tempdir");
    let redb = RedbBackend::open_or_create(dir.path().join("state.redb"), DurabilityMode::Deferred)
        .expect("open redb");
    let cache = CachedFinalizedBackend::new(redb, L1CacheConfig::with_capacity_bytes(512 * 1024));
    let stats = cache.stats_handle();
    let (writer, reader) = cache.into_split_handles();

    assert!(writer.supports_snapshot_reads());
    assert!(reader.supports_snapshot_reads());

    let k = encode_primary_row_key(10, 20, 30, 40).to_vec();
    let mut id1 = [0u8; 32];
    id1[0] = 1;
    writer
        .apply_batch(
            &[
                StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_KEY.to_vec(),
                    value: FinalizedCheckpoint {
                        block_num: 1,
                        block_id: id1,
                    }
                    .encode()
                    .to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k.clone(),
                    value: b"redb_v1".to_vec(),
                },
            ],
            None,
        )
        .expect("commit block 1");

    // Warm L1 through ReaderFinalizedHandle.
    assert_eq!(
        reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
        Some(b"redb_v1".as_slice())
    );
    assert_eq!(
        reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
        Some(b"redb_v1".as_slice())
    );
    assert_eq!(stats.stats().hits_total, 1);
    assert_eq!(stats.stats().misses_total, 1);

    // Pin a Redb MVCC read scope on a background thread at block 1 while writer commits block 2.
    let bar_pin = Arc::new(Barrier::new(2));
    let bar_commit = Arc::new(Barrier::new(2));
    let r = reader.clone();
    let k_bg = k.clone();
    let bp = Arc::clone(&bar_pin);
    let bc = Arc::clone(&bar_commit);
    let handle = thread::spawn(move || {
        let _scope = r.begin_read_scope().expect("pin redb scope");
        assert_eq!(r.read_watermark().unwrap().lib_block_num, 1);
        assert_eq!(
            r.get(StorageSlot::KeyValue, &k_bg).unwrap().as_deref(),
            Some(b"redb_v1".as_slice())
        );
        bp.wait();
        bc.wait();
        // Even after writer committed block 2, pinned Redb scope must observe block 1!
        assert_eq!(r.read_watermark().unwrap().lib_block_num, 1);
        assert_eq!(
            r.get(StorageSlot::KeyValue, &k_bg).unwrap().as_deref(),
            Some(b"redb_v1".as_slice())
        );
    });

    bar_pin.wait();
    let mut id2 = [0u8; 32];
    id2[0] = 2;
    writer
        .apply_batch(
            &[
                StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_KEY.to_vec(),
                    value: FinalizedCheckpoint {
                        block_num: 2,
                        block_id: id2,
                    }
                    .encode()
                    .to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: k.clone(),
                    value: b"redb_v2".to_vec(),
                },
            ],
            None,
        )
        .expect("commit block 2");
    bar_commit.wait();
    handle.join().expect("reader thread joined cleanly");

    // Unpinned read sees block 2 from L1 write-through, and reader still refuses writes.
    assert_eq!(
        reader.get(StorageSlot::KeyValue, &k).unwrap().as_deref(),
        Some(b"redb_v2".as_slice())
    );
    assert!(matches!(
        reader.clear_all(),
        Err(StateError::InvalidOperation(_))
    ));
    let st = stats.stats();
    assert!(!st.poisoned);
    assert!(st.bypass_mvcc_stale >= 1);
    assert!(st.resident_bytes <= st.capacity_bytes);
}

#[test]
fn public_api_sharded_counters_and_warm_sketch_sampling() {
    assert_eq!(NUM_CACHEABLE_SLOTS, CACHEABLE_SLOTS.len());
    assert_eq!(L1_WARM_SKETCH_SAMPLE_STRIDE, 64);
    for (idx, slot) in CACHEABLE_SLOTS.iter().copied().enumerate() {
        assert_eq!(cacheable_slot_index(slot), Some(idx));
        assert!(is_slot_cacheable(slot));
    }
    assert_eq!(cacheable_slot_index(StorageSlot::Code), None);
    assert!(!is_slot_cacheable(StorageSlot::Code));

    let cache = CachedFinalizedBackend::new(
        MemBackend::new(),
        L1CacheConfig::with_capacity_bytes(1024 * 1024),
    );
    let stats_handle = cache.stats_handle();
    let (writer, reader) = cache.into_split_handles();

    let hot_code = Name::from_str("eosio.token").unwrap().as_u64();
    let warm_code = Name::from_str("eosio").unwrap().as_u64();
    let hot_key = encode_primary_row_key(hot_code, 1, 1, 1).to_vec();
    let warm_key = encode_primary_row_key(warm_code, 1, 1, 2).to_vec();
    let neg_key = encode_primary_row_key(hot_code, 1, 1, 999).to_vec();

    writer
        .apply_batch(
            &[
                StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: hot_key.clone(),
                    value: b"hot".to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: warm_key.clone(),
                    value: b"warm".to_vec(),
                },
            ],
            None,
        )
        .unwrap();

    // Warm live keys and a negative key.
    assert_eq!(
        reader
            .get(StorageSlot::KeyValue, &hot_key)
            .unwrap()
            .as_deref(),
        Some(b"hot".as_slice())
    );
    assert_eq!(
        reader
            .get(StorageSlot::KeyValue, &warm_key)
            .unwrap()
            .as_deref(),
        Some(b"warm".as_slice())
    );
    assert_eq!(reader.get(StorageSlot::KeyValue, &neg_key).unwrap(), None);
    assert_eq!(reader.get(StorageSlot::KeyValue, &neg_key).unwrap(), None);

    // Drive concurrent hits and negative hits across 4 reader threads.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let r = reader.clone();
        let hk = hot_key.clone();
        let wk = warm_key.clone();
        let nk = neg_key.clone();
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..320 {
                assert!(r.get(StorageSlot::KeyValue, &hk).unwrap().is_some());
            }
            for _ in 0..64 {
                assert!(r.get(StorageSlot::KeyValue, &wk).unwrap().is_some());
            }
            for _ in 0..16 {
                assert_eq!(r.get(StorageSlot::KeyValue, &nk).unwrap(), None);
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread joined cleanly");
    }

    let st = stats_handle.stats();
    assert_eq!(st.hits_by_slot["key_value"], 4 * (320 + 64));
    assert_eq!(st.hits_total, 4 * (320 + 64));
    assert_eq!(st.negative_hits_by_slot["key_value"], 4 * 16);
    assert_eq!(st.negative_hits_total, 4 * 16);
    assert_eq!(st.misses_by_slot["key_value"], 4);
    assert_eq!(st.misses_total, 4);

    // Top-N warm contract ranking must put `eosio.token` first.
    let warm = stats_handle.warm_contracts();
    assert!(!warm.is_empty());
    assert_eq!(warm[0].account, "eosio.token");

    // `clear_all()` resets per-shard warm sampling counters so the next single read populates.
    writer.clear_all().unwrap();
    assert!(stats_handle.warm_contracts().is_empty());
    writer
        .apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: hot_key.clone(),
                value: b"fresh".to_vec(),
            }],
            None,
        )
        .unwrap();
    assert_eq!(
        reader
            .get(StorageSlot::KeyValue, &hot_key)
            .unwrap()
            .as_deref(),
        Some(b"fresh".as_slice())
    );
    let warm_after = stats_handle.warm_contracts();
    assert_eq!(warm_after.len(), 1);
    assert_eq!(warm_after[0].account, "eosio.token");
    assert_eq!(warm_after[0].weight, 1);
}
