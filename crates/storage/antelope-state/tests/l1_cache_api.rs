//! External-crate API & MVCC verification tests for `antelope_state::l1_cache`.
//!
//! Because this integration test sits outside `antelope_state`, it can only access the public API
//! surface: `CachedFinalizedBackend::new` -> `into_split_handles` -> `(WriterFinalizedHandle,
//! ReaderFinalizedHandle)` and `L1CacheStatsHandle` (proving no public `inner()` / `into_inner()`
//! escape hatch is required or exposed).

use std::sync::{Arc, Barrier};
use std::thread;

use antelope_state::{
    CachedFinalizedBackend, DurabilityMode, FinalizedBackend, FinalizedCheckpoint, L1CacheConfig,
    META_CHECKPOINT_KEY, RedbBackend, StateError, StorageSlot, StorageWriteOp,
    encode_primary_row_key,
};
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
