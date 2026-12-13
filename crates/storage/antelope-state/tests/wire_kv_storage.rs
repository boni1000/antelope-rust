//! Comprehensive unit and adversarial tests for Wire `sysio` KV table storage
//! (`kv_object`, `kv_index_object`, `KvIteratorContext`) backed by `ChainState`.

use antelope_primitives::Checksum256;
use antelope_state::{
    BILLABLE_SIZE_WIRE_KV_INDEX_OBJECT, BILLABLE_SIZE_WIRE_KV_OBJECT, ChainState, DurabilityMode,
    KV_DEFAULT_MAX_ITERATORS, KV_DEFAULT_MAX_KEY_SIZE, KV_DEFAULT_MAX_SECONDARY_KEY_SIZE,
    KV_DEFAULT_MAX_VALUE_SIZE, KV_HARD_MAX_ITERATORS, KV_HARD_MAX_KEY_SIZE, KV_HARD_MAX_VALUE_SIZE,
    KV_MAX_TABLE_ID, KV_SECONDARY_HANDLE_TAG, KvError, KvIteratorContext, KvIteratorStatus,
    KvLimits, MdbxOptions, RamDelta, ReversibleLimits, StateError, StateStore, StorageSlot,
    UndoLevel, UndoSession, WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES, WIRE_MDBX_PAGE_SIZE_BYTES,
    WireKvIndexRow, WireKvRow, byte_successor, checked_table_id, decode_wire_kv_index_key,
    decode_wire_kv_key, encode_wire_kv_index_key, encode_wire_kv_key, wire_kv_index_object_ram,
    wire_kv_object_ram,
};
use tempfile::tempdir;

const CONTRACT_A: u64 = 0x3232_0000_0000_0001;
const CONTRACT_B: u64 = 0x3232_0000_0000_0002;
const PAYER_ALICE: u64 = 0x3480_0000_0000_0001;
const PAYER_BOB: u64 = 0x3D18_0000_0000_0002;

#[test]
fn table_id_65535_accepted_and_65536_rejected_across_all_ops() {
    assert_eq!(checked_table_id(0), Ok(0));
    assert_eq!(checked_table_id(KV_MAX_TABLE_ID), Ok(u16::MAX));
    assert_eq!(
        checked_table_id(65_536),
        Err(KvError::TableIdOutOfRange { table_id: 65_536 })
    );
    assert_eq!(
        checked_table_id(u32::MAX),
        Err(KvError::TableIdOutOfRange { table_id: u32::MAX })
    );

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    // 65535 succeeds on primary & secondary paths.
    let set = ctx
        .kv_set(&mut state, 65_535, PAYER_ALICE, b"k", b"v")
        .expect("table_id 65535 accepted");
    assert_eq!(set.ram_return_delta, wire_kv_object_ram(1, 1));
    assert_eq!(
        ctx.kv_contains(&state, 65_535, CONTRACT_A, b"k").unwrap(),
        1
    );
    let mut out = [0u8; 4];
    assert_eq!(
        ctx.kv_get(&state, 65_535, CONTRACT_A, b"k", &mut out)
            .unwrap(),
        1
    );
    assert_eq!(out[0], b'v');
    let h = ctx.kv_it_create(&state, 65_535, CONTRACT_A, b"").unwrap();
    assert_eq!(ctx.kv_it_status(h).unwrap(), KvIteratorStatus::Ok);
    ctx.kv_it_destroy(h).unwrap();

    ctx.kv_idx_store(&mut state, PAYER_ALICE, 65_535, b"k", b"s")
        .expect("secondary table_id 65535 accepted");
    let sh = ctx
        .kv_idx_find_secondary(&state, CONTRACT_A, 65_535, b"s")
        .unwrap();
    assert!(sh >= 0);
    ctx.kv_idx_destroy(sh as u32).unwrap();
    let lb = ctx
        .kv_idx_lower_bound(&state, CONTRACT_A, 65_535, b"s")
        .unwrap();
    assert!(lb >= 0);
    ctx.kv_idx_destroy(lb as u32).unwrap();
    ctx.kv_idx_update(&mut state, PAYER_ALICE, 65_535, b"k", b"s", b"s2")
        .unwrap();
    ctx.kv_idx_remove(&mut state, 65_535, b"k", b"s2").unwrap();
    ctx.kv_erase(&mut state, 65_535, b"k").unwrap();

    // 65536 rejected across every operation that accepts table_id.
    let err = KvError::TableIdOutOfRange { table_id: 65_536 };
    assert_eq!(
        ctx.kv_set(&mut state, 65_536, PAYER_ALICE, b"k", b"v"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_get(&state, 65_536, CONTRACT_A, b"k", &mut out),
        Err(err.clone())
    );
    assert_eq!(ctx.kv_erase(&mut state, 65_536, b"k"), Err(err.clone()));
    assert_eq!(
        ctx.kv_contains(&state, 65_536, CONTRACT_A, b"k"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_it_create(&state, 65_536, CONTRACT_A, b""),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_idx_store(&mut state, PAYER_ALICE, 65_536, b"k", b"s"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_idx_remove(&mut state, 65_536, b"k", b"s"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_idx_update(&mut state, PAYER_ALICE, 65_536, b"k", b"s", b"s2"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_idx_find_secondary(&state, CONTRACT_A, 65_536, b"s"),
        Err(err.clone())
    );
    assert_eq!(
        ctx.kv_idx_lower_bound(&state, CONTRACT_A, 65_536, b"s"),
        Err(err)
    );
}

#[test]
fn active_limits_vs_hard_ceilings_and_zero_length_rules() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut default_ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    // Zero-length primary key rejected on set & erase.
    assert_eq!(
        default_ctx.kv_set(&mut state, 1, PAYER_ALICE, b"", b"v"),
        Err(KvError::EmptyKey)
    );
    assert_eq!(
        default_ctx.kv_erase(&mut state, 1, b""),
        Err(KvError::EmptyKey)
    );
    assert_eq!(
        state.put_wire_kv_row(&WireKvRow {
            code: CONTRACT_A,
            table_id: 1,
            payer: PAYER_ALICE,
            key: vec![],
            value: vec![1],
        }),
        Err(KvError::EmptyKey)
    );

    // Zero-length value and zero-length secondary key are valid in Wire.
    default_ctx
        .kv_set(&mut state, 1, PAYER_ALICE, b"empty_val", b"")
        .expect("empty value permitted");
    let mut buf = [0xAAu8; 4];
    assert_eq!(
        default_ctx
            .kv_get(&state, 1, CONTRACT_A, b"empty_val", &mut buf)
            .unwrap(),
        0
    );
    assert_eq!(buf, [0xAAu8; 4]);

    default_ctx
        .kv_idx_store(&mut state, PAYER_ALICE, 2, b"pk1", b"")
        .expect("empty secondary key permitted");
    let sh = default_ctx
        .kv_idx_find_secondary(&state, CONTRACT_A, 2, b"")
        .unwrap();
    assert!(sh >= 0);
    let r = default_ctx
        .kv_idx_key(&state, sh as u32, 0, &mut buf)
        .unwrap();
    assert_eq!(r.status, KvIteratorStatus::Ok);
    assert_eq!(r.actual_size, 0);
    assert_eq!(r.copied, 0);
    default_ctx.kv_idx_destroy(sh as u32).unwrap();

    // Wire default active limits: 256B primary/secondary keys, 256 KiB values.
    let key_256 = vec![b'k'; KV_DEFAULT_MAX_KEY_SIZE as usize];
    let key_257 = vec![b'k'; KV_DEFAULT_MAX_KEY_SIZE as usize + 1];
    let sec_256 = vec![b's'; KV_DEFAULT_MAX_SECONDARY_KEY_SIZE as usize];
    let sec_257 = vec![b's'; KV_DEFAULT_MAX_SECONDARY_KEY_SIZE as usize + 1];
    let val_256k = vec![b'v'; KV_DEFAULT_MAX_VALUE_SIZE as usize];
    let val_256k_plus_1 = vec![b'v'; KV_DEFAULT_MAX_VALUE_SIZE as usize + 1];

    default_ctx
        .kv_set(&mut state, 10, PAYER_ALICE, &key_256, &val_256k)
        .expect("256B key and 256 KiB value accepted under default active limits");
    assert_eq!(
        default_ctx.kv_set(&mut state, 10, PAYER_ALICE, &key_257, b"x"),
        Err(KvError::KeyTooLarge {
            actual: 257,
            limit: 256
        })
    );
    assert_eq!(
        default_ctx.kv_set(&mut state, 10, PAYER_ALICE, b"k", &val_256k_plus_1),
        Err(KvError::ValueTooLarge {
            actual: 262_145,
            limit: 262_144
        })
    );
    default_ctx
        .kv_idx_store(&mut state, PAYER_ALICE, 11, &key_256, &sec_256)
        .expect("256B pri + 256B sec accepted under default active limits");
    assert_eq!(
        default_ctx.kv_idx_store(&mut state, PAYER_ALICE, 11, &key_256, &sec_257),
        Err(KvError::SecondaryKeyTooLarge {
            actual: 257,
            limit: 256
        })
    );
    assert_eq!(
        default_ctx.kv_idx_store(&mut state, PAYER_ALICE, 11, &key_257, &sec_256),
        Err(KvError::KeyTooLarge {
            actual: 257,
            limit: 256
        })
    );
    assert_eq!(
        default_ctx.kv_idx_update(&mut state, PAYER_ALICE, 11, &key_256, &sec_256, &sec_257),
        Err(KvError::SecondaryKeyTooLarge {
            actual: 257,
            limit: 256
        })
    );

    // Prefix on kv_it_create uses the absolute 1024B hard ceiling, NOT the 256B active limit.
    let prefix_1024 = vec![b'p'; KV_HARD_MAX_KEY_SIZE as usize];
    let prefix_1025 = vec![b'p'; KV_HARD_MAX_KEY_SIZE as usize + 1];
    let ph = default_ctx
        .kv_it_create(&state, 10, CONTRACT_A, &prefix_1024)
        .expect("1024B iterator prefix accepted");
    assert_eq!(default_ctx.kv_it_status(ph).unwrap(), KvIteratorStatus::End);
    default_ctx.kv_it_destroy(ph).unwrap();
    assert_eq!(
        default_ctx.kv_it_create(&state, 10, CONTRACT_A, &prefix_1025),
        Err(KvError::KeyTooLarge {
            actual: 1025,
            limit: 1024
        })
    );

    // Hard ceilings configuration: 1024B keys, 1 MiB values accepted; +1 rejected.
    let mut hard_ctx = KvIteratorContext::new(CONTRACT_A, false, KvLimits::hard_ceilings())
        .expect("hard ceilings valid");
    let key_1024 = vec![b'a'; KV_HARD_MAX_KEY_SIZE as usize];
    let key_1025 = vec![b'a'; KV_HARD_MAX_KEY_SIZE as usize + 1];
    let val_1m = vec![0x5Au8; KV_HARD_MAX_VALUE_SIZE as usize];
    let val_1m_plus_1 = vec![0x5Au8; KV_HARD_MAX_VALUE_SIZE as usize + 1];

    hard_ctx
        .kv_set(&mut state, 20, PAYER_ALICE, &key_1024, &val_1m)
        .expect("1024B key + 1 MiB value accepted at hard ceiling");
    assert_eq!(
        hard_ctx.kv_set(&mut state, 20, PAYER_ALICE, &key_1025, b"x"),
        Err(KvError::KeyTooLarge {
            actual: 1025,
            limit: 1024
        })
    );
    assert_eq!(
        hard_ctx.kv_set(&mut state, 20, PAYER_ALICE, b"k", &val_1m_plus_1),
        Err(KvError::ValueTooLarge {
            actual: 1_048_577,
            limit: 1_048_576
        })
    );

    // KvLimits::validate rejects 0 or > hard ceilings.
    let bad_zero_key = KvLimits {
        max_key_size: 0,
        ..KvLimits::wire_defaults()
    };
    assert!(matches!(
        KvIteratorContext::new(CONTRACT_A, false, bad_zero_key),
        Err(KvError::InvalidLimits {
            field: "max_key_size",
            ..
        })
    ));
    let bad_over_key = KvLimits {
        max_key_size: KV_HARD_MAX_KEY_SIZE + 1,
        ..KvLimits::wire_defaults()
    };
    assert!(matches!(
        KvIteratorContext::new(CONTRACT_A, false, bad_over_key),
        Err(KvError::InvalidLimits {
            field: "max_key_size",
            ..
        })
    ));
    let bad_over_val = KvLimits {
        max_value_size: KV_HARD_MAX_VALUE_SIZE + 1,
        ..KvLimits::wire_defaults()
    };
    assert!(matches!(
        KvIteratorContext::new(CONTRACT_A, false, bad_over_val),
        Err(KvError::InvalidLimits {
            field: "max_value_size",
            ..
        })
    ));
    let bad_over_iter = KvLimits {
        max_iterators: KV_HARD_MAX_ITERATORS + 1,
        ..KvLimits::wire_defaults()
    };
    assert!(matches!(
        KvIteratorContext::new(CONTRACT_A, false, bad_over_iter),
        Err(KvError::InvalidLimits {
            field: "max_iterators",
            ..
        })
    ));
}

#[test]
fn ram_billing_same_payer_transfer_refund_and_readonly_guards() {
    assert_eq!(BILLABLE_SIZE_WIRE_KV_OBJECT, 112);
    assert_eq!(BILLABLE_SIZE_WIRE_KV_INDEX_OBJECT, 112);

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    // payer == 0 rejected on insert (both primary and secondary).
    assert_eq!(
        ctx.kv_set(&mut state, 7, 0, b"key1", b"val"),
        Err(KvError::InvalidPayer)
    );
    assert_eq!(
        ctx.kv_idx_store(&mut state, 0, 8, b"key1", b"sec1"),
        Err(KvError::InvalidPayer)
    );

    // Insert billed to ALICE: 112 + 4 + 3 = 119.
    let r1 = ctx
        .kv_set(&mut state, 7, PAYER_ALICE, b"key1", b"val")
        .unwrap();
    assert_eq!(r1.ram_return_delta, 119);
    assert_eq!(
        r1.ram_deltas.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: 119
        }]
    );

    // Update with same_payer (0) grows value from 3 to 10 (+7 bytes billed to ALICE).
    let r2 = ctx
        .kv_set(&mut state, 7, 0, b"key1", b"0123456789")
        .unwrap();
    assert_eq!(r2.ram_return_delta, 7);
    assert_eq!(
        r2.ram_deltas.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: 7
        }]
    );

    // Transfer payer ALICE -> BOB while shrinking value from 10 to 2 (old=126, new=118, ret=-8).
    let r3 = ctx
        .kv_set(&mut state, 7, PAYER_BOB, b"key1", b"ok")
        .unwrap();
    assert_eq!(r3.ram_return_delta, -8);
    assert_eq!(
        r3.ram_deltas.as_slice(),
        &[
            RamDelta {
                account: PAYER_ALICE,
                delta: -126
            },
            RamDelta {
                account: PAYER_BOB,
                delta: 118
            },
        ]
    );

    // Erase refunds -118 to BOB (the new payer, NOT ALICE!).
    let r4 = ctx.kv_erase(&mut state, 7, b"key1").unwrap();
    assert_eq!(r4.ram_return_delta, -118);
    assert_eq!(
        r4.ram_deltas.as_slice(),
        &[RamDelta {
            account: PAYER_BOB,
            delta: -118
        }]
    );
    assert_eq!(
        ctx.kv_erase(&mut state, 7, b"key1"),
        Err(KvError::KeyNotFound { op: "kv_erase" })
    );

    // Secondary index RAM: store -> same_payer update -> payer transfer (same sec_key) -> remove.
    let s1 = ctx
        .kv_idx_store(&mut state, PAYER_ALICE, 8, b"pk1", b"aa")
        .unwrap();
    assert_eq!(
        s1.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: wire_kv_index_object_ram(2, 3)
        }]
    );
    // Duplicate store rejected.
    assert_eq!(
        ctx.kv_idx_store(&mut state, PAYER_ALICE, 8, b"pk1", b"aa"),
        Err(KvError::DuplicateKey)
    );
    // Update sec_key with same_payer (0): keeps ALICE, delta = 5 - 2 = +3.
    let s2 = ctx
        .kv_idx_update(&mut state, 0, 8, b"pk1", b"aa", b"bbbbb")
        .unwrap();
    assert_eq!(
        s2.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: 3
        }]
    );
    // Transfer payer ALICE -> BOB with identical sec_key (must not self-collide!).
    let s3 = ctx
        .kv_idx_update(&mut state, PAYER_BOB, 8, b"pk1", b"bbbbb", b"bbbbb")
        .unwrap();
    assert_eq!(
        s3.as_slice(),
        &[
            RamDelta {
                account: PAYER_ALICE,
                delta: -120
            },
            RamDelta {
                account: PAYER_BOB,
                delta: 120
            },
        ]
    );
    // Remove refunds BOB.
    let s4 = ctx.kv_idx_remove(&mut state, 8, b"pk1", b"bbbbb").unwrap();
    assert_eq!(
        s4.as_slice(),
        &[RamDelta {
            account: PAYER_BOB,
            delta: -120
        }]
    );

    // Read-only context rejects all 5 write ops while permitting reads.
    ctx.kv_set(&mut state, 7, PAYER_ALICE, b"ro", b"123")
        .unwrap();
    let mut ro = KvIteratorContext::with_defaults(CONTRACT_A, true);
    assert_eq!(
        ro.kv_set(&mut state, 7, PAYER_ALICE, b"ro", b"456"),
        Err(KvError::ReadOnly { op: "kv_set" })
    );
    assert_eq!(
        ro.kv_erase(&mut state, 7, b"ro"),
        Err(KvError::ReadOnly { op: "kv_erase" })
    );
    assert_eq!(
        ro.kv_idx_store(&mut state, PAYER_ALICE, 8, b"ro", b"s"),
        Err(KvError::ReadOnly { op: "kv_idx_store" })
    );
    assert_eq!(
        ro.kv_idx_remove(&mut state, 8, b"ro", b"s"),
        Err(KvError::ReadOnly {
            op: "kv_idx_remove"
        })
    );
    assert_eq!(
        ro.kv_idx_update(&mut state, PAYER_ALICE, 8, b"ro", b"s", b"s2"),
        Err(KvError::ReadOnly {
            op: "kv_idx_update"
        })
    );
    assert_eq!(ro.kv_contains(&state, 7, CONTRACT_A, b"ro").unwrap(), 1);
    let mut dst = [0u8; 3];
    assert_eq!(
        ro.kv_get(&state, 7, CONTRACT_A, b"ro", &mut dst).unwrap(),
        3
    );
    assert_eq!(&dst, b"123");
}

#[test]
fn primary_and_secondary_lexicographical_ordering_with_embedded_nulls_and_ff() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx_a = KvIteratorContext::with_defaults(CONTRACT_A, false);
    let mut ctx_b = KvIteratorContext::with_defaults(CONTRACT_B, false);

    // Receiver isolation: insert same key under CONTRACT_A and CONTRACT_B and table_ids 1 & 2.
    ctx_a
        .kv_set(&mut state, 1, PAYER_ALICE, b"shared", b"from_a_t1")
        .unwrap();
    ctx_a
        .kv_set(&mut state, 2, PAYER_ALICE, b"shared", b"from_a_t2")
        .unwrap();
    ctx_b
        .kv_set(&mut state, 1, PAYER_BOB, b"shared", b"from_b_t1")
        .unwrap();

    let mut tmp = [0u8; 16];
    let n = ctx_a
        .kv_get(&state, 1, CONTRACT_B, b"shared", &mut tmp)
        .unwrap() as usize;
    assert_eq!(&tmp[..n], b"from_b_t1");

    // Primary keys with tricky byte patterns, prefixes, and 0xFF boundaries.
    let mut primary_keys: Vec<Vec<u8>> = vec![
        vec![0x00],
        vec![0x00, 0x00],
        vec![0x00, 0x01],
        b"pre/a".to_vec(),
        b"pre/aa".to_vec(),
        b"pre/b".to_vec(),
        b"prf/a".to_vec(),
        vec![0xFF],
        vec![0xFF, 0x00],
        vec![0xFF, 0xFF],
    ];
    for (i, k) in primary_keys.iter().enumerate() {
        ctx_a
            .kv_set(&mut state, 50, PAYER_ALICE, k, &[i as u8])
            .unwrap();
        let enc = encode_wire_kv_key(CONTRACT_A, 50, k);
        assert_eq!(
            decode_wire_kv_key(&enc),
            Some((CONTRACT_A, 50, k.as_slice()))
        );
    }
    primary_keys.sort();

    // Forward scan of entire table 50.
    let h = ctx_a.kv_it_create(&state, 50, CONTRACT_A, b"").unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 64];
    while ctx_a.kv_it_status(h).unwrap() == KvIteratorStatus::Ok {
        let r = ctx_a.kv_it_key(&state, h, 0, &mut buf).unwrap();
        seen.push(buf[..r.actual_size as usize].to_vec());
        ctx_a.kv_it_next(&state, h).unwrap();
    }
    assert_eq!(seen, primary_keys);

    // Reverse scan from End back to beginning.
    let mut rev_seen = Vec::new();
    while ctx_a.kv_it_prev(&state, h).unwrap() == KvIteratorStatus::Ok {
        let r = ctx_a.kv_it_key(&state, h, 0, &mut buf).unwrap();
        rev_seen.push(buf[..r.actual_size as usize].to_vec());
    }
    rev_seen.reverse();
    assert_eq!(rev_seen, primary_keys);
    ctx_a.kv_it_destroy(h).unwrap();

    // Prefix-bounded iteration ("pre/") + lower_bound clamping below prefix + prev from End.
    let hp = ctx_a.kv_it_create(&state, 50, CONTRACT_A, b"pre/").unwrap();
    assert_eq!(
        ctx_a.kv_it_lower_bound(&state, hp, b"aaa").unwrap(),
        KvIteratorStatus::Ok
    );
    let r = ctx_a.kv_it_key(&state, hp, 0, &mut buf).unwrap();
    assert_eq!(&buf[..r.copied], b"pre/a");
    assert_eq!(
        ctx_a.kv_it_lower_bound(&state, hp, b"prf/").unwrap(),
        KvIteratorStatus::End
    );
    assert_eq!(ctx_a.kv_it_prev(&state, hp).unwrap(), KvIteratorStatus::Ok);
    let r = ctx_a.kv_it_key(&state, hp, 0, &mut buf).unwrap();
    assert_eq!(&buf[..r.copied], b"pre/b");
    ctx_a.kv_it_destroy(hp).unwrap();

    // All-0xFF prefix: byte_successor returns None; prev from End still finds [0xFF, 0xFF].
    assert_eq!(byte_successor(&[0xFF, 0xFF]), None);
    let hff = ctx_a.kv_it_create(&state, 50, CONTRACT_A, &[0xFF]).unwrap();
    assert_eq!(
        ctx_a
            .kv_it_lower_bound(&state, hff, &[0xFF, 0xFF, 0xFF])
            .unwrap(),
        KvIteratorStatus::End
    );
    assert_eq!(ctx_a.kv_it_prev(&state, hff).unwrap(), KvIteratorStatus::Ok);
    let r = ctx_a.kv_it_key(&state, hff, 0, &mut buf).unwrap();
    assert_eq!(&buf[..r.copied], &[0xFF, 0xFF]);
    ctx_a.kv_it_destroy(hff).unwrap();

    // Secondary index tuple ordering (sec_key, pri_key) with empty keys & embedded NUL bytes!
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (vec![], vec![0x01]),
        (vec![], vec![0xFF]),
        (vec![0x00], vec![0x00]),
        (vec![0x00], vec![0xFF]),
        (vec![0x00, 0x00], vec![0x01]),
        (vec![0x00, 0x01], vec![0x01]),
        (vec![0x01], vec![0x00]),
        (b"a".to_vec(), vec![0xFF]),
        (b"a\0".to_vec(), vec![0x00]),
        (b"a\0".to_vec(), vec![0x01]),
        (b"ab".to_vec(), vec![0x00]),
        (vec![0xFF], vec![0x00]),
    ];
    for (sk, pk) in &pairs {
        ctx_a
            .kv_idx_store(&mut state, PAYER_ALICE, 60, pk, sk)
            .unwrap();
        let enc = encode_wire_kv_index_key(CONTRACT_A, 60, sk, pk);
        assert_eq!(
            decode_wire_kv_index_key(&enc),
            Some((CONTRACT_A, 60, sk.clone(), pk.as_slice()))
        );
    }
    pairs.sort();

    let sh = ctx_a
        .kv_idx_lower_bound(&state, CONTRACT_A, 60, b"")
        .unwrap();
    assert!(sh >= 0);
    let sh = sh as u32;
    let mut sec_seen = Vec::new();
    let mut sbuf = [0u8; 64];
    let mut pbuf = [0u8; 64];
    loop {
        let sk_r = ctx_a.kv_idx_key(&state, sh, 0, &mut sbuf).unwrap();
        if sk_r.status != KvIteratorStatus::Ok {
            break;
        }
        let pk_r = ctx_a.kv_idx_primary_key(&state, sh, 0, &mut pbuf).unwrap();
        assert_eq!(pk_r.status, KvIteratorStatus::Ok);
        sec_seen.push((
            sbuf[..sk_r.actual_size as usize].to_vec(),
            pbuf[..pk_r.actual_size as usize].to_vec(),
        ));
        if ctx_a.kv_idx_next(&state, sh).unwrap() != KvIteratorStatus::Ok {
            break;
        }
    }
    assert_eq!(sec_seen, pairs);

    // Reverse secondary traversal from End.
    let mut sec_rev = Vec::new();
    while ctx_a.kv_idx_prev(&state, sh).unwrap() == KvIteratorStatus::Ok {
        let sk_r = ctx_a.kv_idx_key(&state, sh, 0, &mut sbuf).unwrap();
        let pk_r = ctx_a.kv_idx_primary_key(&state, sh, 0, &mut pbuf).unwrap();
        sec_rev.push((
            sbuf[..sk_r.actual_size as usize].to_vec(),
            pbuf[..pk_r.actual_size as usize].to_vec(),
        ));
    }
    sec_rev.reverse();
    assert_eq!(sec_rev, pairs);
    ctx_a.kv_idx_destroy(sh).unwrap();

    // (u64::MAX, u16::MAX) sentinel boundary works cleanly for prev from End.
    let mut ctx_max = KvIteratorContext::with_defaults(u64::MAX, false);
    ctx_max
        .kv_set(&mut state, 65_535, PAYER_ALICE, b"last", b"ok")
        .unwrap();
    let hmax = ctx_max.kv_it_create(&state, 65_535, u64::MAX, b"").unwrap();
    assert_eq!(
        ctx_max.kv_it_lower_bound(&state, hmax, b"zzz").unwrap(),
        KvIteratorStatus::End
    );
    assert_eq!(
        ctx_max.kv_it_prev(&state, hmax).unwrap(),
        KvIteratorStatus::Ok
    );
    let r = ctx_max.kv_it_key(&state, hmax, 0, &mut buf).unwrap();
    assert_eq!(&buf[..r.copied], b"last");
    ctx_max.kv_it_destroy(hmax).unwrap();
}

#[test]
fn iterator_invalidation_on_erase_reinsert_update_and_offset_reads() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"k1", b"value_one")
        .unwrap();
    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"k2", b"value_two")
        .unwrap();
    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"k3", b"value_three")
        .unwrap();

    let h = ctx.kv_it_create(&state, 1, CONTRACT_A, b"").unwrap();
    assert_eq!(ctx.kv_it_next(&state, h).unwrap(), KvIteratorStatus::Ok); // positioned at k2

    // Offset reads on k2's value ("value_two", 9 bytes).
    let mut sub = [0u8; 4];
    let r = ctx.kv_it_value(&state, h, 6, &mut sub).unwrap();
    assert_eq!(r.status, KvIteratorStatus::Ok);
    assert_eq!(r.actual_size, 9);
    assert_eq!(r.copied, 3);
    assert_eq!(&sub[..3], b"two");
    // offset == actual_size is valid and copies 0 bytes.
    let r_end = ctx.kv_it_value(&state, h, 9, &mut sub).unwrap();
    assert_eq!(r_end.status, KvIteratorStatus::Ok);
    assert_eq!(r_end.actual_size, 9);
    assert_eq!(r_end.copied, 0);

    // Erase k2 while iterator points at it:
    // Upstream S3 (`apply_context.cpp:1469-1477`): `kv_it_status` returns cached status (`Ok`)
    // until a data read (`kv_it_key` / `kv_it_value`) observes the erase and transitions to `Erased`.
    ctx.kv_erase(&mut state, 1, b"k2").unwrap();
    assert_eq!(ctx.kv_it_status(h).unwrap(), KvIteratorStatus::Ok);
    let rk = ctx.kv_it_key(&state, h, 0, &mut sub).unwrap();
    assert_eq!(rk.status, KvIteratorStatus::Erased);
    assert_eq!(rk.actual_size, 0);
    assert_eq!(ctx.kv_it_status(h).unwrap(), KvIteratorStatus::Erased);

    // Even if k2 is reinserted at the same key, kv_it_next advances strictly past k2 -> k3!
    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"k2", b"reborn")
        .unwrap();
    assert_eq!(ctx.kv_it_next(&state, h).unwrap(), KvIteratorStatus::Ok);
    let r3 = ctx.kv_it_key(&state, h, 0, &mut sub).unwrap();
    assert_eq!(r3.status, KvIteratorStatus::Ok);
    assert_eq!(&sub[..r3.copied], b"k3");
    ctx.kv_it_destroy(h).unwrap();

    // Secondary iterator invalidation on kv_idx_update (sort-order move) & kv_idx_lower_bound empty vs non-empty.
    assert_eq!(
        ctx.kv_idx_lower_bound(&state, CONTRACT_A, 99, b"a")
            .unwrap(),
        -1
    );
    assert_eq!(ctx.active_secondary_iterators(), 0);

    ctx.kv_idx_store(&mut state, PAYER_ALICE, 99, b"p1", b"s1")
        .unwrap();
    ctx.kv_idx_store(&mut state, PAYER_ALICE, 99, b"p2", b"s2")
        .unwrap();

    // Non-empty table lower_bound miss returns End handle (not -1), and prev reaches last row.
    let end_h = ctx
        .kv_idx_lower_bound(&state, CONTRACT_A, 99, b"zzz")
        .unwrap();
    assert!(end_h >= 0);
    assert_eq!(
        ctx.kv_idx_prev(&state, end_h as u32).unwrap(),
        KvIteratorStatus::Ok
    );
    let rlast = ctx.kv_idx_key(&state, end_h as u32, 0, &mut sub).unwrap();
    assert_eq!(&sub[..rlast.copied], b"s2");
    ctx.kv_idx_destroy(end_h as u32).unwrap();

    // Hold secondary iterator on ("s1", "p1"), then move it to ("s9", "p1") via kv_idx_update.
    let sh = ctx
        .kv_idx_find_secondary(&state, CONTRACT_A, 99, b"s1")
        .unwrap() as u32;
    ctx.kv_idx_update(&mut state, 0, 99, b"p1", b"s1", b"s9")
        .unwrap();
    let r_erased = ctx.kv_idx_key(&state, sh, 0, &mut sub).unwrap();
    assert_eq!(r_erased.status, KvIteratorStatus::Erased);
    assert_eq!(r_erased.actual_size, 0);
    // Next from old ("s1", "p1") lands on ("s2", "p2"), NOT skipping over "s2"!
    assert_eq!(ctx.kv_idx_next(&state, sh).unwrap(), KvIteratorStatus::Ok);
    let r_next = ctx.kv_idx_key(&state, sh, 0, &mut sub).unwrap();
    assert_eq!(&sub[..r_next.copied], b"s2");
    ctx.kv_idx_destroy(sh).unwrap();
}

#[test]
fn iterator_limit_1024_boundary_stale_reserved_wrong_pool_and_cross_action_isolation() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);
    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"k", b"v").unwrap();
    ctx.kv_idx_store(&mut state, PAYER_ALICE, 2, b"k", b"s")
        .unwrap();

    // Fill all 1,024 primary slots.
    let mut pri_handles = Vec::with_capacity(KV_DEFAULT_MAX_ITERATORS as usize);
    for i in 0..KV_DEFAULT_MAX_ITERATORS {
        let h = ctx.kv_it_create(&state, 1, CONTRACT_A, b"").unwrap();
        assert_eq!(h, i);
        pri_handles.push(h);
    }
    assert_eq!(ctx.active_primary_iterators(), 1024);
    assert_eq!(
        ctx.kv_it_create(&state, 1, CONTRACT_A, b""),
        Err(KvError::IteratorLimitExceeded {
            pool: "primary",
            limit: 1024
        })
    );

    // Secondary pool is independent: all 1,024 secondary slots still succeed simultaneously!
    let mut sec_handles = Vec::with_capacity(KV_DEFAULT_MAX_ITERATORS as usize);
    for i in 0..KV_DEFAULT_MAX_ITERATORS {
        let h = ctx
            .kv_idx_find_secondary(&state, CONTRACT_A, 2, b"s")
            .unwrap();
        assert_eq!(h as u32, i | KV_SECONDARY_HANDLE_TAG);
        sec_handles.push(h as u32);
    }
    assert_eq!(ctx.active_secondary_iterators(), 1024);
    assert_eq!(
        ctx.kv_idx_find_secondary(&state, CONTRACT_A, 2, b"s"),
        Err(KvError::IteratorLimitExceeded {
            pool: "secondary",
            limit: 1024
        })
    );

    // Wrong-pool handles rejected.
    assert!(matches!(
        ctx.kv_it_status(sec_handles[0]),
        Err(KvError::InvalidIterator { .. })
    ));
    assert!(matches!(
        ctx.kv_idx_next(&state, pri_handles[0]),
        Err(KvError::InvalidIterator { .. })
    ));

    // Reserved-bit-set handles rejected.
    assert!(matches!(
        ctx.kv_it_status(pri_handles[0] | 0x0000_0400),
        Err(KvError::InvalidIterator { .. })
    ));
    assert!(matches!(
        ctx.kv_it_status(pri_handles[0] | 0x8000_0000),
        Err(KvError::InvalidIterator { .. })
    ));
    assert!(matches!(
        ctx.kv_idx_destroy(sec_handles[0] | 0x0002_0000),
        Err(KvError::InvalidIterator { .. })
    ));

    // Destroy slot 42 -> stale handle fails, next allocation reuses slot 42.
    ctx.kv_it_destroy(pri_handles[42]).unwrap();
    assert!(matches!(
        ctx.kv_it_status(pri_handles[42]),
        Err(KvError::InvalidIterator { .. })
    ));
    assert!(matches!(
        ctx.kv_it_destroy(pri_handles[42]),
        Err(KvError::InvalidIterator { .. })
    ));
    let reused = ctx.kv_it_create(&state, 1, CONTRACT_A, b"").unwrap();
    assert_eq!(reused, 42);

    // Cross-action isolation: a fresh KvIteratorContext rejects handles from ctx.
    let fresh_ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);
    assert!(matches!(
        fresh_ctx.kv_it_status(pri_handles[0]),
        Err(KvError::InvalidIterator { .. })
    ));
}

#[test]
fn undo_savepoint_abort_fork_rollback_and_redb_mdbx_persistence() {
    // 1. Nested undo / savepoint rollback & fork switch on in-memory ChainState.
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    // Block 1: write primary & secondary KV rows and commit reversible block 1.
    let b1_id = Checksum256([0x11; 32]);
    let mut blk1 = state.open_block_session().unwrap();
    {
        let mut tx = blk1.begin_undo_session(UndoLevel::Transaction).unwrap();
        ctx.kv_set(&mut tx, 1, PAYER_ALICE, b"k1", b"v1_blk1")
            .unwrap();
        ctx.kv_idx_store(&mut tx, PAYER_ALICE, 2, b"k1", b"s1_blk1")
            .unwrap();
        tx.squash().unwrap();
    }
    {
        // Aborted transaction inside Block 1 must leave zero residue.
        let mut tx_abort = blk1.begin_undo_session(UndoLevel::Transaction).unwrap();
        ctx.kv_set(&mut tx_abort, 1, PAYER_ALICE, b"k1", b"aborted")
            .unwrap();
        ctx.kv_set(&mut tx_abort, 1, PAYER_ALICE, b"k_ghost", b"ghost")
            .unwrap();
        ctx.kv_idx_store(&mut tx_abort, PAYER_ALICE, 2, b"k_ghost", b"s_ghost")
            .unwrap();
        tx_abort.undo().unwrap();
    }
    blk1.commit_block(1, b1_id).unwrap();

    assert_eq!(
        state
            .get_wire_kv_row(CONTRACT_A, 1, b"k1")
            .unwrap()
            .unwrap()
            .value,
        b"v1_blk1"
    );
    assert_eq!(
        state.get_wire_kv_row(CONTRACT_A, 1, b"k_ghost").unwrap(),
        None
    );
    assert_eq!(
        state
            .get_wire_kv_index_payer(CONTRACT_A, 2, b"s1_blk1", b"k1")
            .unwrap(),
        Some(PAYER_ALICE)
    );
    assert_eq!(
        state
            .get_wire_kv_index_payer(CONTRACT_A, 2, b"s_ghost", b"k_ghost")
            .unwrap(),
        None
    );

    // Block 2: mutate k1, erase s1_blk1, insert k2 -> then pop block 2 (fork undo!).
    let b2_id = Checksum256([0x22; 32]);
    let mut blk2 = state.open_block_session().unwrap();
    ctx.kv_set(&mut blk2, 1, PAYER_BOB, b"k1", b"v1_blk2")
        .unwrap();
    ctx.kv_set(&mut blk2, 1, PAYER_BOB, b"k2", b"v2_blk2")
        .unwrap();
    ctx.kv_idx_update(&mut blk2, PAYER_BOB, 2, b"k1", b"s1_blk1", b"s1_blk2")
        .unwrap();
    blk2.commit_block(2, b2_id).unwrap();

    assert_eq!(
        state
            .get_wire_kv_row(CONTRACT_A, 1, b"k1")
            .unwrap()
            .unwrap()
            .payer,
        PAYER_BOB
    );

    // Fork rollback pops block 2 -> exact block 1 KV state restored!
    state.pop_reversible_block().unwrap();
    let restored = state
        .get_wire_kv_row(CONTRACT_A, 1, b"k1")
        .unwrap()
        .unwrap();
    assert_eq!(restored.payer, PAYER_ALICE);
    assert_eq!(restored.value, b"v1_blk1");
    assert_eq!(state.get_wire_kv_row(CONTRACT_A, 1, b"k2").unwrap(), None);
    assert_eq!(
        state
            .get_wire_kv_index_payer(CONTRACT_A, 2, b"s1_blk1", b"k1")
            .unwrap(),
        Some(PAYER_ALICE)
    );
    assert_eq!(
        state
            .get_wire_kv_index_payer(CONTRACT_A, 2, b"s1_blk2", b"k1")
            .unwrap(),
        None
    );

    // 2. Finalized persistence round-trip on RedbBackend & MdbxBackend.
    let dir = tempdir().unwrap();
    let redb_path = dir.path().join("wire_kv.redb");
    {
        let mut s = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let mut blk = s.open_block_session().unwrap();
        let mut c = KvIteratorContext::with_defaults(CONTRACT_A, false);
        c.kv_set(&mut blk, 3, PAYER_ALICE, b"persist_k", b"persist_v")
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 4, b"persist_k", b"persist_s")
            .unwrap();
        blk.commit_block(1, b1_id).unwrap();
        s.commit_irreversible(1).unwrap();
    }
    {
        let s = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let row = s
            .get_wire_kv_row(CONTRACT_A, 3, b"persist_k")
            .unwrap()
            .unwrap();
        assert_eq!(row.payer, PAYER_ALICE);
        assert_eq!(row.value, b"persist_v");
        assert_eq!(
            s.get_wire_kv_index_payer(CONTRACT_A, 4, b"persist_s", b"persist_k")
                .unwrap(),
            Some(PAYER_ALICE)
        );
        let mut rows = Vec::new();
        s.for_each_wire_kv_row(|r| {
            rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(rows.len(), 1);
        let mut idx_rows = Vec::new();
        s.for_each_wire_kv_index_row(|r| {
            idx_rows.push(r);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            idx_rows,
            vec![WireKvIndexRow {
                code: CONTRACT_A,
                table_id: 4,
                payer: PAYER_ALICE,
                sec_key: b"persist_s".to_vec(),
                pri_key: b"persist_k".to_vec(),
            }]
        );
    }

    let mdbx_dir = dir.path().join("wire_kv_mdbx");
    {
        let mut s = ChainState::open_mdbx(
            &mdbx_dir,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let mut blk = s.open_block_session().unwrap();
        let mut c = KvIteratorContext::with_defaults(CONTRACT_A, false);
        c.kv_set(&mut blk, 5, PAYER_BOB, b"mdbx_k", b"mdbx_v")
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_BOB, 6, b"mdbx_k", b"mdbx_s")
            .unwrap();
        blk.commit_block(1, b1_id).unwrap();
        s.commit_irreversible(1).unwrap();
    }
    {
        let s = ChainState::open_mdbx(
            &mdbx_dir,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let row = s
            .get_wire_kv_row(CONTRACT_A, 5, b"mdbx_k")
            .unwrap()
            .unwrap();
        assert_eq!(row.payer, PAYER_BOB);
        assert_eq!(row.value, b"mdbx_v");
        assert_eq!(
            s.get_wire_kv_index_payer(CONTRACT_A, 6, b"mdbx_s", b"mdbx_k")
                .unwrap(),
            Some(PAYER_BOB)
        );
    }

    // 3. Spring chain untouched: fresh state has zero WireKv/WireKvIndex entries.
    let spring_state = ChainState::new_in_memory(ReversibleLimits::default());
    assert_eq!(
        spring_state.slot_entry_count(StorageSlot::WireKv).unwrap(),
        0
    );
    assert_eq!(
        spring_state
            .slot_entry_count(StorageSlot::WireKvIndex)
            .unwrap(),
        0
    );
}

#[test]
fn mdbx_and_redb_ceiling_3084b_index_keys_and_merged_overlay_iteration() {
    let dir = tempdir().unwrap();
    let b1_id = Checksum256([0x33; 32]);
    let b2_id = Checksum256([0x44; 32]);

    // Worst-case Wire KV hard ceilings:
    // - 1,024-byte all-zero sec_key + 1,024-byte pri_key -> 3,084-byte escaped B+tree key!
    // - 1,024-byte primary key + 1 MiB value.
    let sec_zeros_1024 = vec![0x00u8; KV_HARD_MAX_KEY_SIZE as usize];
    let pri_1024 = vec![0xABu8; KV_HARD_MAX_KEY_SIZE as usize];
    let val_1m = vec![0x5Cu8; KV_HARD_MAX_VALUE_SIZE as usize];
    let sec_after_1024 = {
        let mut v = vec![0x00u8; KV_HARD_MAX_KEY_SIZE as usize];
        v[1023] = 0x01;
        v
    };

    // --- 1. MDBX: store & commit 3,084B escaped WireKvIndex key + 1 MiB WireKv row, reopen, iterate ---
    let mdbx_dir = dir.path().join("wire_kv_mdbx_ceilings");
    {
        let mut s = ChainState::open_mdbx_with_options(
            &mdbx_dir,
            DurabilityMode::Durable,
            MdbxOptions::for_wire_profile(),
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            s.backend().page_size().unwrap() as usize,
            WIRE_MDBX_PAGE_SIZE_BYTES
        );
        assert!(s.backend().max_key_size().unwrap() >= WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES);
        let mut blk = s.open_block_session().unwrap();
        let mut c = KvIteratorContext::new(CONTRACT_A, false, KvLimits::hard_ceilings()).unwrap();

        c.kv_set(&mut blk, 1, PAYER_ALICE, &pri_1024, &val_1m)
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 2, &pri_1024, &sec_zeros_1024)
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 2, b"p_after", &sec_after_1024)
            .unwrap();

        // Seed additional finalized rows for merged overlay+backend iteration test.
        c.kv_set(&mut blk, 10, PAYER_ALICE, b"a", b"va_fin")
            .unwrap();
        c.kv_set(&mut blk, 10, PAYER_ALICE, b"c", b"vc_fin")
            .unwrap();
        c.kv_set(&mut blk, 10, PAYER_ALICE, b"e", b"ve_fin")
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 11, b"pa", b"sa")
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 11, b"pc", b"sc")
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 11, b"pe", b"se")
            .unwrap();

        blk.commit_block(1, b1_id).unwrap();
        s.commit_irreversible(1).unwrap();
    }
    {
        let mut s = ChainState::open_mdbx_with_options(
            &mdbx_dir,
            DurabilityMode::Durable,
            MdbxOptions::for_wire_profile(),
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            s.backend().page_size().unwrap() as usize,
            WIRE_MDBX_PAGE_SIZE_BYTES
        );
        assert!(s.backend().max_key_size().unwrap() >= WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES);
        let mut c = KvIteratorContext::new(CONTRACT_A, false, KvLimits::hard_ceilings()).unwrap();

        // Verify 1,024B primary key + 1 MiB value survived MDBX round-trip.
        let mut val_out = vec![0u8; KV_HARD_MAX_VALUE_SIZE as usize];
        assert_eq!(
            c.kv_get(&s, 1, CONTRACT_A, &pri_1024, &mut val_out)
                .unwrap(),
            KV_HARD_MAX_VALUE_SIZE as i32
        );
        assert_eq!(val_out, val_1m);

        // Verify 3,084B escaped secondary index key lookup & forward/reverse iteration on MDBX.
        let sh = c
            .kv_idx_find_secondary(&s, CONTRACT_A, 2, &sec_zeros_1024)
            .unwrap();
        assert!(sh >= 0);
        let sh = sh as u32;
        let mut sk_buf = vec![0u8; 1024];
        let mut pk_buf = vec![0u8; 1024];
        let r_sk = c.kv_idx_key(&s, sh, 0, &mut sk_buf).unwrap();
        let r_pk = c.kv_idx_primary_key(&s, sh, 0, &mut pk_buf).unwrap();
        assert_eq!(r_sk.status, KvIteratorStatus::Ok);
        assert_eq!(r_sk.actual_size, 1024);
        assert_eq!(sk_buf, sec_zeros_1024);
        assert_eq!(r_pk.actual_size, 1024);
        assert_eq!(pk_buf, pri_1024);

        assert_eq!(c.kv_idx_next(&s, sh).unwrap(), KvIteratorStatus::Ok);
        let r_sk2 = c.kv_idx_key(&s, sh, 0, &mut sk_buf).unwrap();
        assert_eq!(sk_buf[..r_sk2.copied], sec_after_1024[..]);
        assert_eq!(c.kv_idx_next(&s, sh).unwrap(), KvIteratorStatus::End);
        assert_eq!(c.kv_idx_prev(&s, sh).unwrap(), KvIteratorStatus::Ok);
        assert_eq!(c.kv_idx_prev(&s, sh).unwrap(), KvIteratorStatus::Ok);
        let r_back = c.kv_idx_key(&s, sh, 0, &mut sk_buf).unwrap();
        assert_eq!(sk_buf[..r_back.copied], sec_zeros_1024[..]);
        c.kv_idx_destroy(sh).unwrap();

        // Merged overlay + finalized MDBX iteration: insert "b", update "c", erase "e", insert "d".
        let mut blk2 = s.open_block_session().unwrap();
        c.kv_set(&mut blk2, 10, PAYER_BOB, b"b", b"vb_ov").unwrap();
        c.kv_set(&mut blk2, 10, PAYER_BOB, b"c", b"vc_ov").unwrap();
        c.kv_erase(&mut blk2, 10, b"e").unwrap();
        c.kv_set(&mut blk2, 10, PAYER_BOB, b"d", b"vd_ov").unwrap();
        c.kv_idx_store(&mut blk2, PAYER_BOB, 11, b"pb", b"sb")
            .unwrap();
        c.kv_idx_remove(&mut blk2, 11, b"pe", b"se").unwrap();
        c.kv_idx_store(&mut blk2, PAYER_BOB, 11, b"pd", b"sd")
            .unwrap();
        blk2.commit_block(2, b2_id).unwrap();

        // Forward + reverse primary scan across merged overlay + MDBX.
        let hp = c.kv_it_create(&s, 10, CONTRACT_A, b"").unwrap();
        let mut fwd = Vec::new();
        let mut kb = [0u8; 16];
        let mut vb = [0u8; 16];
        while c.kv_it_status(hp).unwrap() == KvIteratorStatus::Ok {
            let rk = c.kv_it_key(&s, hp, 0, &mut kb).unwrap();
            let rv = c.kv_it_value(&s, hp, 0, &mut vb).unwrap();
            fwd.push((kb[..rk.copied].to_vec(), vb[..rv.copied].to_vec()));
            c.kv_it_next(&s, hp).unwrap();
        }
        assert_eq!(
            fwd,
            vec![
                (b"a".to_vec(), b"va_fin".to_vec()),
                (b"b".to_vec(), b"vb_ov".to_vec()),
                (b"c".to_vec(), b"vc_ov".to_vec()),
                (b"d".to_vec(), b"vd_ov".to_vec()),
            ]
        );
        let mut rev = Vec::new();
        while c.kv_it_prev(&s, hp).unwrap() == KvIteratorStatus::Ok {
            let rk = c.kv_it_key(&s, hp, 0, &mut kb).unwrap();
            rev.push(kb[..rk.copied].to_vec());
        }
        rev.reverse();
        assert_eq!(rev, vec![b"a", b"b", b"c", b"d"]);
        c.kv_it_destroy(hp).unwrap();

        // Forward + reverse secondary scan across merged overlay + MDBX.
        let hs = c.kv_idx_lower_bound(&s, CONTRACT_A, 11, b"").unwrap() as u32;
        let mut sfwd = Vec::new();
        loop {
            let rk = c.kv_idx_key(&s, hs, 0, &mut kb).unwrap();
            if rk.status != KvIteratorStatus::Ok {
                break;
            }
            sfwd.push(kb[..rk.copied].to_vec());
            if c.kv_idx_next(&s, hs).unwrap() != KvIteratorStatus::Ok {
                break;
            }
        }
        assert_eq!(sfwd, vec![b"sa", b"sb", b"sc", b"sd"]);
        let mut srev = Vec::new();
        while c.kv_idx_prev(&s, hs).unwrap() == KvIteratorStatus::Ok {
            let rk = c.kv_idx_key(&s, hs, 0, &mut kb).unwrap();
            srev.push(kb[..rk.copied].to_vec());
        }
        srev.reverse();
        assert_eq!(srev, vec![b"sa", b"sb", b"sc", b"sd"]);
        c.kv_idx_destroy(hs).unwrap();
    }

    // --- 2. Redb: verify exact same 3,084B escaped WireKvIndex key + 1 MiB WireKv row ---
    let redb_path = dir.path().join("wire_kv_redb_ceilings.redb");
    {
        let mut s = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let mut blk = s.open_block_session().unwrap();
        let mut c = KvIteratorContext::new(CONTRACT_A, false, KvLimits::hard_ceilings()).unwrap();
        c.kv_set(&mut blk, 1, PAYER_ALICE, &pri_1024, &val_1m)
            .unwrap();
        c.kv_idx_store(&mut blk, PAYER_ALICE, 2, &pri_1024, &sec_zeros_1024)
            .unwrap();
        blk.commit_block(1, b1_id).unwrap();
        s.commit_irreversible(1).unwrap();
    }
    {
        let s = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let row = s
            .get_wire_kv_row(CONTRACT_A, 1, &pri_1024)
            .unwrap()
            .unwrap();
        assert_eq!(row.value.len(), KV_HARD_MAX_VALUE_SIZE as usize);
        assert_eq!(
            s.get_wire_kv_index_payer(CONTRACT_A, 2, &sec_zeros_1024, &pri_1024)
                .unwrap(),
            Some(PAYER_ALICE)
        );
    }
}

#[test]
fn oversized_keys_on_read_erase_and_lower_bound_paths_are_bounded_and_exact() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::new(CONTRACT_A, false, KvLimits::hard_ceilings()).unwrap();

    let key_a_1024 = vec![b'a'; KV_HARD_MAX_KEY_SIZE as usize];
    ctx.kv_set(&mut state, 1, PAYER_ALICE, &key_a_1024, b"v_a")
        .unwrap();
    ctx.kv_set(&mut state, 1, PAYER_ALICE, b"b", b"v_b")
        .unwrap();
    ctx.kv_idx_store(&mut state, PAYER_ALICE, 2, b"p_a", &key_a_1024)
        .unwrap();
    ctx.kv_idx_store(&mut state, PAYER_ALICE, 2, b"p_b", b"b")
        .unwrap();

    let huge_a = vec![b'a'; 4096];
    let huge_z = vec![b'z'; 4096];
    let mut dst = [0u8; 16];

    // Exact lookups/erases on keys > 1024B short-circuit with miss / KeyNotFound.
    assert_eq!(
        ctx.kv_get(&state, 1, CONTRACT_A, &huge_a, &mut dst)
            .unwrap(),
        -1
    );
    assert_eq!(ctx.kv_contains(&state, 1, CONTRACT_A, &huge_a).unwrap(), 0);
    assert_eq!(
        ctx.kv_erase(&mut state, 1, &huge_a),
        Err(KvError::KeyNotFound { op: "kv_erase" })
    );
    assert_eq!(
        ctx.kv_idx_find_secondary(&state, CONTRACT_A, 2, &huge_a)
            .unwrap(),
        -1
    );
    assert_eq!(
        ctx.kv_idx_remove(&mut state, 2, &huge_a, b"b"),
        Err(KvError::KeyNotFound {
            op: "kv_idx_remove"
        })
    );
    assert_eq!(
        ctx.kv_idx_remove(&mut state, 2, b"p_b", &huge_a),
        Err(KvError::KeyNotFound {
            op: "kv_idx_remove"
        })
    );
    assert_eq!(
        ctx.kv_idx_update(&mut state, PAYER_ALICE, 2, b"p_b", &huge_a, b"new"),
        Err(KvError::KeyNotFound {
            op: "kv_idx_update"
        })
    );

    // Ordered lower_bound with > 1024B key skips key_a_1024 (since [a;1024] < [a;4096]) and lands on "b"!
    let hp = ctx.kv_it_create(&state, 1, CONTRACT_A, b"").unwrap();
    assert_eq!(
        ctx.kv_it_lower_bound(&state, hp, &huge_a).unwrap(),
        KvIteratorStatus::Ok
    );
    let rk = ctx.kv_it_key(&state, hp, 0, &mut dst).unwrap();
    assert_eq!(&dst[..rk.copied], b"b");
    assert_eq!(
        ctx.kv_it_lower_bound(&state, hp, &huge_z).unwrap(),
        KvIteratorStatus::End
    );
    ctx.kv_it_destroy(hp).unwrap();

    // Secondary lower_bound with > 1024B sec_key skips [a;1024] and lands on "b"; huge_z lands on End handle!
    let hs = ctx
        .kv_idx_lower_bound(&state, CONTRACT_A, 2, &huge_a)
        .unwrap();
    assert!(hs >= 0);
    let rsk = ctx.kv_idx_key(&state, hs as u32, 0, &mut dst).unwrap();
    assert_eq!(rsk.status, KvIteratorStatus::Ok);
    assert_eq!(&dst[..rsk.copied], b"b");
    ctx.kv_idx_destroy(hs as u32).unwrap();

    let hs_end = ctx
        .kv_idx_lower_bound(&state, CONTRACT_A, 2, &huge_z)
        .unwrap();
    assert!(hs_end >= 0);
    let r_end = ctx.kv_idx_key(&state, hs_end as u32, 0, &mut dst).unwrap();
    assert_eq!(r_end.status, KvIteratorStatus::End);
    ctx.kv_idx_destroy(hs_end as u32).unwrap();
}

#[test]
fn mdbx_default_preserves_os_page_size_and_wire_profile_rejects_4k_db_on_open() {
    // Default MdbxOptions keeps OS-default page_size (`None`) and no extra key-size gate
    // so Spring-family chains see zero layout change.
    let def = MdbxOptions::default();
    assert_eq!(def.page_size, None);
    assert_eq!(def.min_max_key_size_bytes, None);

    let wire = MdbxOptions::for_wire_profile();
    assert_eq!(wire.page_size, Some(WIRE_MDBX_PAGE_SIZE_BYTES));
    assert_eq!(
        wire.min_max_key_size_bytes,
        Some(WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES)
    );
    assert_eq!(WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES, 3084);

    let dir = tempdir().unwrap();
    let db_4k_dir = dir.path().join("spring_4k_db");

    // Create a 4 KiB page-size MDBX environment (standard 4 KiB OS page size).
    {
        let opts_4k = MdbxOptions {
            page_size: Some(4096),
            ..MdbxOptions::default()
        };
        let s = ChainState::open_mdbx_with_options(
            &db_4k_dir,
            DurabilityMode::Durable,
            opts_4k,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(s.backend().page_size().unwrap(), 4096);
        assert!(s.backend().max_key_size().unwrap() < WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES);
    }

    // Reopening with default Spring options succeeds cleanly.
    {
        let s = ChainState::open_mdbx(
            &db_4k_dir,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(s.backend().page_size().unwrap(), 4096);
    }

    // Reopening that 4 KiB DB with `MdbxOptions::for_wire_profile()` fails loudly at open time!
    match ChainState::open_mdbx_with_options(
        &db_4k_dir,
        DurabilityMode::Durable,
        MdbxOptions::for_wire_profile(),
        ReversibleLimits::default(),
    ) {
        Err(StateError::Backend(msg)) => {
            assert!(
                msg.contains("max_key_size") && msg.contains("3084"),
                "unexpected error message: {msg}"
            );
        }
        Err(other) => panic!("expected StateError::Backend, got {other:?}"),
        Ok(_) => panic!("expected opening 4 KiB DB with for_wire_profile() to fail"),
    }
}

#[test]
fn kv_idx_store_accepts_empty_pri_key_and_empty_sec_key_matching_upstream() {
    // Verified against Wire-Network/wire-sysio@6508c9e8 `apply_context.cpp:1858-1919` &
    // `kv_database.cpp:94-99`: `kv_idx_store` checks `!read_only`, key ceilings, and
    // `payer != 0`, and permits both 0-byte `sec_key` and 0-byte `pri_key`.
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut ctx = KvIteratorContext::with_defaults(CONTRACT_A, false);

    let d_store = ctx
        .kv_idx_store(&mut state, PAYER_ALICE, 7, b"", b"")
        .unwrap();
    assert_eq!(
        d_store.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: BILLABLE_SIZE_WIRE_KV_INDEX_OBJECT as i64,
        }]
    );

    let sh = ctx
        .kv_idx_find_secondary(&state, CONTRACT_A, 7, b"")
        .unwrap();
    assert!(sh >= 0);
    let mut buf = [0u8; 8];
    let rk = ctx.kv_idx_key(&state, sh as u32, 0, &mut buf).unwrap();
    assert_eq!(rk.status, KvIteratorStatus::Ok);
    assert_eq!(rk.actual_size, 0);
    let rpk = ctx
        .kv_idx_primary_key(&state, sh as u32, 0, &mut buf)
        .unwrap();
    assert_eq!(rpk.status, KvIteratorStatus::Ok);
    assert_eq!(rpk.actual_size, 0);
    ctx.kv_idx_destroy(sh as u32).unwrap();

    let d_rm = ctx.kv_idx_remove(&mut state, 7, b"", b"").unwrap();
    assert_eq!(
        d_rm.as_slice(),
        &[RamDelta {
            account: PAYER_ALICE,
            delta: -(BILLABLE_SIZE_WIRE_KV_INDEX_OBJECT as i64),
        }]
    );
}
