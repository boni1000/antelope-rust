//! Step 3 PR 5 state-layer tests:
//! 1. Persisted [`SlotMap`] (`slot_map:v1` inside `_antelope_identity_meta`) across `MemBackend`,
//!    `RedbBackend`, `MdbxBackend`, and `CachedFinalizedBackend` split reader/writer handles.
//! 2. Pre-PR-5 database compatibility with ZERO silent migration for Spring, and strict refusal
//!    of missing `slot_map:v1` for non-Spring profiles.
//! 3. Spring v8 snapshot export byte-identity with persisted `slot_map:v1`.
//! 4. Critical MDBX geometry invariant: changing `max_tables` on open never alters an existing
//!    MDBX environment's on-disk geometry (`lower`, `current`, `upper`, `grow`, `page_size`).
//! 5. Exhaustive raw slot byte (`0..=255`) + corrupt/truncated payload refusal on:
//!    - `reversible.rs` WAL decode (`forward_ops` + `reverse_ops` + disk-spilled WAL replay)
//!    - `snapshot_io/legacy_tables.rs` snapshot sort-key decoding (`decode_legacy_sort_tagged_key`)
//! 6. L1 hot-row cache pass-through default vs. explicit point-lookup opt-in for module tables.

use std::fs;
use std::path::Path;

use antelope_primitives::{Checksum256, PROFILE_INTERFACE_VERSION, PersistedIdentity};
use antelope_state::types::{
    AccountRow, BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, ChainConfig,
    DynamicGlobalPropertyRow, FinalityCore, FinalizerAuthority, FinalizerPolicy, GlobalPropertyRow,
    ProposerPolicy, ProtocolStateRow, QcLink, ResourceLimitsConfigRow, ResourceLimitsStateRow,
    WasmConfig,
};
use antelope_state::{
    BlockReverseOp, CACHEABLE_SLOTS, CachedFinalizedBackend, ChainState, DEFAULT_MDBX_MAX_TABLES,
    DurabilityMode, FinalizedBackend, IDENTITY_META_TABLE_NAME, IdentityAndSlotMapCheckOutcome,
    IdentityAndSlotMapOutcome, L1CacheConfig, MIN_MDBX_MAX_TABLES, MdbxBackend, MdbxOptions,
    MemBackend, ModuleTableDeclaration, NUM_STORAGE_SLOTS, OverlayEntry,
    PERSISTED_SLOT_MAP_FORMAT_VERSION, ProfileStorageOptions, RETIRED_SLOT_IDS, ResolvedSlot,
    ReversibleBlock, ReversibleLimits, ReversibleOverlay, SLOT_MAP_META_KEY, SlotMap, SlotMapError,
    SlotResolveError, SnapshotInput, StorageSlot, StorageWriteOp, decode_legacy_sort_tagged_key,
    decode_wal_frame_with_slot_map, encode_wal_frame, is_resolved_slot_cacheable,
    is_slot_cacheable,
};
use flate2::Crc;
use libmdbx::WriteFlags;
use redb::{Database as RawRedbDatabase, TableDefinition};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CHAIN_A: Checksum256 = Checksum256([0x11; 32]);
const REDB_META_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new(IDENTITY_META_TABLE_NAME);

const TEST_V0_DECLS: &[ModuleTableDeclaration] = &[
    ModuleTableDeclaration::new("test_v0_state"),
    ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
];

fn test_v0_identity(chain_id: Checksum256) -> PersistedIdentity {
    PersistedIdentity {
        profile_id: "test_v0".to_owned(),
        module_name: "antelope-profile-test-v0".to_owned(),
        module_version: "0.1.0".to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
        chain_id,
    }
}

fn test_v0_slot_map() -> SlotMap {
    SlotMap::from_declarations(TEST_V0_DECLS).expect("valid test_v0 declarations")
}

fn test_mdbx_options() -> MdbxOptions {
    MdbxOptions {
        min_size_bytes: 256 * 1024,
        max_size_bytes: 32 * 1024 * 1024,
        growth_step_bytes: 256 * 1024,
        max_readers: 64,
        ..MdbxOptions::default()
    }
}

fn sample_global_property(chain_id: Checksum256) -> GlobalPropertyRow {
    GlobalPropertyRow {
        proposed_schedule_block_num: None,
        proposed_schedule: Default::default(),
        configuration: ChainConfig::default(),
        chain_id: chain_id.0,
        wasm_configuration: WasmConfig::default(),
    }
}

fn populate_minimal_spring_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    chain_id: Checksum256,
) {
    state
        .put_global_property(&sample_global_property(chain_id))
        .unwrap();
    state
        .put_account(&AccountRow {
            name: 42,
            creation_date: 100,
            abi: vec![1, 2, 3],
        })
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
}

fn write_raw_redb_meta(path: &Path, key: &[u8], value: Option<&[u8]>) {
    let db = RawRedbDatabase::open(path).expect("open raw redb");
    let txn = db.begin_write().expect("begin write");
    {
        let mut tbl = txn.open_table(REDB_META_TABLE).expect("open meta table");
        match value {
            Some(v) => {
                tbl.insert(key, v).expect("insert meta");
            }
            None => {
                let _ = tbl.remove(key).expect("remove meta");
            }
        }
    }
    txn.commit().expect("commit meta");
}

fn write_raw_mdbx_meta(dir: &Path, key: &[u8], value: Option<&[u8]>) {
    let db = libmdbx::Database::<libmdbx::NoWriteMap>::open_with_options(
        dir,
        libmdbx::DatabaseOptions {
            max_tables: Some(64),
            ..libmdbx::DatabaseOptions::default()
        },
    )
    .expect("open raw mdbx");
    let rw = db.begin_rw_txn().expect("begin rw");
    let tbl = rw
        .create_table(Some(IDENTITY_META_TABLE_NAME), libmdbx::TableFlags::empty())
        .expect("open meta dbi");
    match value {
        Some(v) => rw
            .put(&tbl, key, v, WriteFlags::UPSERT)
            .expect("put raw meta"),
        None => {
            let _ = rw.del(&tbl, key, None).expect("del raw meta");
        }
    }
    rw.commit().expect("commit raw mdbx");
    let _ = db.sync(true);
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

fn build_minimal_v8_snapshot_bytes(chain_id: Checksum256) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut writer = antelope_snapshot::SnapshotWriter::new(&mut raw).unwrap();

    let mut block_id = [0u8; 32];
    block_id[..4].copy_from_slice(&42u32.to_be_bytes());
    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8 {
            block_id,
            header: BlockHeader {
                timestamp: 1_500_000,
                producer: 111,
                confirmed: 0,
                previous: [0x11u8; 32],
                transaction_mroot: [0x22u8; 32],
                action_mroot: [0x33u8; 32],
                schedule_version: 1,
                new_producers: None,
                header_extensions: vec![],
            },
            activated_protocol_features: Some(vec![[0xABu8; 32]]),
            core: FinalityCore {
                links: vec![QcLink {
                    source_block_num: 42,
                    target_block_num: 41,
                    is_link_strong: true,
                }],
                refs: vec![BlockRef {
                    block_id,
                    timestamp: 1_500_000,
                    finality_digest: [0x44u8; 32],
                    active_policy_generation: 1,
                    pending_policy_generation: 1,
                }],
                genesis_timestamp: 1_000_000,
            },
            active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            active_proposer_policy: Some(ProposerPolicy::default()),
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: vec![],
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: Some(FinalizerPolicy {
                generation: 1,
                threshold: 1,
                finalizers: vec![FinalizerAuthority {
                    description: "fin1".to_owned(),
                    weight: 1,
                    public_key: [0x55u8; 96],
                }],
            }),
            finalizer_policy_generation: 1,
            last_pending_finalizer_policy_digest: [0u8; 32],
            last_pending_finalizer_policy_start_timestamp: 0,
            valid: None,
        }),
    };
    writer.write_block_state(&bs, &[]).unwrap();
    writer
        .write_global_property(&sample_global_property(chain_id), &[])
        .unwrap();
    writer
        .write_protocol_state(&ProtocolStateRow::default(), &[])
        .unwrap();
    writer
        .write_dynamic_global_property(
            &DynamicGlobalPropertyRow {
                global_action_sequence: 1,
            },
            &[],
        )
        .unwrap();
    writer
        .write_resource_limits_state(&ResourceLimitsStateRow::default(), &[])
        .unwrap();
    writer
        .write_resource_limits_config(&ResourceLimitsConfigRow::default(), &[])
        .unwrap();
    writer
        .write_section_buffered(&hyperion_snapshot::SectionData::Account(vec![AccountRow {
            name: 42,
            creation_date: 100,
            abi: vec![1, 2, 3],
        }]))
        .unwrap();
    writer.finish().unwrap();
    raw
}

// ============================================================================
// 1. Persisted Slot Map across Mem / Redb / MDBX / CachedFinalizedBackend
// ============================================================================

#[test]
fn persisted_slot_map_stamps_verifies_and_refuses_mismatches_across_all_backends() {
    let spring_id = PersistedIdentity::spring(CHAIN_A);
    let spring_map = SlotMap::spring();
    let tv0_id = test_v0_identity(CHAIN_A);
    let tv0_map = test_v0_slot_map();

    let renamed_tv0_map = SlotMap::from_declarations(&[
        ModuleTableDeclaration::new("test_v0_state_renamed"),
        ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
    ])
    .unwrap();
    let policy_drift_tv0_map = SlotMap::from_declarations(&[
        ModuleTableDeclaration::new("test_v0_state").with_l1_point_lookup_cache(),
        ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
    ])
    .unwrap();
    let extra_table_tv0_map = SlotMap::from_declarations(&[
        ModuleTableDeclaration::new("test_v0_state"),
        ModuleTableDeclaration::new("test_v0_hot_lookup").with_l1_point_lookup_cache(),
        ModuleTableDeclaration::new("test_v0_extra"),
    ])
    .unwrap();

    // 1a. MemBackend + CachedFinalizedBackend split reader/writer
    {
        let cached = CachedFinalizedBackend::new_with_slot_map(
            MemBackend::new(),
            L1CacheConfig::with_capacity_bytes(256 * 1024),
            tv0_map.clone(),
        );
        let (writer, reader) = cached.into_split_handles();
        let mut state = ChainState::with_backend(writer, ReversibleLimits::default());
        assert_eq!(state.persisted_slot_map().unwrap(), None);

        assert_eq!(
            state
                .check_identity_and_slot_map_without_stamping(&tv0_id, &tv0_map)
                .unwrap(),
            IdentityAndSlotMapCheckOutcome::UnstampedEmpty
        );
        assert_eq!(state.persisted_slot_map().unwrap(), None);

        // Read-only split reader MUST fail closed on write attempts and never mutate.
        assert!(
            reader
                .write_persisted_identity_and_slot_map(&tv0_id, &tv0_map)
                .is_err()
        );
        assert_eq!(reader.read_persisted_slot_map().unwrap(), None);

        assert_eq!(
            state
                .verify_or_stamp_identity_and_activate_slot_map(&tv0_id, &tv0_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::StampedNew
        );
        assert_eq!(state.persisted_slot_map().unwrap(), Some(tv0_map.clone()));
        assert_eq!(
            reader.read_persisted_slot_map().unwrap(),
            Some(tv0_map.clone())
        );

        // Re-check succeeds identically.
        assert_eq!(
            state
                .verify_or_stamp_identity_and_slot_map(&tv0_id, &tv0_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::Matched
        );

        // Retuning a module's runtime L1 cache policy MUST still match the persisted layout!
        assert_eq!(
            state
                .check_identity_and_slot_map_without_stamping(&tv0_id, &policy_drift_tv0_map)
                .unwrap(),
            IdentityAndSlotMapCheckOutcome::Matched
        );
        assert!(
            state
                .verify_read_only_and_activate_slot_map(&tv0_id, &policy_drift_tv0_map, false)
                .is_ok()
        );
        assert!(
            state
                .slot_map()
                .resolve(64)
                .unwrap()
                .as_module()
                .unwrap()
                .l1_cache
                .caches_point_lookups()
        );

        // Any persistent layout mismatch (even with identical PersistedIdentity!) fails closed!
        for bad_map in [&spring_map, &renamed_tv0_map, &extra_table_tv0_map] {
            assert!(
                state
                    .check_identity_and_slot_map_without_stamping(&tv0_id, bad_map)
                    .is_err()
            );
            assert!(
                state
                    .verify_or_stamp_identity_and_slot_map(&tv0_id, bad_map)
                    .is_err()
            );
            assert!(
                state
                    .verify_read_only_and_activate_slot_map(&tv0_id, bad_map, true)
                    .is_err()
            );
        }
        // Persisted slot map stayed untouched.
        assert_eq!(state.persisted_slot_map().unwrap(), Some(tv0_map.clone()));
    }

    // 1b. RedbBackend (fresh stamp, RO never mutates, reopen match, mismatch refusal)
    {
        let tmp = TempDir::new().unwrap();
        let redb_path = tmp.path().join("state.redb");
        {
            let mut st = ChainState::open_redb(
                &redb_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert_eq!(
                st.verify_or_stamp_identity_and_activate_slot_map(&tv0_id, &tv0_map)
                    .unwrap(),
                IdentityAndSlotMapOutcome::StampedNew
            );
        }
        let bytes_before_ro = fs::read(&redb_path).unwrap();
        {
            let ro =
                ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default()).unwrap();
            assert_eq!(
                ro.check_identity_and_slot_map_without_stamping(&tv0_id, &tv0_map)
                    .unwrap(),
                IdentityAndSlotMapCheckOutcome::Matched
            );
            assert!(
                ro.check_identity_and_slot_map_without_stamping(&tv0_id, &renamed_tv0_map)
                    .is_err()
            );
            assert!(
                ro.backend()
                    .write_persisted_identity_and_slot_map(&spring_id, &spring_map)
                    .is_err()
            );
        }
        assert_eq!(
            fs::read(&redb_path).unwrap(),
            bytes_before_ro,
            "RO Redb open must never mutate a single byte on disk"
        );
    }

    // 1c. MdbxBackend (fresh stamp, RO never mutates, reopen match, mismatch refusal)
    {
        let tmp = TempDir::new().unwrap();
        let mdbx_dir = tmp.path().join("state-mdbx");
        let opts = test_mdbx_options()
            .with_profile_storage(&tv0_map, ProfileStorageOptions::DEFAULT)
            .unwrap();
        assert_eq!(opts.max_tables, DEFAULT_MDBX_MAX_TABLES);
        {
            let mut st = ChainState::open_mdbx_with_options(
                &mdbx_dir,
                DurabilityMode::NoMetaSync,
                opts,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert_eq!(
                st.verify_or_stamp_identity_and_activate_slot_map(&tv0_id, &tv0_map)
                    .unwrap(),
                IdentityAndSlotMapOutcome::StampedNew
            );
            assert_eq!(
                st.backend().max_tables_limit().unwrap(),
                DEFAULT_MDBX_MAX_TABLES
            );
        }
        {
            let ro = ChainState::open_mdbx_read_only_with_options(
                &mdbx_dir,
                opts,
                ReversibleLimits::default(),
            )
            .unwrap();
            assert_eq!(
                ro.check_identity_and_slot_map_without_stamping(&tv0_id, &tv0_map)
                    .unwrap(),
                IdentityAndSlotMapCheckOutcome::Matched
            );
            // Runtime L1 cache retuning still opens cleanly; layout rename fails closed.
            assert_eq!(
                ro.check_identity_and_slot_map_without_stamping(&tv0_id, &policy_drift_tv0_map)
                    .unwrap(),
                IdentityAndSlotMapCheckOutcome::Matched
            );
            assert!(
                ro.check_identity_and_slot_map_without_stamping(&tv0_id, &renamed_tv0_map)
                    .is_err()
            );
            assert!(
                ro.backend()
                    .write_persisted_identity_and_slot_map(&spring_id, &spring_map)
                    .is_err()
            );
        }
    }
}

#[test]
fn corrupt_or_inconsistent_persisted_slot_map_fails_closed_everywhere() {
    let spring_id = PersistedIdentity::spring(CHAIN_A);
    let spring_map = SlotMap::spring();
    let valid_bytes = spring_map.encode().unwrap();

    // Corrupt variants: truncated, bad magic, flipped bit, unknown version, trailing byte.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0xFF;
    let mut flipped = valid_bytes.clone();
    flipped[12] ^= 0x01;
    let mut bad_ver = valid_bytes[..valid_bytes.len() - 4].to_vec();
    bad_ver[8..10].copy_from_slice(&(PERSISTED_SLOT_MAP_FORMAT_VERSION + 1).to_le_bytes());
    let ver_crc = crc32_ieee(&bad_ver);
    bad_ver.extend_from_slice(&ver_crc.to_le_bytes());
    let mut trailing = valid_bytes[..valid_bytes.len() - 4].to_vec();
    trailing.push(0xAA);
    let tr_crc = crc32_ieee(&trailing);
    trailing.extend_from_slice(&tr_crc.to_le_bytes());

    let corrupt_payloads: [(&str, Vec<u8>); 5] = [
        ("truncated", valid_bytes[..10].to_vec()),
        ("bad_magic", bad_magic),
        ("crc_flip", flipped),
        ("future_version", bad_ver),
        ("trailing_byte", trailing),
    ];

    for (label, payload) in corrupt_payloads {
        // Mem
        let mem = MemBackend::new();
        mem.write_persisted_identity(&spring_id).unwrap();
        mem.set_raw_slot_map_bytes_for_test(Some(payload.clone()));
        let mem_st = ChainState::with_backend(mem, ReversibleLimits::default());
        assert!(
            mem_st
                .check_identity_and_slot_map_without_stamping(&spring_id, &spring_map)
                .is_err(),
            "Mem must fail closed on corrupt slot_map ({label})"
        );

        // Redb
        let tmp = TempDir::new().unwrap();
        let redb_path = tmp.path().join("corrupt.redb");
        {
            let st = ChainState::open_redb(
                &redb_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.verify_or_stamp_identity(&spring_id).unwrap();
        }
        write_raw_redb_meta(&redb_path, SLOT_MAP_META_KEY, Some(&payload));
        let ro = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default()).unwrap();
        assert!(
            ro.check_identity_and_slot_map_without_stamping(&spring_id, &spring_map)
                .is_err(),
            "Redb RO must fail closed on corrupt slot_map ({label})"
        );

        // MDBX
        let mdbx_dir = tmp.path().join("corrupt-mdbx");
        {
            let st = ChainState::open_mdbx_with_options(
                &mdbx_dir,
                DurabilityMode::NoMetaSync,
                test_mdbx_options(),
                ReversibleLimits::default(),
            )
            .unwrap();
            st.verify_or_stamp_identity(&spring_id).unwrap();
        }
        write_raw_mdbx_meta(&mdbx_dir, SLOT_MAP_META_KEY, Some(&payload));
        let ro_m = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default()).unwrap();
        assert!(
            ro_m.check_identity_and_slot_map_without_stamping(&spring_id, &spring_map)
                .is_err(),
            "MDBX RO must fail closed on corrupt slot_map ({label})"
        );
    }

    // Inconsistent metadata: `slot_map:v1` present WITHOUT `identity:v1` must fail closed.
    let orphan_tmp = TempDir::new().unwrap();
    let orphan_redb = orphan_tmp.path().join("orphan_slot_map.redb");
    {
        let _ = ChainState::open_redb(
            &orphan_redb,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
    }
    write_raw_redb_meta(
        &orphan_redb,
        SLOT_MAP_META_KEY,
        Some(&spring_map.encode().unwrap()),
    );
    let orphan_st = ChainState::open_redb(
        &orphan_redb,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    assert!(
        orphan_st
            .verify_or_stamp_identity_and_slot_map(&spring_id, &spring_map)
            .is_err()
    );
}

// ============================================================================
// 2. Pre-PR-5 Compatibility (ZERO Silent Migration!)
// ============================================================================

#[test]
fn pre_pr5_spring_db_opens_cleanly_with_zero_silent_migration_while_non_spring_refuses() {
    let spring_id = PersistedIdentity::spring(CHAIN_A);
    let spring_map = SlotMap::spring();
    let tv0_id = test_v0_identity(CHAIN_A);
    let tv0_map = test_v0_slot_map();

    // 2a. Pre-PR-5 Spring Redb DB (has `identity:v1` ONLY, NO `slot_map:v1`):
    let tmp = TempDir::new().unwrap();
    let spring_redb = tmp.path().join("pre_pr5_spring.redb");
    {
        let mut st = ChainState::open_redb(
            &spring_redb,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_spring_state(&mut st, CHAIN_A);
        // PR 1a stamp ONLY (no `slot_map:v1` written).
        st.verify_or_stamp_identity(&spring_id).unwrap();
        assert_eq!(st.persisted_slot_map().unwrap(), None);
    }
    let pre_pr5_bytes = fs::read(&spring_redb).unwrap();

    // RO open: succeeds with PrePr5SpringWithoutSlotMap, ZERO bytes modified on disk!
    {
        let ro =
            ChainState::open_redb_read_only(&spring_redb, ReversibleLimits::default()).unwrap();
        assert_eq!(
            ro.check_identity_and_slot_map_without_stamping(&spring_id, &spring_map)
                .unwrap(),
            IdentityAndSlotMapCheckOutcome::PrePr5SpringWithoutSlotMap
        );
        assert_eq!(ro.persisted_slot_map().unwrap(), None);
    }
    assert_eq!(fs::read(&spring_redb).unwrap(), pre_pr5_bytes);

    // RW open: succeeds assuming canonical Spring SlotMap in memory, ZERO silent migration!
    {
        let mut rw = ChainState::open_redb(
            &spring_redb,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::MatchedPrePr5SpringInMemory
        );
        assert_eq!(
            rw.persisted_slot_map().unwrap(),
            None,
            "pre-PR-5 Spring DB MUST NOT be silently migrated with slot_map:v1 on open"
        );
        assert!(rw.slot_map().is_canonical_spring());
    }

    // 2b. Pre-PR-5 Spring MDBX DB (has `identity:v1` ONLY, NO `slot_map:v1`):
    let spring_mdbx = tmp.path().join("pre_pr5_spring_mdbx");
    {
        let mut st = ChainState::open_mdbx_with_options(
            &spring_mdbx,
            DurabilityMode::Durable,
            MdbxOptions {
                max_tables: 64, // pre-PR-5 default!
                ..test_mdbx_options()
            },
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_spring_state(&mut st, CHAIN_A);
        st.verify_or_stamp_identity(&spring_id).unwrap();
        assert_eq!(st.persisted_slot_map().unwrap(), None);
    }
    {
        let mut rw = ChainState::open_mdbx_with_options(
            &spring_mdbx,
            DurabilityMode::NoMetaSync,
            test_mdbx_options(), // dynamic PR-5 Spring default: max_tables = 37
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::MatchedPrePr5SpringInMemory
        );
        assert_eq!(
            rw.persisted_slot_map().unwrap(),
            None,
            "pre-PR-5 Spring MDBX DB MUST NOT be silently migrated with slot_map:v1 on open"
        );
    }

    // 2c. Pre-PR-1a unstamped non-empty Spring DB: migrates PR 1a identity ONLY, ZERO silent
    //     `slot_map:v1` migration.
    let unstamped_redb = tmp.path().join("pre_pr1a_spring.redb");
    {
        let mut st = ChainState::open_redb(
            &unstamped_redb,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_spring_state(&mut st, CHAIN_A);
        assert_eq!(st.persisted_identity().unwrap(), None);
        assert_eq!(st.persisted_slot_map().unwrap(), None);
    }
    {
        let mut rw = ChainState::open_redb(
            &unstamped_redb,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::MigratedUnstampedSpringInMemorySlotMap
        );
        assert_eq!(rw.persisted_identity().unwrap(), Some(spring_id.clone()));
        assert_eq!(rw.persisted_slot_map().unwrap(), None);
    }

    // 2d. Non-Spring DB missing `slot_map:v1` MUST be REFUSED on both RO and RW opens!
    let tv0_missing_map = tmp.path().join("tv0_missing_slot_map.redb");
    {
        let st = ChainState::open_redb(
            &tv0_missing_map,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        // Stamp ONLY `identity:v1` for `test_v0`, omitting `slot_map:v1`.
        st.verify_or_stamp_identity(&tv0_id).unwrap();
    }
    {
        let ro =
            ChainState::open_redb_read_only(&tv0_missing_map, ReversibleLimits::default()).unwrap();
        let err = ro
            .check_identity_and_slot_map_without_stamping(&tv0_id, &tv0_map)
            .expect_err("non-Spring DB missing slot_map:v1 must fail closed on RO open");
        assert!(err.to_string().contains("slot_map:v1"), "{err}");
    }
    {
        let rw = ChainState::open_redb(
            &tv0_missing_map,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let err = rw
            .verify_or_stamp_identity_and_slot_map(&tv0_id, &tv0_map)
            .expect_err("non-Spring DB missing slot_map:v1 must fail closed on RW open");
        assert!(err.to_string().contains("slot_map:v1"), "{err}");
        assert_eq!(rw.persisted_slot_map().unwrap(), None);
    }
}

// ============================================================================
// 3. Spring v8 Snapshot Export Byte-Identity with Persisted SlotMap
// ============================================================================

#[test]
fn persisted_slot_map_leaves_spring_v8_snapshot_export_byte_identical() {
    let snap_bytes = build_minimal_v8_snapshot_bytes(CHAIN_A);
    let spring_id = PersistedIdentity::spring(CHAIN_A);
    let spring_map = SlotMap::spring();

    // Unstamped Mem baseline
    let mut mem_plain = ChainState::new_in_memory(ReversibleLimits::default());
    mem_plain
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut export_plain = Vec::new();
    mem_plain
        .export_to_v8_snapshot_writer(&mut export_plain)
        .unwrap();

    // Stamped Mem (identity:v1 + slot_map:v1)
    let mut mem_stamped = ChainState::new_in_memory(ReversibleLimits::default());
    mem_stamped
        .verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
        .unwrap();
    mem_stamped
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut export_mem = Vec::new();
    mem_stamped
        .export_to_v8_snapshot_writer(&mut export_mem)
        .unwrap();
    assert_eq!(export_mem, export_plain);

    // Stamped Redb + MDBX
    let tmp = TempDir::new().unwrap();
    let mut redb = ChainState::open_redb(
        tmp.path().join("snap.redb"),
        DurabilityMode::Deferred,
        ReversibleLimits::default(),
    )
    .unwrap();
    redb.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
        .unwrap();
    redb.load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut export_redb = Vec::new();
    redb.export_to_v8_snapshot_writer(&mut export_redb).unwrap();
    assert_eq!(export_redb, export_plain);

    let mut mdbx = ChainState::open_mdbx_with_options(
        tmp.path().join("snap-mdbx"),
        DurabilityMode::NoMetaSync,
        test_mdbx_options(),
        ReversibleLimits::default(),
    )
    .unwrap();
    mdbx.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
        .unwrap();
    mdbx.load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut export_mdbx = Vec::new();
    mdbx.export_to_v8_snapshot_writer(&mut export_mdbx).unwrap();
    assert_eq!(export_mdbx, export_plain);
}

// ============================================================================
// 4. CRITICAL MDBX Geometry Invariant Regression Test
// ============================================================================

#[test]
fn changing_mdbx_max_tables_never_alters_existing_environment_geometry_on_open() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("geo-test-mdbx");

    // Create DB with pre-PR-5 `max_tables = 64` and explicit geometry.
    let initial_opts = MdbxOptions {
        min_size_bytes: 512 * 1024,
        max_size_bytes: 64 * 1024 * 1024,
        growth_step_bytes: 512 * 1024,
        max_readers: 64,
        max_tables: 64,
        page_size: None,
        min_max_key_size_bytes: None,
        txn_dp_limit: None,
    };
    let (orig_geo, orig_max_key) = {
        let db =
            MdbxBackend::open_or_create_with_options(&dir, DurabilityMode::Durable, initial_opts)
                .unwrap();
        assert_eq!(db.max_tables_limit().unwrap(), 64);
        db.apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::KeyValue,
                key: b"geo_key_1".to_vec(),
                value: b"geo_val_1".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )
        .unwrap();
        (db.geometry().unwrap(), db.max_key_size().unwrap())
    };

    // Reopen RW and RO across smaller (`37` = Spring core-only), slightly larger (`39` = test_v0),
    // and much larger (`100`, `229` = max module tables) `max_tables` values.
    for new_max_tables in [MIN_MDBX_MAX_TABLES, MIN_MDBX_MAX_TABLES + 2, 64, 100, 229] {
        let reopen_opts = MdbxOptions {
            max_tables: new_max_tables,
            ..initial_opts
        };

        // Read-only reopen
        {
            let ro = MdbxBackend::open_read_only_with_options(&dir, reopen_opts).unwrap();
            assert_eq!(ro.max_tables_limit().unwrap(), new_max_tables);
            assert_eq!(
                ro.geometry().unwrap(),
                orig_geo,
                "RO reopen with max_tables={new_max_tables} must preserve exact MDBX geometry"
            );
            assert_eq!(ro.max_key_size().unwrap(), orig_max_key);
            assert_eq!(
                ro.get(StorageSlot::KeyValue, b"geo_key_1").unwrap(),
                Some(b"geo_val_1".to_vec())
            );
        }

        // Read-write reopen
        {
            let rw = MdbxBackend::open_or_create_with_options(
                &dir,
                DurabilityMode::NoMetaSync,
                reopen_opts,
            )
            .unwrap();
            assert_eq!(rw.max_tables_limit().unwrap(), new_max_tables);
            assert_eq!(
                rw.geometry().unwrap(),
                orig_geo,
                "RW reopen with max_tables={new_max_tables} must preserve exact MDBX geometry"
            );
            assert_eq!(rw.max_key_size().unwrap(), orig_max_key);
            assert_eq!(
                rw.get(StorageSlot::KeyValue, b"geo_key_1").unwrap(),
                Some(b"geo_val_1".to_vec())
            );
        }
    }

    // Also verify custom creation `page_size = 16 KiB` stays untouched when reopening with
    // changed `max_tables` AND even if a different `page_size` option is supplied on reopen.
    let dir_16k = tmp.path().join("geo-16k-mdbx");
    let opts_16k = MdbxOptions {
        min_size_bytes: 512 * 1024,
        max_size_bytes: 64 * 1024 * 1024,
        growth_step_bytes: 512 * 1024,
        max_readers: 64,
        max_tables: MIN_MDBX_MAX_TABLES + 10,
        page_size: Some(16 * 1024),
        min_max_key_size_bytes: Some(3_084),
        txn_dp_limit: None,
    };
    let geo_16k = {
        let db =
            MdbxBackend::open_or_create_with_options(&dir_16k, DurabilityMode::Durable, opts_16k)
                .unwrap();
        let g = db.geometry().unwrap();
        assert_eq!(g.page_size, 16 * 1024);
        assert!(db.max_key_size().unwrap() >= 3_084);
        g
    };
    {
        let reopened = MdbxBackend::open_or_create_with_options(
            &dir_16k,
            DurabilityMode::NoMetaSync,
            MdbxOptions {
                max_tables: MIN_MDBX_MAX_TABLES,
                page_size: Some(4 * 1024), // MUST be ignored on existing DB!
                ..opts_16k
            },
        )
        .unwrap();
        assert_eq!(reopened.geometry().unwrap(), geo_16k);
        assert_eq!(reopened.page_size().unwrap(), 16 * 1024);
    }
}

// ============================================================================
// 5. Exhaustive Raw-Byte (0..=255) & Corrupt Payload Refusal — WAL & Legacy Sort Tags
// ============================================================================

fn build_raw_wal_frame(payload: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(payload);
    let mut frame = Vec::with_capacity(9 + payload.len() + 8);
    frame.extend_from_slice(b"AWAL");
    frame.push(1);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&digest[..8]);
    frame
}

fn wal_frame_with_raw_forward_slot(kind: u8, raw_slot: u8) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&7u32.to_le_bytes()); // block_num
    payload.extend_from_slice(&[0x77u8; 32]); // block_id
    payload.extend_from_slice(&1u32.to_le_bytes()); // fwd_count = 1
    payload.push(kind);
    payload.push(raw_slot);
    payload.extend_from_slice(&3u32.to_le_bytes());
    payload.extend_from_slice(b"key");
    if kind == 1 {
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(b"val");
    }
    payload.extend_from_slice(&0u32.to_le_bytes()); // rev_count = 0
    build_raw_wal_frame(&payload)
}

fn wal_frame_with_raw_reverse_slot(raw_slot: u8) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&7u32.to_le_bytes()); // block_num
    payload.extend_from_slice(&[0x77u8; 32]); // block_id
    payload.extend_from_slice(&0u32.to_le_bytes()); // fwd_count = 0
    payload.extend_from_slice(&1u32.to_le_bytes()); // rev_count = 1
    payload.push(raw_slot);
    payload.extend_from_slice(&3u32.to_le_bytes());
    payload.extend_from_slice(b"key");
    payload.push(0); // prev_tag = None
    build_raw_wal_frame(&payload)
}

#[test]
fn wal_decode_exhaustive_raw_slot_bytes_0_to_255_and_corrupt_frames() {
    let spring_map = SlotMap::spring();
    let tv0_map = test_v0_slot_map();

    for map in [&spring_map, &tv0_map] {
        for raw in 0u8..=u8::MAX {
            for kind in [0u8, 1u8] {
                let fwd_frame = wal_frame_with_raw_forward_slot(kind, raw);
                let res = decode_wal_frame_with_slot_map(&fwd_frame, map);
                if (raw as usize) < NUM_STORAGE_SLOTS {
                    let blk = res.expect("valid core slot must decode");
                    assert_eq!(blk.block_num, 7);
                    assert_eq!(blk.forward_ops.len(), 1);
                } else {
                    let err = res.expect_err("retired/unmapped/non-core WAL slot must be refused");
                    let msg = err.to_string();
                    assert!(msg.contains("invalid WAL slot"), "{raw}: {msg}");
                    if RETIRED_SLOT_IDS.contains(&raw) {
                        assert!(msg.contains("retired"), "retired {raw}: {msg}");
                    }
                }
            }

            let rev_frame = wal_frame_with_raw_reverse_slot(raw);
            let res = decode_wal_frame_with_slot_map(&rev_frame, map);
            if (raw as usize) < NUM_STORAGE_SLOTS {
                let blk = res.expect("valid core reverse slot must decode");
                assert_eq!(blk.reverse_ops.len(), 1);
            } else {
                let err =
                    res.expect_err("retired/unmapped/non-core WAL reverse slot must be refused");
                let msg = err.to_string();
                assert!(msg.contains("invalid WAL reverse slot"), "{raw}: {msg}");
                if RETIRED_SLOT_IDS.contains(&raw) {
                    assert!(msg.contains("retired"), "retired {raw}: {msg}");
                }
            }
        }
    }

    // Corrupt & truncated WAL frames
    let valid = encode_wal_frame(&ReversibleBlock::new(
        1,
        Checksum256([0x11; 32]),
        vec![StorageWriteOp::Put {
            slot: StorageSlot::KeyValue,
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        }],
        vec![BlockReverseOp {
            slot: StorageSlot::KeyValue,
            key: b"k".to_vec(),
            prev_entry: Some(OverlayEntry {
                value: Some(b"old".to_vec()),
                modified_at_block: Some(1),
            }),
        }],
    ))
    .unwrap();
    assert!(decode_wal_frame_with_slot_map(&valid, &spring_map).is_ok());

    for cut in 0..valid.len() {
        assert!(
            decode_wal_frame_with_slot_map(&valid[..cut], &spring_map).is_err(),
            "truncated WAL frame at {cut} must fail"
        );
    }
    // Invalid magic, version, checksum, trailing byte
    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    assert!(decode_wal_frame_with_slot_map(&bad_magic, &spring_map).is_err());

    let mut bad_ver = valid.clone();
    bad_ver[4] = 99;
    assert!(decode_wal_frame_with_slot_map(&bad_ver, &spring_map).is_err());

    let mut bad_crc = valid.clone();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 0x01;
    assert!(decode_wal_frame_with_slot_map(&bad_crc, &spring_map).is_err());

    // Spilled disk WAL file tampered with retired slot 34 + recomputed checksum must fail closed!
    for tampered_slot in [34u8, 35u8, 36u8, 63u8, 64u8, 255u8] {
        let tmp = TempDir::new().unwrap();
        let limits = ReversibleLimits {
            max_resident_bytes: 0,
            max_in_memory_blocks: 1,
            wal_spill_dir: Some(tmp.path().to_path_buf()),
            shared_finality_refs: true,
        };
        let mut overlay = ReversibleOverlay::new_with_slot_map(limits, tv0_map.clone());
        overlay
            .push_block(ReversibleBlock::new(
                10,
                Checksum256([0x10; 32]),
                vec![StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: b"k1".to_vec(),
                    value: b"v1".to_vec(),
                }],
                vec![],
            ))
            .unwrap();
        overlay
            .push_block(ReversibleBlock::new(
                11,
                Checksum256([0x11; 32]),
                vec![StorageWriteOp::Put {
                    slot: StorageSlot::KeyValue,
                    key: b"k2".to_vec(),
                    value: b"v2".to_vec(),
                }],
                vec![],
            ))
            .unwrap();
        let wal_path = overlay.wal_path().expect("WAL spilled").to_path_buf();
        let mut raw_file = fs::read(&wal_path).unwrap();
        // Frame format: [4B magic][1B ver][4B plen][4B bn][32B bid][4B fwd_cnt][1B kind][1B slot]...
        let slot_offset = 9 + 4 + 32 + 4 + 1;
        assert_eq!(raw_file[slot_offset], StorageSlot::KeyValue as u8);
        raw_file[slot_offset] = tampered_slot;
        let plen = u32::from_le_bytes(raw_file[5..9].try_into().unwrap()) as usize;
        let new_digest = Sha256::digest(&raw_file[9..9 + plen]);
        raw_file[9 + plen..9 + plen + 8].copy_from_slice(&new_digest[..8]);
        fs::write(&wal_path, &raw_file).unwrap();

        let err = overlay
            .drain_finalized_up_to(10)
            .expect_err("spilled WAL with tampered slot byte must fail closed");
        assert!(
            err.to_string().contains("invalid WAL slot"),
            "{tampered_slot}: {err}"
        );
    }
}

#[test]
fn legacy_snapshot_sort_tag_exhaustive_raw_slot_bytes_0_to_255_and_empty_key() {
    let spring_map = SlotMap::spring();
    let tv0_map = test_v0_slot_map();

    for map in [&spring_map, &tv0_map] {
        // Empty / truncated sort key refused
        assert!(decode_legacy_sort_tagged_key(map, &[]).is_err());

        for raw in 0u8..=u8::MAX {
            let tagged = [raw, 0xAA, 0xBB, 0xCC];
            let res = decode_legacy_sort_tagged_key(map, &tagged);
            if (raw as usize) < NUM_STORAGE_SLOTS {
                let (slot, key) = res.expect("valid core sort tag must resolve");
                assert_eq!(slot, StorageSlot::ALL[usize::from(raw)]);
                assert_eq!(key, &[0xAA, 0xBB, 0xCC]);
            } else {
                let err = res.expect_err("retired/unmapped/non-core sort tag must fail closed");
                let msg = err.to_string();
                assert!(msg.contains("invalid sort key slot"), "{raw}: {msg}");
                if RETIRED_SLOT_IDS.contains(&raw) {
                    assert!(msg.contains("retired"), "retired {raw}: {msg}");
                }
            }
        }
    }
}

// ============================================================================
// 6. Core Array Size & L1 Pass-Through Default for Module Tables
// ============================================================================

#[test]
fn core_hot_path_size_and_l1_module_pass_through_default() {
    assert_eq!(NUM_STORAGE_SLOTS, 34);
    assert_eq!(StorageSlot::ALL.len(), 34);

    let tv0_map = test_v0_slot_map();
    let cached = CachedFinalizedBackend::new_with_slot_map(
        MemBackend::new(),
        L1CacheConfig::with_capacity_bytes(128 * 1024),
        tv0_map.clone(),
    );

    // Core slots preserve exact CACHEABLE_SLOTS allowlist.
    for slot in StorageSlot::ALL {
        let expected = CACHEABLE_SLOTS.contains(&slot);
        assert_eq!(is_slot_cacheable(slot), expected);
        assert_eq!(
            is_resolved_slot_cacheable(ResolvedSlot::Core(slot)),
            expected
        );
        assert_eq!(cached.is_raw_slot_cacheable(slot as u8), Ok(expected));
    }

    // Module table 64 (`test_v0_state`) uses default pass-through (`Bypass` -> false).
    assert_eq!(cached.is_raw_slot_cacheable(64), Ok(false));
    assert!(!is_resolved_slot_cacheable(tv0_map.resolve(64).unwrap()));

    // Module table 65 (`test_v0_hot_lookup`) explicitly opted into point-lookup L1 caching.
    assert_eq!(cached.is_raw_slot_cacheable(65), Ok(true));
    assert!(is_resolved_slot_cacheable(tv0_map.resolve(65).unwrap()));

    // Retired slots 34/35, unmapped core 36..=63, and unassigned module 66..=255 fail closed.
    for raw in 34u8..=255 {
        if raw == 64 || raw == 65 {
            continue;
        }
        let err = cached
            .is_raw_slot_cacheable(raw)
            .expect_err("unmapped/retired slot must fail closed");
        match raw {
            34 | 35 => assert_eq!(err, SlotResolveError::Retired { slot_id: raw }),
            36..=63 => assert_eq!(err, SlotResolveError::UnmappedCore { slot_id: raw }),
            66..=255 => assert_eq!(err, SlotResolveError::UnknownModule { slot_id: raw }),
            _ => unreachable!(),
        }
    }

    // Invalid storage options fail validation cleanly.
    assert!(matches!(
        ProfileStorageOptions {
            mdbx_page_size: Some(3000),
            ..ProfileStorageOptions::DEFAULT
        }
        .validate(),
        Err(SlotMapError::InvalidStorageOption { .. })
    ));
    assert!(matches!(
        ProfileStorageOptions {
            mdbx_txn_dp_limit: Some(0),
            ..ProfileStorageOptions::DEFAULT
        }
        .validate(),
        Err(SlotMapError::InvalidStorageOption { .. })
    ));
}
