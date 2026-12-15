//! Step 3 PR 1a persisted state database identity tests (`MemBackend`, `RedbBackend`,
//! `MdbxBackend`, read-only handles, `CachedFinalizedBackend` split reader handles, pre-#116
//! reserved Wire slot guard, v8 snapshot/SHiP invisibility proof, and MDBX WriteMap bulk import).

use std::path::Path;

use antelope_primitives::{
    Checksum256, PROFILE_INTERFACE_VERSION, PersistedIdentity, SPRING_MODULE_NAME,
    SPRING_MODULE_VERSION, SPRING_PROFILE_ID, SPRING_STORAGE_SCHEMA_VERSION,
};
use antelope_state::types::{
    AccountRow, BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, ChainConfig,
    DynamicGlobalPropertyRow, FinalityCore, FinalizerAuthority, FinalizerPolicy, GlobalPropertyRow,
    ProposerPolicy, ProtocolStateRow, QcLink, ResourceLimitsConfigRow, ResourceLimitsStateRow,
    WasmConfig,
};
use antelope_state::{
    CachedFinalizedBackend, ChainState, DurabilityMode, FinalizedBackend, IDENTITY_META_KEY,
    IDENTITY_META_TABLE_NAME, IdentityCheckOutcome, IdentityVerificationOutcome, L1CacheConfig,
    MdbxBackend, MdbxOptions, MemBackend, RESERVED_WIRE_KV_LIMITS_META_KEY, RedbBackend,
    ReversibleLimits, SnapshotInput, SnapshotLoadOptions, StorageSlot, StorageWriteOp,
};
use libmdbx::WriteFlags;
use redb::{Database as RawRedbDatabase, TableDefinition};
use tempfile::TempDir;

const CHAIN_A: Checksum256 = Checksum256([0x11; 32]);
const CHAIN_B: Checksum256 = Checksum256([0x22; 32]);
const REDB_IDENTITY_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new(IDENTITY_META_TABLE_NAME);

fn test_mdbx_options() -> MdbxOptions {
    MdbxOptions {
        min_size_bytes: 256 * 1024,
        max_size_bytes: 32 * 1024 * 1024,
        growth_step_bytes: 256 * 1024,
        max_readers: 64,
        max_tables: 64,
        ..MdbxOptions::default()
    }
}

fn open_test_mdbx(dir: &Path) -> ChainState<MdbxBackend> {
    ChainState::open_mdbx_with_options(
        dir,
        DurabilityMode::NoMetaSync,
        test_mdbx_options(),
        ReversibleLimits::default(),
    )
    .unwrap()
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

fn populate_minimal_finalized_spring_state<B: FinalizedBackend>(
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
                global_action_sequence: 7,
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

fn six_mismatched_variants(base: &PersistedIdentity) -> Vec<(&'static str, PersistedIdentity)> {
    let mut wrong_chain = base.clone();
    wrong_chain.chain_id = CHAIN_B;

    let mut wrong_profile = base.clone();
    wrong_profile.profile_id = "wire_sysio_v1".to_owned();

    let mut wrong_module = base.clone();
    wrong_module.module_name = "wire_sysio".to_owned();

    let mut wrong_module_ver = base.clone();
    wrong_module_ver.module_version = "2".to_owned();

    let mut wrong_iface = base.clone();
    wrong_iface.interface_version = PROFILE_INTERFACE_VERSION + 1;

    let mut wrong_schema = base.clone();
    wrong_schema.storage_schema_version = SPRING_STORAGE_SCHEMA_VERSION + 1;

    vec![
        ("chain_id", wrong_chain),
        ("profile_id", wrong_profile),
        ("module_name", wrong_module),
        ("module_version", wrong_module_ver),
        ("interface_version", wrong_iface),
        ("storage_schema_version", wrong_schema),
    ]
}

fn write_raw_redb_table(path: &Path, table_name: &str, key: &[u8], value: Option<&[u8]>) {
    let db = RawRedbDatabase::open(path).expect("open raw redb");
    let def: TableDefinition<&[u8], &[u8]> = TableDefinition::new(table_name);
    let tx = db.begin_write().expect("raw redb write tx");
    {
        let mut tbl = tx.open_table(def).expect("open raw redb table");
        if let Some(val) = value {
            tbl.insert(key, val).expect("insert raw redb row");
        }
    }
    tx.commit().expect("commit raw redb tx");
}

fn write_raw_mdbx_table(dir: &Path, table_name: &str, key: &[u8], value: Option<&[u8]>) {
    let opts = libmdbx::DatabaseOptions {
        max_tables: Some(64),
        ..Default::default()
    };
    let db: libmdbx::Database<libmdbx::NoWriteMap> =
        libmdbx::Database::open_with_options(dir, opts).expect("open raw mdbx");
    let tx = db.begin_rw_txn().expect("raw mdbx rw tx");
    let tbl = tx
        .create_table(Some(table_name), libmdbx::TableFlags::empty())
        .expect("create raw mdbx table");
    if let Some(val) = value {
        tx.put(&tbl, key, val, WriteFlags::empty())
            .expect("put raw mdbx row");
    }
    tx.commit().expect("commit raw mdbx tx");
}

type SlotDump = Vec<(StorageSlot, Vec<(Vec<u8>, Vec<u8>)>)>;

fn dump_all_storage_slots<B: FinalizedBackend>(backend: &B) -> SlotDump {
    let mut out = Vec::with_capacity(StorageSlot::ALL.len());
    for slot in StorageSlot::ALL {
        let mut rows = Vec::new();
        backend
            .for_each_in_slot(slot, &mut |k, v| {
                rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })
            .unwrap();
        out.push((slot, rows));
    }
    out
}

#[test]
fn fresh_db_stamps_and_reopens_cleanly_across_mem_redb_mdbx() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend
    let mem = ChainState::new_in_memory(ReversibleLimits::default());
    assert_eq!(mem.persisted_identity().unwrap(), None);
    assert_eq!(
        mem.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::StampedNew
    );
    assert_eq!(mem.persisted_identity().unwrap(), Some(expected.clone()));
    assert_eq!(
        mem.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::Matched
    );

    // 2. RedbBackend
    let redb_path = tmp.path().join("fresh.redb");
    {
        let st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(st.persisted_identity().unwrap(), None);
        assert_eq!(
            st.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::StampedNew
        );
    }
    {
        let reopened = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            reopened.persisted_identity().unwrap(),
            Some(expected.clone())
        );
        assert_eq!(
            reopened.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
    }

    // 3. MdbxBackend
    let mdbx_dir = tmp.path().join("fresh-mdbx");
    {
        let st = open_test_mdbx(&mdbx_dir);
        assert_eq!(st.persisted_identity().unwrap(), None);
        assert_eq!(
            st.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::StampedNew
        );
    }
    {
        let reopened = open_test_mdbx(&mdbx_dir);
        assert_eq!(
            reopened.persisted_identity().unwrap(),
            Some(expected.clone())
        );
        assert_eq!(
            reopened.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
    }
}

#[test]
fn any_field_mismatch_is_refused_and_preserves_persisted_identity() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let variants = six_mismatched_variants(&expected);
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend
    let mem = ChainState::new_in_memory(ReversibleLimits::default());
    mem.verify_or_stamp_identity(&expected).unwrap();
    for (field, wrong) in &variants {
        let err = mem
            .verify_or_stamp_identity(wrong)
            .expect_err("mismatch must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains(field),
            "MemBackend mismatch error for {field} should name field: {msg}"
        );
        assert_eq!(mem.persisted_identity().unwrap(), Some(expected.clone()));
    }

    // 2. RedbBackend
    let redb_path = tmp.path().join("mismatch.redb");
    {
        let st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        st.verify_or_stamp_identity(&expected).unwrap();
    }
    for (field, wrong) in &variants {
        let reopened = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        let err = reopened
            .verify_or_stamp_identity(wrong)
            .expect_err("mismatch must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains(field),
            "RedbBackend mismatch error for {field} should name field: {msg}"
        );
        assert_eq!(
            reopened.persisted_identity().unwrap(),
            Some(expected.clone())
        );
    }

    // 3. MdbxBackend
    let mdbx_dir = tmp.path().join("mismatch-mdbx");
    {
        let st = open_test_mdbx(&mdbx_dir);
        st.verify_or_stamp_identity(&expected).unwrap();
    }
    for (field, wrong) in &variants {
        let reopened = open_test_mdbx(&mdbx_dir);
        let err = reopened
            .verify_or_stamp_identity(wrong)
            .expect_err("mismatch must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains(field),
            "MdbxBackend mismatch error for {field} should name field: {msg}"
        );
        assert_eq!(
            reopened.persisted_identity().unwrap(),
            Some(expected.clone())
        );
    }
}

#[test]
fn corrupt_or_truncated_identity_bytes_fail_closed_redb_and_mdbx() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let valid_bytes = expected.encode().unwrap();

    let mut flipped_crc = valid_bytes.clone();
    let last = flipped_crc.len() - 1;
    flipped_crc[last] ^= 0x80;

    let mut wrong_magic = valid_bytes.clone();
    wrong_magic[0] = b'X';

    let mut wrong_version = valid_bytes.clone();
    wrong_version[8..10].copy_from_slice(&2u16.to_le_bytes());

    let mut trailing = valid_bytes.clone();
    trailing.push(0xAA);

    let truncated = valid_bytes[..valid_bytes.len() - 4].to_vec();

    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("truncated", truncated),
        ("wrong_magic", wrong_magic),
        ("wrong_version", wrong_version),
        ("flipped_crc", flipped_crc),
        ("trailing_byte", trailing),
    ];

    let tmp = TempDir::new().unwrap();
    for (label, raw) in &cases {
        // RedbBackend
        let redb_path = tmp.path().join(format!("corrupt_{label}.redb"));
        {
            let st = ChainState::open_redb(
                &redb_path,
                DurabilityMode::Durable,
                ReversibleLimits::default(),
            )
            .unwrap();
            st.verify_or_stamp_identity(&expected).unwrap();
        }
        {
            let db = RawRedbDatabase::open(&redb_path).unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut tbl = tx.open_table(REDB_IDENTITY_TABLE).unwrap();
                tbl.insert(IDENTITY_META_KEY, raw.as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }
        let ro_redb = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default())
            .expect("RO redb open");
        assert!(
            ro_redb.persisted_identity().is_err(),
            "Redb RO {label}: persisted_identity must fail closed"
        );
        assert!(
            ro_redb.check_identity_without_stamping(&expected).is_err(),
            "Redb RO {label}: check_identity_without_stamping must fail closed"
        );
        drop(ro_redb);
        let rw_redb = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert!(
            rw_redb.verify_or_stamp_identity(&expected).is_err(),
            "Redb RW {label}: verify_or_stamp_identity must fail closed"
        );

        // MdbxBackend
        let mdbx_dir = tmp.path().join(format!("corrupt_{label}_mdbx"));
        {
            let st = open_test_mdbx(&mdbx_dir);
            st.verify_or_stamp_identity(&expected).unwrap();
        }
        write_raw_mdbx_table(
            &mdbx_dir,
            IDENTITY_META_TABLE_NAME,
            IDENTITY_META_KEY,
            Some(raw),
        );
        let ro_mdbx = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default())
            .expect("RO mdbx open");
        assert!(
            ro_mdbx.persisted_identity().is_err(),
            "Mdbx RO {label}: persisted_identity must fail closed"
        );
        assert!(
            ro_mdbx.check_identity_without_stamping(&expected).is_err(),
            "Mdbx RO {label}: check_identity_without_stamping must fail closed"
        );
        drop(ro_mdbx);
        let rw_mdbx = open_test_mdbx(&mdbx_dir);
        assert!(
            rw_mdbx.verify_or_stamp_identity(&expected).is_err(),
            "Mdbx RW {label}: verify_or_stamp_identity must fail closed"
        );
    }
}

#[test]
fn unstamped_beta2_spring_db_migrates_once_and_rejects_wrong_identity_thereafter() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let wrong_chain = PersistedIdentity::spring(CHAIN_B);
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_finalized_spring_state(&mut mem, CHAIN_A);
    assert_eq!(mem.persisted_identity().unwrap(), None);
    assert_eq!(
        mem.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::MigratedUnstampedSpring
    );
    assert_eq!(mem.persisted_identity().unwrap(), Some(expected.clone()));
    assert_eq!(
        mem.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::Matched
    );
    assert!(mem.verify_or_stamp_identity(&wrong_chain).is_err());

    // 2. RedbBackend
    let redb_path = tmp.path().join("beta2.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
        assert_eq!(st.persisted_identity().unwrap(), None);
    }
    {
        let st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            st.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
    {
        let reopened = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            reopened.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
        assert!(reopened.verify_or_stamp_identity(&wrong_chain).is_err());
    }

    // 3. MdbxBackend
    let mdbx_dir = tmp.path().join("beta2-mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_dir);
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
        assert_eq!(st.persisted_identity().unwrap(), None);
    }
    {
        let st = open_test_mdbx(&mdbx_dir);
        assert_eq!(
            st.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
    {
        let reopened = open_test_mdbx(&mdbx_dir);
        assert_eq!(
            reopened.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
        assert!(reopened.verify_or_stamp_identity(&wrong_chain).is_err());
    }
}

fn run_invalid_unstamped_gp_case<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    backend_kind: &str,
    case: &str,
    expected: &PersistedIdentity,
) {
    state
        .put_account(&AccountRow {
            name: 7,
            creation_date: 1,
            abi: vec![],
        })
        .unwrap();
    match case {
        "missing_gp" => {}
        "zero_chain_id" => state
            .put_global_property(&sample_global_property(Checksum256::ZERO))
            .unwrap(),
        "wrong_chain_id" => state
            .put_global_property(&sample_global_property(CHAIN_B))
            .unwrap(),
        _ => unreachable!(),
    }
    state.flush_uncommitted_to_finalized().unwrap();

    let err = state
        .verify_or_stamp_identity(expected)
        .expect_err("invalid unstamped non-empty DB must be refused");
    if case == "wrong_chain_id" {
        assert!(
            err.to_string().contains("belongs to chain_id"),
            "{backend_kind}/{case}: expected 'belongs to chain_id', got: {err}"
        );
    }
    assert_eq!(
        state.persisted_identity().unwrap(),
        None,
        "{backend_kind}/{case}: refused DB must remain unstamped"
    );
}

#[test]
fn unstamped_non_empty_db_missing_zero_or_mismatched_global_property_refused_and_stays_unstamped() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();

    for backend_kind in ["mem", "redb", "mdbx"] {
        for case in ["missing_gp", "zero_chain_id", "wrong_chain_id"] {
            match backend_kind {
                "mem" => {
                    let mut st = ChainState::new_in_memory(ReversibleLimits::default());
                    run_invalid_unstamped_gp_case(&mut st, backend_kind, case, &expected);
                }
                "redb" => {
                    let p = tmp.path().join(format!("{backend_kind}_{case}.redb"));
                    let mut st = ChainState::open_redb(
                        &p,
                        DurabilityMode::Durable,
                        ReversibleLimits::default(),
                    )
                    .unwrap();
                    run_invalid_unstamped_gp_case(&mut st, backend_kind, case, &expected);
                }
                "mdbx" => {
                    let d = tmp.path().join(format!("{backend_kind}_{case}_mdbx"));
                    let mut st = open_test_mdbx(&d);
                    run_invalid_unstamped_gp_case(&mut st, backend_kind, case, &expected);
                }
                _ => unreachable!(),
            }
        }
    }
}

#[test]
fn unstamped_non_empty_db_refuses_non_spring_migration_and_stays_unstamped() {
    let spring = PersistedIdentity::spring(CHAIN_A);
    // Alter every non-chain_id identity field one at a time.
    let non_spring_identities: Vec<(&str, PersistedIdentity)> = six_mismatched_variants(&spring)
        .into_iter()
        .filter(|(field, _)| *field != "chain_id")
        .collect();
    assert_eq!(non_spring_identities.len(), 5);

    let tmp = TempDir::new().unwrap();

    // MemBackend
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_finalized_spring_state(&mut mem, CHAIN_A);
    for (field, id) in &non_spring_identities {
        let err = mem
            .verify_or_stamp_identity(id)
            .expect_err("non-Spring migration must be refused");
        assert!(
            err.to_string().contains("non-Spring"),
            "MemBackend/{field}: unexpected err: {err}"
        );
        assert_eq!(mem.persisted_identity().unwrap(), None);
    }

    // RedbBackend
    let redb_path = tmp.path().join("non_spring.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    let st = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    for (field, id) in &non_spring_identities {
        assert!(
            st.verify_or_stamp_identity(id).is_err(),
            "RedbBackend/{field}: non-Spring migration must fail closed"
        );
        assert_eq!(st.persisted_identity().unwrap(), None);
    }
    drop(st);

    // MdbxBackend
    let mdbx_dir = tmp.path().join("non_spring_mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_dir);
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    let st = open_test_mdbx(&mdbx_dir);
    for (field, id) in &non_spring_identities {
        assert!(
            st.verify_or_stamp_identity(id).is_err(),
            "MdbxBackend/{field}: non-Spring migration must fail closed"
        );
        assert_eq!(st.persisted_identity().unwrap(), None);
    }
}

#[test]
fn read_only_opens_verify_but_never_stamp_redb_mdbx_and_cached_reader() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let wrong_chain = PersistedIdentity::spring(CHAIN_B);
    let non_spring = PersistedIdentity {
        profile_id: "wire_sysio_v1".to_owned(),
        module_name: SPRING_MODULE_NAME.to_owned(),
        module_version: SPRING_MODULE_VERSION.to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: SPRING_STORAGE_SCHEMA_VERSION,
        chain_id: CHAIN_A,
    };
    let tmp = TempDir::new().unwrap();

    // 1. RedbBackend RO open on unstamped empty, unstamped Spring, and stamped DBs
    let redb_empty = tmp.path().join("ro_empty.redb");
    {
        let _ = RedbBackend::open_or_create(&redb_empty, DurabilityMode::Durable).unwrap();
    }
    {
        let ro = ChainState::open_redb_read_only(&redb_empty, ReversibleLimits::default()).unwrap();
        assert!(ro.backend().is_read_only());
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::UnstampedEmpty
        );
        assert!(
            ro.verify_or_stamp_identity(&expected).is_err(),
            "RO redb handle must refuse to write stamp"
        );
        assert_eq!(ro.persisted_identity().unwrap(), None);
    }

    let redb_spring = tmp.path().join("ro_spring.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_spring,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    {
        let ro =
            ChainState::open_redb_read_only(&redb_spring, ReversibleLimits::default()).unwrap();
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::UnstampedSpringMigratable
        );
        assert!(ro.check_identity_without_stamping(&wrong_chain).is_err());
        assert!(ro.check_identity_without_stamping(&non_spring).is_err());
        assert!(
            ro.verify_or_stamp_identity(&expected).is_err(),
            "RO redb handle must never stamp unstamped Spring DB"
        );
        assert_eq!(ro.persisted_identity().unwrap(), None);
    }
    // Stamp via RW handle, then verify RO sees Matched (even `verify_or_stamp_identity` does no write).
    {
        let rw = ChainState::open_redb(
            &redb_spring,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
    {
        let ro =
            ChainState::open_redb_read_only(&redb_spring, ReversibleLimits::default()).unwrap();
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::Matched
        );
        assert_eq!(
            ro.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
        assert!(ro.check_identity_without_stamping(&wrong_chain).is_err());
    }

    // 2. MdbxBackend RO open on unstamped empty, unstamped Spring, and stamped DBs
    let mdbx_empty = tmp.path().join("ro_empty_mdbx");
    {
        let _ = MdbxBackend::open_or_create_with_options(
            &mdbx_empty,
            DurabilityMode::NoMetaSync,
            test_mdbx_options(),
        )
        .unwrap();
    }
    {
        let ro = ChainState::open_mdbx_read_only(&mdbx_empty, ReversibleLimits::default()).unwrap();
        assert!(ro.backend().is_read_only());
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::UnstampedEmpty
        );
        assert!(
            ro.verify_or_stamp_identity(&expected).is_err(),
            "RO mdbx handle must refuse to write stamp"
        );
        assert_eq!(ro.persisted_identity().unwrap(), None);
    }

    let mdbx_spring = tmp.path().join("ro_spring_mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_spring);
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    {
        let ro =
            ChainState::open_mdbx_read_only(&mdbx_spring, ReversibleLimits::default()).unwrap();
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::UnstampedSpringMigratable
        );
        assert!(ro.check_identity_without_stamping(&wrong_chain).is_err());
        assert!(ro.check_identity_without_stamping(&non_spring).is_err());
        assert!(
            ro.verify_or_stamp_identity(&expected).is_err(),
            "RO mdbx handle must never stamp unstamped Spring DB"
        );
        assert_eq!(ro.persisted_identity().unwrap(), None);
    }
    {
        let rw = open_test_mdbx(&mdbx_spring);
        assert_eq!(
            rw.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
    {
        let ro =
            ChainState::open_mdbx_read_only(&mdbx_spring, ReversibleLimits::default()).unwrap();
        assert_eq!(
            ro.check_identity_without_stamping(&expected).unwrap(),
            IdentityCheckOutcome::Matched
        );
        assert_eq!(
            ro.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
        assert!(ro.check_identity_without_stamping(&wrong_chain).is_err());
    }

    // 3. CachedFinalizedBackend ReaderFinalizedHandle is strictly read-only for identity too
    let cached = CachedFinalizedBackend::new(MemBackend::new(), L1CacheConfig::default());
    let (writer, reader) = cached.into_split_handles();
    let reader_state = ChainState::with_backend(reader, ReversibleLimits::default());
    let writer_state = ChainState::with_backend(writer, ReversibleLimits::default());
    assert_eq!(
        reader_state
            .check_identity_without_stamping(&expected)
            .unwrap(),
        IdentityCheckOutcome::UnstampedEmpty
    );
    assert!(reader_state.verify_or_stamp_identity(&expected).is_err());
    assert_eq!(writer_state.persisted_identity().unwrap(), None);
    assert_eq!(
        writer_state.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::StampedNew
    );
    assert_eq!(
        reader_state
            .check_identity_without_stamping(&expected)
            .unwrap(),
        IdentityCheckOutcome::Matched
    );
}

#[test]
fn pre_pr116_wire_db_guard_refuses_non_empty_wire_kv_and_wire_kv_index_tables() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();

    // Test both reserved pre-#116 Wire tables ("wire_kv" = slot 34, "wire_kv_index" = slot 35)
    // in BOTH non-empty-Spring-GP and empty-slots-0..33 shapes across BOTH Redb and MDBX.
    for table_name in ["wire_kv", "wire_kv_index"] {
        for populate_spring_gp in [true, false] {
            // Redb
            let redb_path = tmp
                .path()
                .join(format!("wire_{table_name}_{populate_spring_gp}.redb"));
            {
                let mut st = ChainState::open_redb(
                    &redb_path,
                    DurabilityMode::Durable,
                    ReversibleLimits::default(),
                )
                .unwrap();
                if populate_spring_gp {
                    populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
                }
            }
            write_raw_redb_table(&redb_path, table_name, b"wire_key", Some(b"wire_val"));
            {
                let ro = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default())
                    .unwrap();
                let err = ro
                    .check_identity_without_stamping(&expected)
                    .expect_err("non-empty reserved Wire table must fail RO check");
                assert!(err.to_string().contains("wire_kv"), "unexpected err: {err}");
            }
            {
                let rw = ChainState::open_redb(
                    &redb_path,
                    DurabilityMode::Durable,
                    ReversibleLimits::default(),
                )
                .unwrap();
                let err = rw
                    .verify_or_stamp_identity(&expected)
                    .expect_err("non-empty reserved Wire table must refuse migration");
                assert!(err.to_string().contains("wire_kv"), "unexpected err: {err}");
                assert_eq!(
                    rw.persisted_identity().unwrap(),
                    None,
                    "refused Wire Redb DB must stay unstamped"
                );
            }

            // Mdbx
            let mdbx_dir = tmp
                .path()
                .join(format!("wire_{table_name}_{populate_spring_gp}_mdbx"));
            {
                let mut st = open_test_mdbx(&mdbx_dir);
                if populate_spring_gp {
                    populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
                }
            }
            write_raw_mdbx_table(&mdbx_dir, table_name, b"wire_key", Some(b"wire_val"));
            {
                let ro = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default())
                    .unwrap();
                let err = ro
                    .check_identity_without_stamping(&expected)
                    .expect_err("non-empty reserved Wire table must fail RO check");
                assert!(err.to_string().contains("wire_kv"), "unexpected err: {err}");
            }
            {
                let rw = open_test_mdbx(&mdbx_dir);
                let err = rw
                    .verify_or_stamp_identity(&expected)
                    .expect_err("non-empty reserved Wire table must refuse migration");
                assert!(err.to_string().contains("wire_kv"), "unexpected err: {err}");
                assert_eq!(
                    rw.persisted_identity().unwrap(),
                    None,
                    "refused Wire MDBX DB must stay unstamped"
                );
            }
        }
    }

    // Empty "wire_kv" and "wire_kv_index" tables (created by pre-#116 Spring nodes that never
    // wrote Wire rows) MUST still migrate cleanly when GlobalPropertyRow.chain_id matches.
    let redb_empty_wire = tmp.path().join("pre116_spring_empty_wire.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_empty_wire,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    write_raw_redb_table(&redb_empty_wire, "wire_kv", b"", None);
    write_raw_redb_table(&redb_empty_wire, "wire_kv_index", b"", None);
    {
        let rw = ChainState::open_redb(
            &redb_empty_wire,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }

    let mdbx_empty_wire = tmp.path().join("pre116_spring_empty_wire_mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_empty_wire);
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
    }
    write_raw_mdbx_table(&mdbx_empty_wire, "wire_kv", b"", None);
    write_raw_mdbx_table(&mdbx_empty_wire, "wire_kv_index", b"", None);
    {
        let rw = open_test_mdbx(&mdbx_empty_wire);
        assert_eq!(
            rw.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
}

#[test]
fn persisted_identity_is_invisible_to_storage_slots_v8_snapshot_and_ship_deltas() {
    let snap_bytes = build_minimal_v8_snapshot_bytes(CHAIN_A);
    let expected = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend: unstamped vs stamped
    let mut mem_unstamped = ChainState::new_in_memory(ReversibleLimits::default());
    mem_unstamped
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();

    let mut mem_stamped = ChainState::new_in_memory(ReversibleLimits::default());
    mem_stamped
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    assert_eq!(
        mem_stamped.verify_or_stamp_identity(&expected).unwrap(),
        IdentityVerificationOutcome::MigratedUnstampedSpring
    );

    // Every single StorageSlot::ALL (including SnapshotMeta!) is byte-identical.
    assert_eq!(
        dump_all_storage_slots(mem_unstamped.backend()),
        dump_all_storage_slots(mem_stamped.backend()),
        "MemBackend persisted identity must be completely outside StorageSlot::ALL"
    );

    // Spring v8 snapshot export is byte-for-byte identical.
    let mut exp_unstamped = Vec::new();
    let sum_unstamped = mem_unstamped
        .export_to_v8_snapshot_writer(&mut exp_unstamped)
        .unwrap();
    let mut exp_stamped = Vec::new();
    let sum_stamped = mem_stamped
        .export_to_v8_snapshot_writer(&mut exp_stamped)
        .unwrap();
    assert_eq!(
        sum_unstamped.uncompressed_sha256,
        sum_stamped.uncompressed_sha256
    );
    assert_eq!(exp_unstamped, exp_stamped);

    // Stamping emits ZERO SHiP table diffs.
    assert!(
        mem_stamped
            .uncommitted_table_diffs_ordered()
            .unwrap()
            .is_empty()
    );

    // 2. RedbBackend: unstamped vs stamped
    let redb_u_path = tmp.path().join("inv_u.redb");
    let redb_s_path = tmp.path().join("inv_s.redb");
    let mut redb_u = ChainState::open_redb(
        &redb_u_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    redb_u
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut redb_s = ChainState::open_redb(
        &redb_s_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    redb_s
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    redb_s.verify_or_stamp_identity(&expected).unwrap();
    assert_eq!(
        dump_all_storage_slots(redb_u.backend()),
        dump_all_storage_slots(redb_s.backend()),
        "RedbBackend persisted identity must be completely outside StorageSlot::ALL"
    );
    let mut exp_redb_u = Vec::new();
    let mut exp_redb_s = Vec::new();
    redb_u
        .export_to_v8_snapshot_writer(&mut exp_redb_u)
        .unwrap();
    redb_s
        .export_to_v8_snapshot_writer(&mut exp_redb_s)
        .unwrap();
    assert_eq!(exp_redb_u, exp_redb_s);

    // 3. MdbxBackend: unstamped vs stamped
    let mdbx_u_dir = tmp.path().join("inv_u_mdbx");
    let mdbx_s_dir = tmp.path().join("inv_s_mdbx");
    let mut mdbx_u = open_test_mdbx(&mdbx_u_dir);
    mdbx_u
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    let mut mdbx_s = open_test_mdbx(&mdbx_s_dir);
    mdbx_s
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();
    mdbx_s.verify_or_stamp_identity(&expected).unwrap();
    assert_eq!(
        dump_all_storage_slots(mdbx_u.backend()),
        dump_all_storage_slots(mdbx_s.backend()),
        "MdbxBackend persisted identity must be completely outside StorageSlot::ALL"
    );
    let mut exp_mdbx_u = Vec::new();
    let mut exp_mdbx_s = Vec::new();
    mdbx_u
        .export_to_v8_snapshot_writer(&mut exp_mdbx_u)
        .unwrap();
    mdbx_s
        .export_to_v8_snapshot_writer(&mut exp_mdbx_s)
        .unwrap();
    assert_eq!(exp_mdbx_u, exp_mdbx_s);
}

#[test]
fn mdbx_bulk_import_v8_snapshot_supports_immediate_identity_stamp_and_reopen() {
    let tmp = TempDir::new().unwrap();
    let snap_bytes = build_minimal_v8_snapshot_bytes(CHAIN_A);
    let snap_path = tmp.path().join("minimal.bin");
    std::fs::write(&snap_path, &snap_bytes).unwrap();

    let db_dir = tmp.path().join("bulk-mdbx");
    let sort_tmp = tmp.path().join("sort-tmp");
    std::fs::create_dir_all(&sort_tmp).unwrap();

    MdbxBackend::bulk_import_v8_snapshot_into_dir(
        &db_dir,
        test_mdbx_options(),
        SnapshotInput::Path(&snap_path),
        SnapshotLoadOptions {
            sort_memory_bytes: 64 * 1024,
            temp_dir: Some(sort_tmp),
        },
    )
    .unwrap();

    let expected = PersistedIdentity::spring(CHAIN_A);
    {
        let st = open_test_mdbx(&db_dir);
        assert_eq!(st.persisted_identity().unwrap(), None);
        assert_eq!(
            st.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::MigratedUnstampedSpring
        );
    }
    {
        let reopened = open_test_mdbx(&db_dir);
        assert_eq!(
            reopened.verify_or_stamp_identity(&expected).unwrap(),
            IdentityVerificationOutcome::Matched
        );
        assert!(
            reopened
                .verify_or_stamp_identity(&PersistedIdentity::spring(CHAIN_B))
                .is_err()
        );
    }
    assert_eq!(SPRING_PROFILE_ID, "spring");
}

#[test]
fn stamped_db_contradicting_global_property_chain_id_fails_closed() {
    let expected_a = PersistedIdentity::spring(CHAIN_A);
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    assert_eq!(
        mem.verify_or_stamp_identity(&expected_a).unwrap(),
        IdentityVerificationOutcome::StampedNew
    );
    populate_minimal_finalized_spring_state(&mut mem, CHAIN_B);
    let err = mem
        .check_identity_without_stamping(&expected_a)
        .expect_err("stamped DB contradicting GlobalPropertyRow.chain_id must fail closed");
    assert!(
        err.to_string().contains("contradicts") && err.to_string().contains("belongs to chain_id"),
        "unexpected MemBackend error: {err}"
    );
    assert!(mem.verify_or_stamp_identity(&expected_a).is_err());

    // 2. RedbBackend (RO + RW)
    let redb_path = tmp.path().join("contradict_gp.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        st.verify_or_stamp_identity(&expected_a).unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_B);
    }
    {
        let ro = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default()).unwrap();
        let err = ro
            .check_identity_without_stamping(&expected_a)
            .expect_err("Redb RO must refuse stamped DB contradicting GlobalPropertyRow.chain_id");
        assert!(err.to_string().contains("contradicts"), "unexpected: {err}");
    }
    {
        let rw = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert!(rw.verify_or_stamp_identity(&expected_a).is_err());
    }

    // 3. MdbxBackend (RO + RW)
    let mdbx_dir = tmp.path().join("contradict_gp_mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_dir);
        st.verify_or_stamp_identity(&expected_a).unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_B);
    }
    {
        let ro = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default()).unwrap();
        let err = ro
            .check_identity_without_stamping(&expected_a)
            .expect_err("Mdbx RO must refuse stamped DB contradicting GlobalPropertyRow.chain_id");
        assert!(err.to_string().contains("contradicts"), "unexpected: {err}");
    }
    {
        let rw = open_test_mdbx(&mdbx_dir);
        assert!(rw.verify_or_stamp_identity(&expected_a).is_err());
    }
}

#[test]
fn pre_pr116_wire_kv_limits_meta_key_refuses_migration_even_with_empty_wire_tables() {
    let expected = PersistedIdentity::spring(CHAIN_A);
    let wire_meta_op = StorageWriteOp::Put {
        slot: StorageSlot::SnapshotMeta,
        key: RESERVED_WIRE_KV_LIMITS_META_KEY.to_vec(),
        value: vec![0u8; 12],
    };
    let tmp = TempDir::new().unwrap();

    // 1. MemBackend
    let mut mem = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_finalized_spring_state(&mut mem, CHAIN_A);
    mem.backend()
        .apply_batch(std::slice::from_ref(&wire_meta_op), None)
        .unwrap();
    let err = mem
        .verify_or_stamp_identity(&expected)
        .expect_err("wire_kv_limits:v1 marker must refuse Spring migration on MemBackend");
    assert!(
        err.to_string().contains("wire_kv_limits:v1"),
        "unexpected err: {err}"
    );
    assert_eq!(mem.persisted_identity().unwrap(), None);

    // 2. RedbBackend (empty wire_kv/wire_kv_index tables + wire_kv_limits:v1 meta key)
    let redb_path = tmp.path().join("wire_meta_only.redb");
    {
        let mut st = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
        st.backend()
            .apply_batch(
                std::slice::from_ref(&wire_meta_op),
                Some(DurabilityMode::Durable),
            )
            .unwrap();
    }
    write_raw_redb_table(&redb_path, "wire_kv", b"", None);
    write_raw_redb_table(&redb_path, "wire_kv_index", b"", None);
    {
        let ro = ChainState::open_redb_read_only(&redb_path, ReversibleLimits::default()).unwrap();
        let err = ro
            .check_identity_without_stamping(&expected)
            .expect_err("RO Redb must refuse wire_kv_limits:v1 marker");
        assert!(err.to_string().contains("wire_kv_limits:v1"), "err: {err}");
    }
    {
        let rw = ChainState::open_redb(
            &redb_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert!(rw.verify_or_stamp_identity(&expected).is_err());
        assert_eq!(rw.persisted_identity().unwrap(), None);
    }

    // 3. MdbxBackend (empty wire_kv/wire_kv_index tables + wire_kv_limits:v1 meta key)
    let mdbx_dir = tmp.path().join("wire_meta_only_mdbx");
    {
        let mut st = open_test_mdbx(&mdbx_dir);
        populate_minimal_finalized_spring_state(&mut st, CHAIN_A);
        st.backend()
            .apply_batch(
                std::slice::from_ref(&wire_meta_op),
                Some(DurabilityMode::Durable),
            )
            .unwrap();
    }
    write_raw_mdbx_table(&mdbx_dir, "wire_kv", b"", None);
    write_raw_mdbx_table(&mdbx_dir, "wire_kv_index", b"", None);
    {
        let ro = ChainState::open_mdbx_read_only(&mdbx_dir, ReversibleLimits::default()).unwrap();
        let err = ro
            .check_identity_without_stamping(&expected)
            .expect_err("RO MDBX must refuse wire_kv_limits:v1 marker");
        assert!(err.to_string().contains("wire_kv_limits:v1"), "err: {err}");
    }
    {
        let rw = open_test_mdbx(&mdbx_dir);
        assert!(rw.verify_or_stamp_identity(&expected).is_err());
        assert_eq!(rw.persisted_identity().unwrap(), None);
    }
}
