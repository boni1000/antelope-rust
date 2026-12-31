//! Step 3 PR 6 — Snapshot Section and Meta-Key Registry integration tests.
//!
//! Verifies all 7 mandatory invariants:
//! 1. Byte-identical Spring v8 exports (stock and with `test_v0` compiled in) and fixed startup
//!    section order with many-to-many section-to-table mappings.
//! 2. Profile-scoped module sections: read/written only when active; a snapshot carrying a
//!    registered module's section imported under any other profile (including `spring`) is
//!    refused fail-closed (never preserved in `unk:`), while genuinely unknown sections and
//!    singleton trailing extensions preserve identically.
//! 3. Core section and core table protection fail closed at startup (exact core names,
//!    normalized trim/case collisions, core/retired/metadata table targets, undeclared tables,
//!    and cross-profile section collisions).
//! 4. Strict module meta-key isolation (`module/<profile_id>/` prefixed automatically by core,
//!    validated relative suffixes, all core meta keys unreachable).
//! 5. Bounded input (section payload cap, row cap, sort memory budget) and atomic rollback /
//!    crash-safety discipline (`snap_loading:v1` sentinel + `SnapshotImportMarker`) on failing
//!    module readers.
//! 6. Identity & `SlotMap` stamping discipline: snapshot import stamps `PersistedIdentity` and
//!    `SlotMap` only into a brand-new empty DB (exact PR 5 rule — zero silent migration on
//!    pre-PR-5 Spring DBs; refuses wrong-profile and unstamped non-empty DBs).
//! 7. End-to-end exercise via `test_v0` across `MemBackend`, `RedbBackend`, and `MdbxBackend`
//!    (including MDBX exclusive `bulk_import_v8_snapshot_into_dir_with_registry`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use antelope_chain::{CustomFeaturePolicy, FeatureRegistryError, ProtocolFeatureRegistryBuilder};
use antelope_node::snapshot_import_marker::{
    SnapshotImportMarker, ensure_no_incomplete_snapshot_load, ensure_no_interrupted_snapshot_import,
};
use antelope_node::{
    CORE_IDENTITY_META_KEYS, CORE_SNAPSHOT_META_KEY_PREFIXES, CORE_SNAPSHOT_META_KEYS,
    MODULE_META_KEY_PREFIX, ModuleSectionOutput, ModuleSnapshotError, ModuleSnapshotSection,
    ModuleSnapshotSectionInput, ModuleSnapshotTableReader, ModuleSnapshotTableWriter,
    ModuleTableDeclaration, ProfileModule, ProfileModuleDescriptor, ProfileRegistry,
    ProfileRegistryError, ProfileSnapshotSchema, ProfileStorageOptions, ProfileStorageSchema,
    ProfileValidationError, SPRING_CORE_SECTIONS, SnapshotRegistryError, SnapshotSectionRegistry,
    reject_unclaimed_extension_keys,
};
use antelope_primitives::{
    ChainSpec, Checksum256, Name, PROFILE_INTERFACE_VERSION, PersistedIdentity, ProtocolProfile,
};
use antelope_state::types::{
    BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, ChainConfig, DynamicGlobalPropertyRow,
    FinalityCore, FinalizerAuthority, FinalizerPolicy, GlobalPropertyRow, ProposerPolicy,
    ProtocolStateRow, QcLink, ResourceLimitsConfigRow, ResourceLimitsStateRow, WasmConfig,
};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, MAX_MODULE_SECTION_PAYLOAD_BYTES,
    META_CHECKPOINT_KEY, META_SNAPSHOT_LOADING_KEY, MdbxBackend, MdbxOptions,
    RESERVED_WIRE_SLOT_TABLE_NAMES, RedbBackend, ReversibleLimits, SNAPSHOT_HEADER_SECTION,
    SlotMap, SnapshotInput, SnapshotLoadOptions, StorageSlot,
};

use antelope_profile_test_v0::slot_map::{
    TEST_V0_HOT_LOOKUP_SLOT_ID, TEST_V0_HOT_LOOKUP_TABLE_NAME, TEST_V0_STATE_SLOT_ID,
    TEST_V0_STATE_TABLE_NAME,
};
use antelope_profile_test_v0::snapshot::{
    TEST_V0_META_KEY_COUNTER, TEST_V0_META_KEY_SNAPSHOT_TAG, TEST_V0_SNAPSHOT_SECTION_NAME,
};
use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_PROFILE_ID};

const TEST_CHAIN_ID_BYTES: [u8; 32] = [0xCC; 32];

fn test_chain_id() -> Checksum256 {
    Checksum256::from_bytes(TEST_CHAIN_ID_BYTES)
}

fn populate_minimal_core_singletons<B: FinalizedBackend>(state: &mut ChainState<B>) {
    let mut block_id = [0u8; 32];
    block_id[..4].copy_from_slice(&5_752_577u32.to_be_bytes());

    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8 {
            block_id,
            header: BlockHeader {
                timestamp: 1_500_000,
                producer: Name::encode_unchecked("eosio"),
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
                    source_block_num: 5_752_577,
                    target_block_num: 5_752_576,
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
    state.put_block_state(&bs).expect("put block_state");
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig::default(),
            chain_id: TEST_CHAIN_ID_BYTES,
            wasm_configuration: WasmConfig::default(),
        })
        .expect("put global_property");
    state
        .put_protocol_state(&ProtocolStateRow::default())
        .expect("put protocol_state");
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 123,
        })
        .expect("put dynamic_global_property");
    state
        .put_resource_limits_state(&ResourceLimitsStateRow::default())
        .expect("put resource_limits_state");
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow::default())
        .expect("put resource_limits_config");
}

/// Parses an uncompressed v8 snapshot into `(section_name, declared_rows, payload_bytes)` in exact
/// wire order.
fn parse_v8_sections(bytes: &[u8]) -> Vec<(String, u64, Vec<u8>)> {
    assert!(bytes.len() >= 16, "snapshot too short");
    let mut pos = 8usize; // magic (4) + container version (4)
    let mut out = Vec::new();
    while pos + 8 <= bytes.len() {
        let size = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
        pos += 8;
        if size == u64::MAX {
            break;
        }
        let sec_end = pos + usize::try_from(size).unwrap();
        let rows = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let nul = bytes[pos..sec_end]
            .iter()
            .position(|&b| b == 0)
            .expect("section name NUL");
        let name = std::str::from_utf8(&bytes[pos..pos + nul])
            .expect("UTF-8 section name")
            .to_owned();
        pos += nul + 1;
        let payload = bytes[pos..sec_end].to_vec();
        pos = sec_end;
        out.push((name, rows, payload));
    }
    out
}

/// Appends one framed section right before the trailing `u64::MAX` terminator of a raw `.bin`
/// snapshot.
fn append_raw_section(snap: &[u8], name: &str, rows: u64, payload: &[u8]) -> Vec<u8> {
    assert!(snap.len() >= 8);
    assert_eq!(
        &snap[snap.len() - 8..],
        &u64::MAX.to_le_bytes(),
        "snapshot missing EOF terminator"
    );
    let mut out = Vec::with_capacity(snap.len() + 17 + name.len() + payload.len());
    out.extend_from_slice(&snap[..snap.len() - 8]);
    let section_size = 8u64 + name.len() as u64 + 1 + payload.len() as u64;
    out.extend_from_slice(&section_size.to_le_bytes());
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(payload);
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out
}

/// Appends trailing extension bytes onto a singleton section in a raw `.bin` snapshot.
fn append_singleton_trailing(snap: &[u8], target_section: &str, extra: &[u8]) -> Vec<u8> {
    let sections = parse_v8_sections(snap);
    let mut out = snap[..8].to_vec();
    let mut matched = false;
    for (name, rows, mut payload) in sections {
        if name == target_section {
            payload.extend_from_slice(extra);
            matched = true;
        }
        let size = 8u64 + name.len() as u64 + 1 + payload.len() as u64;
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&rows.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(&payload);
    }
    assert!(matched, "target section '{target_section}' not found");
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out
}

struct CustomSnapshotModule {
    desc: ProfileModuleDescriptor,
    storage: ProfileStorageSchema,
    snapshot: ProfileSnapshotSchema,
}

impl ProfileModule for CustomSnapshotModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.desc
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        self.storage
    }

    fn snapshot_schema(&self) -> ProfileSnapshotSchema {
        self.snapshot
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.desc.profile_id, spec, &[])
    }

    fn register_protocol_features(
        &self,
        _registry: &mut ProtocolFeatureRegistryBuilder,
    ) -> Result<(), FeatureRegistryError> {
        Ok(())
    }

    fn custom_feature_policy(&self) -> CustomFeaturePolicy {
        CustomFeaturePolicy::InheritDeclared
    }

    fn ship_tables(&self) -> antelope_node::ProfileShipTables {
        antelope_node::ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        antelope_node::ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }
}

fn noop_read(
    _input: &mut ModuleSnapshotSectionInput<'_>,
    _writer: &mut ModuleSnapshotTableWriter<'_>,
) -> Result<(), ModuleSnapshotError> {
    Ok(())
}

fn noop_write(
    _reader: &ModuleSnapshotTableReader<'_>,
    _out: &mut ModuleSectionOutput,
) -> Result<(), ModuleSnapshotError> {
    Ok(())
}

fn make_test_v0_populated_snapshot() -> (
    ProfileRegistry<'static>,
    antelope_node::ResolvedProfile,
    PersistedIdentity,
    Arc<SnapshotSectionRegistry>,
    Vec<u8>,
) {
    let profile_registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");
    let mut spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml"),
    )
    .expect("load spec");
    spec.extensions.profile = ProtocolProfile::parse(TEST_V0_PROFILE_ID).unwrap();
    let resolved = profile_registry
        .resolve_spec(&spec)
        .expect("resolve test_v0");
    let identity = resolved.persisted_identity(test_chain_id());
    let snap_reg = profile_registry
        .snapshot_registry(resolved)
        .expect("test_v0 snapshot registry");

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .verify_or_stamp_identity_and_activate_slot_map(&identity, &resolved.slot_map())
        .expect("stamp test_v0");
    state
        .activate_snapshot_registry(Arc::clone(&snap_reg))
        .expect("activate test_v0 snapshot registry");
    populate_minimal_core_singletons(&mut state);

    state
        .put_module_table_row(TEST_V0_STATE_TABLE_NAME, b"alpha", b"val-alpha".to_vec())
        .expect("put state row 1");
    state
        .put_module_table_row(TEST_V0_STATE_TABLE_NAME, b"beta", b"val-beta-123".to_vec())
        .expect("put state row 2");
    state
        .put_module_table_row(
            TEST_V0_HOT_LOOKUP_TABLE_NAME,
            b"hot-1",
            b"lookup-payload".to_vec(),
        )
        .expect("put hot row");

    let tag_key = snap_reg
        .module_meta_key(TEST_V0_META_KEY_SNAPSHOT_TAG)
        .expect("tag meta key");
    let ctr_key = snap_reg
        .module_meta_key(TEST_V0_META_KEY_COUNTER)
        .expect("counter meta key");
    state
        .module_meta_put(&tag_key, b"tag-v0-roundtrip".to_vec())
        .expect("put tag meta");
    state
        .module_meta_put(&ctr_key, 42u64.to_le_bytes().to_vec())
        .expect("put counter meta");

    let mut bytes = Vec::new();
    state
        .export_to_v8_snapshot_writer(&mut bytes)
        .expect("export test_v0 snapshot");

    (profile_registry, resolved, identity, snap_reg, bytes)
}

#[test]
fn test_v0_roundtrip_export_import_and_fixed_section_order() {
    let (_reg, resolved, identity, snap_reg, stream_bytes) = make_test_v0_populated_snapshot();
    let sections = parse_v8_sections(&stream_bytes);
    let names: Vec<&str> = sections.iter().map(|(n, _, _)| n.as_str()).collect();

    // Fixed startup export order: header + 24 exported Spring core sections + test_v0 section.
    let expected_order = snap_reg.export_section_order();
    assert_eq!(names, expected_order);
    assert_eq!(names[0], SNAPSHOT_HEADER_SECTION);
    assert_eq!(
        names.len(),
        1 + SPRING_CORE_SECTIONS.iter().filter(|d| d.exported).count() + 1
    );
    assert_eq!(*names.last().unwrap(), TEST_V0_SNAPSHOT_SECTION_NAME);

    // Confirm seekable `.bin` and `.bin.gz` exports are byte-identical to streaming export.
    let tmp = tempfile::tempdir().expect("tempdir");
    let bin_path = tmp.path().join("test_v0.bin");
    let gz_path = tmp.path().join("test_v0.bin.gz");

    // Round-trip into MemBackend, RedbBackend, and MdbxBackend (both direct and WriteMap bulk).
    let mut mem_reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    let mem_sum = mem_reloaded
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&stream_bytes),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect("load test_v0 snapshot into MemBackend");
    assert_eq!(mem_sum.module_sections_loaded, 1);
    assert_eq!(mem_sum.unknown_sections_preserved, 0);
    assert_eq!(
        mem_reloaded.persisted_identity().unwrap().as_ref(),
        Some(&identity)
    );
    assert_eq!(
        mem_reloaded.persisted_slot_map().unwrap().as_ref(),
        Some(&resolved.slot_map())
    );
    assert_eq!(
        mem_reloaded
            .get_module_table_row(TEST_V0_STATE_TABLE_NAME, b"alpha")
            .unwrap()
            .as_deref(),
        Some(b"val-alpha".as_slice())
    );
    assert_eq!(
        mem_reloaded
            .get_module_table_row(TEST_V0_STATE_TABLE_NAME, b"beta")
            .unwrap()
            .as_deref(),
        Some(b"val-beta-123".as_slice())
    );
    assert_eq!(
        mem_reloaded
            .get_module_table_row(TEST_V0_HOT_LOOKUP_TABLE_NAME, b"hot-1")
            .unwrap()
            .as_deref(),
        Some(b"lookup-payload".as_slice())
    );
    let tag_key = snap_reg
        .module_meta_key(TEST_V0_META_KEY_SNAPSHOT_TAG)
        .unwrap();
    let ctr_key = snap_reg.module_meta_key(TEST_V0_META_KEY_COUNTER).unwrap();
    assert_eq!(
        mem_reloaded.module_meta_get(&tag_key).unwrap().as_deref(),
        Some(b"tag-v0-roundtrip".as_slice())
    );
    assert_eq!(
        mem_reloaded.module_meta_get(&ctr_key).unwrap().as_deref(),
        Some(42u64.to_le_bytes().as_slice())
    );

    let bin_sum = mem_reloaded
        .export_to_v8_snapshot_file(&bin_path)
        .expect("seekable .bin export");
    let gz_sum = mem_reloaded
        .export_to_v8_snapshot_file(&gz_path)
        .expect("gzip export");
    let bin_bytes = std::fs::read(&bin_path).expect("read .bin");
    assert_eq!(bin_bytes, stream_bytes, "seekable vs streaming mismatch");
    assert_eq!(
        bin_sum.uncompressed_sha256, gz_sum.uncompressed_sha256,
        "seekable vs gzip sha256 mismatch"
    );

    // RedbBackend round-trip + persisted stamp check.
    let redb_path = tmp.path().join("test_v0.redb");
    let mut redb_state = ChainState::open_redb(
        &redb_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .expect("open redb");
    redb_state
        .load_snapshot_for_profile(
            SnapshotInput::Path(&gz_path),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect("load test_v0 gz into redb");
    let mut redb_reexport = Vec::new();
    redb_state
        .export_to_v8_snapshot_writer(&mut redb_reexport)
        .expect("export from redb");
    assert_eq!(redb_reexport, stream_bytes);

    // MdbxBackend round-trip + persisted stamp check + WriteMap bulk import check.
    let mdbx_dir = tmp.path().join("test_v0_mdbx");
    let mdbx_opts = resolved
        .apply_to_mdbx_options(MdbxOptions::default())
        .expect("mdbx opts");
    let mut mdbx_state = ChainState::open_mdbx_with_options(
        &mdbx_dir,
        DurabilityMode::Durable,
        mdbx_opts,
        ReversibleLimits::default(),
    )
    .expect("open mdbx");
    mdbx_state
        .load_snapshot_for_profile(
            SnapshotInput::Path(&bin_path),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect("load test_v0 bin into mdbx");
    let mut mdbx_reexport = Vec::new();
    mdbx_state
        .export_to_v8_snapshot_writer(&mut mdbx_reexport)
        .expect("export from mdbx");
    assert_eq!(mdbx_reexport, stream_bytes);
    drop(mdbx_state);

    let bulk_dir = tmp.path().join("test_v0_mdbx_bulk");
    // Stamp fresh empty MDBX directory first (matching `node_runtime.rs` & `replay.rs`).
    {
        let fresh = ChainState::open_mdbx_with_options(
            &bulk_dir,
            DurabilityMode::Durable,
            mdbx_opts,
            ReversibleLimits::default(),
        )
        .expect("init fresh bulk mdbx");
        fresh
            .verify_or_stamp_identity_and_slot_map(&identity, &resolved.slot_map())
            .expect("stamp fresh bulk mdbx");
    }
    let bulk_sum = MdbxBackend::bulk_import_v8_snapshot_into_dir_with_registry(
        &bulk_dir,
        mdbx_opts,
        SnapshotInput::Path(&bin_path),
        SnapshotLoadOptions::default(),
        Arc::clone(&snap_reg),
    )
    .expect("bulk import test_v0 into mdbx");
    assert_eq!(bulk_sum.module_sections_loaded, 1);
    let mut bulk_reopen = ChainState::open_mdbx_with_options(
        &bulk_dir,
        DurabilityMode::Durable,
        mdbx_opts,
        ReversibleLimits::default(),
    )
    .expect("reopen bulk mdbx");
    bulk_reopen
        .verify_or_stamp_identity_and_activate_slot_map(&identity, &resolved.slot_map())
        .expect("verify identity and activate slot map");
    bulk_reopen
        .activate_snapshot_registry(Arc::clone(&snap_reg))
        .expect("activate snapshot registry");
    let mut bulk_reexport = Vec::new();
    bulk_reopen
        .export_to_v8_snapshot_writer(&mut bulk_reexport)
        .expect("export bulk mdbx");
    assert_eq!(bulk_reexport, stream_bytes);
}

#[test]
fn spring_v8_export_is_byte_identical_stock_and_with_test_v0_compiled_in() {
    let stock_reg = ProfileRegistry::builtin_spring_only();
    let dual_reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");

    let spring_stock = stock_reg
        .snapshot_registry(stock_reg.builtin_spring())
        .expect("stock spring snapshot registry");
    let spring_dual = dual_reg
        .snapshot_registry(dual_reg.builtin_spring())
        .expect("dual spring snapshot registry");

    let mut state_stock = ChainState::new_in_memory(ReversibleLimits::default());
    state_stock
        .activate_snapshot_registry(Arc::clone(&spring_stock))
        .unwrap();
    populate_minimal_core_singletons(&mut state_stock);

    let mut state_dual = ChainState::new_in_memory(ReversibleLimits::default());
    state_dual
        .activate_snapshot_registry(Arc::clone(&spring_dual))
        .unwrap();
    populate_minimal_core_singletons(&mut state_dual);

    let mut bytes_stock = Vec::new();
    let sum_stock = state_stock
        .export_to_v8_snapshot_writer(&mut bytes_stock)
        .expect("export stock spring");

    let mut bytes_dual = Vec::new();
    let sum_dual = state_dual
        .export_to_v8_snapshot_writer(&mut bytes_dual)
        .expect("export dual spring");

    assert_eq!(bytes_stock, bytes_dual);
    assert_eq!(sum_stock, sum_dual);

    let tmp = tempfile::tempdir().expect("tempdir");
    let p_stock = tmp.path().join("spring_stock.bin");
    let p_dual = tmp.path().join("spring_dual.bin");
    let file_stock = state_stock.export_to_v8_snapshot_file(&p_stock).unwrap();
    let file_dual = state_dual.export_to_v8_snapshot_file(&p_dual).unwrap();
    assert_eq!(std::fs::read(&p_stock).unwrap(), bytes_stock);
    assert_eq!(std::fs::read(&p_dual).unwrap(), bytes_dual);
    assert_eq!(
        file_stock.uncompressed_sha256,
        file_dual.uncompressed_sha256
    );

    let sections = parse_v8_sections(&bytes_dual);
    assert!(
        !sections
            .iter()
            .any(|(n, _, _)| n == TEST_V0_SNAPSHOT_SECTION_NAME),
        "Spring export must never contain test_v0's module section"
    );
}

#[test]
fn cross_profile_module_section_refused_while_genuinely_unknown_sections_preserve() {
    let (dual_reg, _test_v0_handle, test_v0_id, test_v0_snap_reg, test_v0_bytes) =
        make_test_v0_populated_snapshot();

    let spring_handle = dual_reg.builtin_spring();
    let spring_id = spring_handle.persisted_identity(test_chain_id());
    let spring_snap_reg = dual_reg
        .snapshot_registry(spring_handle)
        .expect("spring snapshot registry");
    assert_eq!(
        spring_snap_reg.foreign_section_owner(TEST_V0_SNAPSHOT_SECTION_NAME),
        Some(TEST_V0_PROFILE_ID)
    );

    // 1. Importing `test_v0` snapshot under `spring` MUST fail closed (NOT preserve in `unk:`).
    let mut spring_state = ChainState::new_in_memory(ReversibleLimits::default());
    let err = spring_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&test_v0_bytes),
            SnapshotLoadOptions::default(),
            &spring_id,
            Arc::clone(&spring_snap_reg),
        )
        .expect_err("Spring must refuse test_v0's registered module section");
    let msg = err.to_string();
    assert!(
        msg.contains(TEST_V0_SNAPSHOT_SECTION_NAME) && msg.contains(TEST_V0_PROFILE_ID),
        "unexpected refusal message: {msg}"
    );
    // Sentinel must stay set, DB must NOT be stamped, and `unk:` must NOT hold test_v0's section!
    assert!(spring_state.has_incomplete_snapshot_load().unwrap());
    assert!(spring_state.persisted_identity().unwrap().is_none());
    let mut saw_unk = false;
    spring_state
        .for_each_merged_in_slot(StorageSlot::SnapshotMeta, |k, _| {
            if k.starts_with(b"unk:") {
                saw_unk = true;
            }
            Ok(())
        })
        .unwrap();
    assert!(
        !saw_unk,
        "foreign module section must NEVER be preserved under unk:"
    );

    // 2. MDBX exclusive WriteMap bulk import under Spring MUST also refuse test_v0's section.
    let tmp = tempfile::tempdir().expect("tempdir");
    let bulk_err = MdbxBackend::bulk_import_v8_snapshot_into_dir_with_registry(
        tmp.path().join("spring_refuse_bulk"),
        MdbxOptions::default(),
        SnapshotInput::Bytes(&test_v0_bytes),
        SnapshotLoadOptions::default(),
        Arc::clone(&spring_snap_reg),
    )
    .expect_err("MDBX bulk import under Spring must refuse test_v0 section");
    assert!(
        bulk_err.to_string().contains(TEST_V0_SNAPSHOT_SECTION_NAME),
        "unexpected bulk refusal: {bulk_err}"
    );

    // 3. A third profile compiled alongside `test_v0` MUST ALSO refuse `test_v0`'s section.
    static OTHER_TABLES: &[ModuleTableDeclaration] =
        &[ModuleTableDeclaration::new("other_state_tbl")];
    static OTHER_SECTIONS: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "other_profile::custom_object",
        tables: &["other_state_tbl"],
        read: noop_read,
        write: noop_write,
    }];
    let other_mod = CustomSnapshotModule {
        desc: ProfileModuleDescriptor {
            profile_id: "other_profile",
            module_name: "other-profile-test",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        },
        storage: ProfileStorageSchema {
            tables: OTHER_TABLES,
            options: ProfileStorageOptions::DEFAULT,
        },
        snapshot: ProfileSnapshotSchema {
            sections: OTHER_SECTIONS,
            meta_keys: &[],
        },
    };
    let multi_reg = ProfileRegistry::new(&[&TEST_V0_MODULE, &other_mod]).expect("multi registry");
    let mut other_spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml"),
    )
    .unwrap();
    other_spec.extensions.profile = ProtocolProfile::parse("other_profile").unwrap();
    let other_resolved = multi_reg.resolve_spec(&other_spec).unwrap();
    let other_snap_reg = multi_reg.snapshot_registry(other_resolved).unwrap();
    let other_id = other_resolved.persisted_identity(test_chain_id());

    let mut other_state = ChainState::new_in_memory(ReversibleLimits::default());
    let other_err = other_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&test_v0_bytes),
            SnapshotLoadOptions::default(),
            &other_id,
            Arc::clone(&other_snap_reg),
        )
        .expect_err("other_profile must refuse test_v0 section");
    assert!(
        other_err
            .to_string()
            .contains(TEST_V0_SNAPSHOT_SECTION_NAME)
    );

    // 4. Genuinely unknown sections + singleton trailing bytes STILL preserve identically under
    //    BOTH `spring` (with `test_v0` compiled in) AND `test_v0`!
    let mut base_spring_state = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_core_singletons(&mut base_spring_state);
    let mut base_spring_bytes = Vec::new();
    base_spring_state
        .export_to_v8_snapshot_writer(&mut base_spring_bytes)
        .unwrap();

    let unknown_sec_name = "genuinely_unknown::ext_object";
    let unknown_payload = b"verbatim-unknown-bytes-0123456789";
    let trail_bytes = b"\xDE\xAD\xBE\xEF";
    let with_unknown = append_raw_section(
        &append_singleton_trailing(
            &base_spring_bytes,
            "eosio::chain::global_property_object",
            trail_bytes,
        ),
        unknown_sec_name,
        3,
        unknown_payload,
    );

    let mut spring_preserved = ChainState::new_in_memory(ReversibleLimits::default());
    let sum = spring_preserved
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&with_unknown),
            SnapshotLoadOptions::default(),
            &spring_id,
            Arc::clone(&spring_snap_reg),
        )
        .expect("Spring must preserve genuinely unknown sections");
    assert_eq!(sum.unknown_sections_preserved, 1);
    assert_eq!(sum.trailing_extensions_preserved, 1);
    let mut spring_reexport = Vec::new();
    spring_preserved
        .export_to_v8_snapshot_writer(&mut spring_reexport)
        .unwrap();
    assert_eq!(
        spring_reexport, with_unknown,
        "genuinely unknown section and trailing bytes must round-trip byte-identically under Spring"
    );

    // Same unknown section + trailing bytes on a `test_v0` snapshot round-trip under `test_v0`.
    let test_v0_with_unknown = append_raw_section(
        &append_singleton_trailing(
            &test_v0_bytes,
            "eosio::chain::global_property_object",
            trail_bytes,
        ),
        unknown_sec_name,
        3,
        unknown_payload,
    );
    let mut tv0_preserved = ChainState::new_in_memory(ReversibleLimits::default());
    let tv0_sum = tv0_preserved
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&test_v0_with_unknown),
            SnapshotLoadOptions::default(),
            &test_v0_id,
            Arc::clone(&test_v0_snap_reg),
        )
        .expect("test_v0 must preserve genuinely unknown sections alongside its own");
    assert_eq!(tv0_sum.module_sections_loaded, 1);
    assert_eq!(tv0_sum.unknown_sections_preserved, 1);
    assert_eq!(tv0_sum.trailing_extensions_preserved, 1);
    let mut tv0_reexport = Vec::new();
    tv0_preserved
        .export_to_v8_snapshot_writer(&mut tv0_reexport)
        .unwrap();
    assert_eq!(tv0_reexport, test_v0_with_unknown);
}

#[test]
fn core_section_and_core_table_protection_fails_closed_at_startup() {
    static MOD_TABLES: &[ModuleTableDeclaration] = &[
        ModuleTableDeclaration::new("probe_tbl_a"),
        ModuleTableDeclaration::new("probe_tbl_b"),
    ];
    let storage = ProfileStorageSchema {
        tables: MOD_TABLES,
        options: ProfileStorageOptions::DEFAULT,
    };
    let desc = |profile_id: &'static str| ProfileModuleDescriptor {
        profile_id,
        module_name: "probe-module",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
    };

    // 1. Exact and normalized (trim/case) core section collisions must fail closed.
    let core_collision_names: &[&'static str] = &[
        "eosio::chain::chain_snapshot_header",
        "eosio::chain::block_state",
        "eosio::chain::account_object",
        "contract_tables",
        "EOSIO::Chain::Account_Object",
        "  eosio::chain::block_state\t",
        " CONTRACT_TABLES ",
        "  EOSIO::CHAIN::PERMISSION_OBJECT  ",
    ];
    for &bad_name in core_collision_names {
        let sections: &'static [ModuleSnapshotSection] =
            Box::leak(Box::new([ModuleSnapshotSection {
                name: bad_name,
                tables: &["probe_tbl_a"],
                read: noop_read,
                write: noop_write,
            }]));
        let m = CustomSnapshotModule {
            desc: desc("probe_core_col"),
            storage,
            snapshot: ProfileSnapshotSchema {
                sections,
                meta_keys: &[],
            },
        };
        let err = ProfileRegistry::new(&[&m])
            .expect_err(&format!("core collision '{bad_name}' must fail closed"));
        assert!(
            matches!(
                err,
                ProfileRegistryError::InvalidSnapshotSchema { ref source, .. }
                    if matches!(**source, SnapshotRegistryError::CoreSectionCollision { .. })
            ),
            "expected CoreSectionCollision for '{bad_name}', got: {err:?}"
        );
    }

    // 2. Claiming ANY core / retired / identity storage table as a target must fail closed.
    let core_table_targets: &[&'static str] = &[
        "account",
        "block_state",
        "snapshot_meta",
        "key_value",
        "permission",
        RESERVED_WIRE_SLOT_TABLE_NAMES[0],
        RESERVED_WIRE_SLOT_TABLE_NAMES[1],
        "_antelope_identity_meta",
        " Account ",
        "SNAPSHOT_META",
    ];
    for &bad_table in core_table_targets {
        let tables: &'static [&'static str] = Box::leak(Box::new([bad_table]));
        let sections: &'static [ModuleSnapshotSection] =
            Box::leak(Box::new([ModuleSnapshotSection {
                name: "probe::custom_sec",
                tables,
                read: noop_read,
                write: noop_write,
            }]));
        let m = CustomSnapshotModule {
            desc: desc("probe_core_tbl"),
            storage,
            snapshot: ProfileSnapshotSchema {
                sections,
                meta_keys: &[],
            },
        };
        let err = ProfileRegistry::new(&[&m])
            .expect_err(&format!("core table target '{bad_table}' must fail closed"));
        assert!(
            matches!(
                err,
                ProfileRegistryError::InvalidSnapshotSchema { ref source, .. }
                    if matches!(**source, SnapshotRegistryError::CoreTableTarget { .. })
            ),
            "expected CoreTableTarget for '{bad_table}', got: {err:?}"
        );
    }

    // 3. Undeclared module table, empty table list, duplicate table, duplicate section, and
    //    cross-profile section collision all fail closed.
    static UNDECLARED_SEC: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "probe::undeclared_tbl_sec",
        tables: &["does_not_exist"],
        read: noop_read,
        write: noop_write,
    }];
    let m_undecl = CustomSnapshotModule {
        desc: desc("probe_undecl"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: UNDECLARED_SEC,
            meta_keys: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&m_undecl]),
        Err(ProfileRegistryError::InvalidSnapshotSchema { source, .. })
            if matches!(*source, SnapshotRegistryError::UnknownTargetTable { .. })
    ));

    static EMPTY_TBL_SEC: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "probe::empty_tbl_sec",
        tables: &[],
        read: noop_read,
        write: noop_write,
    }];
    let m_empty = CustomSnapshotModule {
        desc: desc("probe_empty"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: EMPTY_TBL_SEC,
            meta_keys: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&m_empty]),
        Err(ProfileRegistryError::InvalidSnapshotSchema { source, .. })
            if matches!(*source, SnapshotRegistryError::NoTargetTables { .. })
    ));

    static DUP_TBL_SEC: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "probe::dup_tbl_sec",
        tables: &["probe_tbl_a", "probe_tbl_a"],
        read: noop_read,
        write: noop_write,
    }];
    let m_dup_tbl = CustomSnapshotModule {
        desc: desc("probe_dup_tbl"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: DUP_TBL_SEC,
            meta_keys: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&m_dup_tbl]),
        Err(ProfileRegistryError::InvalidSnapshotSchema { source, .. })
            if matches!(*source, SnapshotRegistryError::DuplicateTargetTable { .. })
    ));

    static DUP_SEC: &[ModuleSnapshotSection] = &[
        ModuleSnapshotSection {
            name: "probe::same_sec",
            tables: &["probe_tbl_a"],
            read: noop_read,
            write: noop_write,
        },
        ModuleSnapshotSection {
            name: "PROBE::SAME_SEC",
            tables: &["probe_tbl_b"],
            read: noop_read,
            write: noop_write,
        },
    ];
    let m_dup_sec = CustomSnapshotModule {
        desc: desc("probe_dup_sec"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: DUP_SEC,
            meta_keys: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&m_dup_sec]),
        Err(ProfileRegistryError::InvalidSnapshotSchema { source, .. })
            if matches!(*source, SnapshotRegistryError::DuplicateSection { .. })
    ));

    // Cross-profile section collision (trying to hijack `test_v0`'s section name in another module).
    static HIJACK_TV0_SEC: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: TEST_V0_SNAPSHOT_SECTION_NAME,
        tables: &["probe_tbl_a"],
        read: noop_read,
        write: noop_write,
    }];
    let m_hijack = CustomSnapshotModule {
        desc: desc("probe_hijack"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: HIJACK_TV0_SEC,
            meta_keys: &[],
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&TEST_V0_MODULE, &m_hijack]),
        Err(ProfileRegistryError::InvalidSnapshotSchema { source, .. })
            if matches!(*source, SnapshotRegistryError::CrossProfileSectionCollision { .. })
    ));

    // 4. Many-to-many module sections (2 sections sharing 1 table + 1 section targeting 2 tables)
    //    register cleanly in deterministic startup order!
    static M2M_SECS: &[ModuleSnapshotSection] = &[
        ModuleSnapshotSection {
            name: "probe::sec_one",
            tables: &["probe_tbl_a", "probe_tbl_b"],
            read: noop_read,
            write: noop_write,
        },
        ModuleSnapshotSection {
            name: "probe::sec_two",
            tables: &["probe_tbl_b"],
            read: noop_read,
            write: noop_write,
        },
    ];
    let m_m2m = CustomSnapshotModule {
        desc: desc("probe_m2m"),
        storage,
        snapshot: ProfileSnapshotSchema {
            sections: M2M_SECS,
            meta_keys: &["m2m_tag"],
        },
    };
    let m2m_reg = ProfileRegistry::new(&[&m_m2m]).expect("many-to-many schema must register");
    let mut spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml"),
    )
    .unwrap();
    spec.extensions.profile = ProtocolProfile::parse("probe_m2m").unwrap();
    let m2m_resolved = m2m_reg.resolve_spec(&spec).unwrap();
    let m2m_snap = m2m_reg.snapshot_registry(m2m_resolved).unwrap();
    let mod_names: Vec<&str> = m2m_snap.module_section_names().collect();
    assert_eq!(mod_names, vec!["probe::sec_one", "probe::sec_two"]);
}

#[test]
fn module_meta_key_strict_prefix_isolation_and_core_unreachability() {
    let (_reg, _resolved, identity, snap_reg, _) = make_test_v0_populated_snapshot();

    // 1. Core automatically adds `module/<profile_id>/`.
    let tag_key = snap_reg
        .module_meta_key(TEST_V0_META_KEY_SNAPSHOT_TAG)
        .expect("valid declared suffix");
    assert_eq!(
        tag_key.as_bytes(),
        format!("{MODULE_META_KEY_PREFIX}{TEST_V0_PROFILE_ID}/{TEST_V0_META_KEY_SNAPSHOT_TAG}")
            .as_bytes()
    );

    // 2. Path traversal, empty, NUL, control, slash, uppercase, and undeclared suffixes fail closed.
    let bad_suffixes = [
        "",
        "../ckpt:v1",
        "../../identity:v1",
        "../spring/ckpt:v1",
        "a..b",
        "a/b",
        "a\\b",
        "module/test_v0/snapshot_tag:v1",
        "a\0b",
        "a\nb",
        "a\x1fb",
        "a b",
        "Tag",
        ".hidden",
        "-dash",
        ":colon",
        "undeclared_valid_key",
        "ckpt:v1",
        "snap_loading:v1",
        "spring_first_permission:v1",
        "identity:v1",
        "slot_map:v1",
    ];
    for bad in bad_suffixes {
        assert!(
            snap_reg.module_meta_key(bad).is_err(),
            "suffix '{bad:?}' must fail closed"
        );
    }

    // 3. Even if a module explicitly declares core-looking suffix names like `ckpt:v1`,
    //    `snap_loading:v1`, `identity:v1`, or `slot_map:v1`, core prepends `module/<profile_id>/`
    //    so EVERY core meta key remains 100% unreachable and untouched!
    static CORE_NAMED_SUFFIXES: &[&str] = &[
        "ckpt:v1",
        "ckpt:v2",
        "snap_loading:v1",
        "spring_first_permission:v1",
        "identity:v1",
        "slot_map:v1",
        "trail:foo",
        "unk:0000",
        "mtbl:64:k",
    ];
    let core_named_mod = CustomSnapshotModule {
        desc: ProfileModuleDescriptor {
            profile_id: "meta_probe",
            module_name: "meta-probe",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        },
        storage: ProfileStorageSchema::SPRING,
        snapshot: ProfileSnapshotSchema {
            sections: &[],
            meta_keys: CORE_NAMED_SUFFIXES,
        },
    };
    let probe_reg = ProfileRegistry::new(&[&core_named_mod]).expect("register meta_probe");
    let mut probe_spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml"),
    )
    .unwrap();
    probe_spec.extensions.profile = ProtocolProfile::parse("meta_probe").unwrap();
    let probe_resolved = probe_reg.resolve_spec(&probe_spec).unwrap();
    let probe_id = probe_resolved.persisted_identity(test_chain_id());
    let probe_snap_reg = probe_reg.snapshot_registry(probe_resolved).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .verify_or_stamp_identity_and_activate_slot_map(&probe_id, &probe_resolved.slot_map())
        .unwrap();
    state
        .activate_snapshot_registry(Arc::clone(&probe_snap_reg))
        .unwrap();
    state
        .put_slot(
            StorageSlot::SnapshotMeta,
            META_CHECKPOINT_KEY.to_vec(),
            b"core-ckpt-sentinel".to_vec(),
        )
        .unwrap();

    for &suffix in CORE_NAMED_SUFFIXES {
        let mk = probe_snap_reg.module_meta_key(suffix).unwrap();
        assert!(mk.as_bytes().starts_with(b"module/meta_probe/"));
        for core_key in CORE_SNAPSHOT_META_KEYS
            .iter()
            .chain(CORE_IDENTITY_META_KEYS)
        {
            assert_ne!(mk.as_bytes(), *core_key);
        }
        for core_prefix in CORE_SNAPSHOT_META_KEY_PREFIXES {
            assert!(!mk.as_bytes().starts_with(core_prefix));
        }
        state
            .module_meta_put(&mk, b"module-owned-value".to_vec())
            .unwrap();
    }

    // Core checkpoint, loading sentinel, persisted identity, and slot map are 100% untouched!
    assert_eq!(
        state
            .get_slot(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)
            .unwrap()
            .as_deref(),
        Some(b"core-ckpt-sentinel".as_slice())
    );
    assert!(!state.has_incomplete_snapshot_load().unwrap());
    assert_eq!(
        state.persisted_identity().unwrap().as_ref(),
        Some(&probe_id)
    );
    assert_eq!(
        state.persisted_slot_map().unwrap().as_ref(),
        Some(&probe_resolved.slot_map())
    );

    // 4. Cross-profile `ModuleMetaKey` is refused by `ChainState`!
    let mut tv0_state = ChainState::new_in_memory(ReversibleLimits::default());
    tv0_state
        .verify_or_stamp_identity_and_activate_slot_map(&identity, snap_reg.slot_map())
        .unwrap();
    tv0_state
        .activate_snapshot_registry(Arc::clone(&snap_reg))
        .unwrap();
    let foreign_key = probe_snap_reg.module_meta_key("ckpt:v1").unwrap();
    assert!(tv0_state.module_meta_get(&foreign_key).is_err());
    assert!(
        tv0_state
            .module_meta_put(&foreign_key, b"x".to_vec())
            .is_err()
    );
    assert!(tv0_state.module_meta_delete(&foreign_key).is_err());

    // 5. Module table row API refuses core tables (`0..=63`), retired tables, and undeclared names.
    for forbidden_table in [
        "account",
        "snapshot_meta",
        "block_state",
        RESERVED_WIRE_SLOT_TABLE_NAMES[0],
        "nope",
    ] {
        assert!(
            tv0_state
                .put_module_table_row(forbidden_table, b"k", b"v".to_vec())
                .is_err()
        );
        assert!(
            tv0_state
                .get_module_table_row(forbidden_table, b"k")
                .is_err()
        );
        assert!(
            tv0_state
                .delete_module_table_row(forbidden_table, b"k")
                .is_err()
        );
        assert!(
            tv0_state
                .for_each_module_table_row(forbidden_table, |_, _| Ok(()))
                .is_err()
        );
    }
    assert_eq!(
        snap_reg
            .slot_map()
            .resolve_by_name(TEST_V0_STATE_TABLE_NAME)
            .unwrap()
            .slot_id(),
        TEST_V0_STATE_SLOT_ID
    );
    assert_eq!(
        snap_reg
            .slot_map()
            .resolve_by_name(TEST_V0_HOT_LOOKUP_TABLE_NAME)
            .unwrap()
            .slot_id(),
        TEST_V0_HOT_LOOKUP_SLOT_ID
    );
}

#[test]
fn bounded_input_and_atomic_rollback_on_failing_module_reader() {
    let (_reg, resolved, identity, snap_reg, valid_bytes) = make_test_v0_populated_snapshot();

    let mut base_spring = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_core_singletons(&mut base_spring);
    let mut base_bytes = Vec::new();
    base_spring
        .export_to_v8_snapshot_writer(&mut base_bytes)
        .unwrap();

    // 1. Oversized module section payload (> MAX_MODULE_SECTION_PAYLOAD_BYTES) refused BEFORE
    //    module reader runs.
    static READER_CALLED: AtomicBool = AtomicBool::new(false);
    fn spy_read(
        _input: &mut ModuleSnapshotSectionInput<'_>,
        _writer: &mut ModuleSnapshotTableWriter<'_>,
    ) -> Result<(), ModuleSnapshotError> {
        READER_CALLED.store(true, Ordering::SeqCst);
        Ok(())
    }
    static SPY_TABLES: &[ModuleTableDeclaration] = &[ModuleTableDeclaration::new("spy_tbl")];
    static SPY_SECTIONS: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "spy_prof::bounded_sec",
        tables: &["spy_tbl"],
        read: spy_read,
        write: noop_write,
    }];
    let spy_slot_map = SlotMap::from_declarations(SPY_TABLES).unwrap();
    let spy_snap_reg = Arc::new(
        SnapshotSectionRegistry::for_profile(
            "spy_prof",
            &spy_slot_map,
            &ProfileSnapshotSchema {
                sections: SPY_SECTIONS,
                meta_keys: &[],
            },
            &[(
                "spy_prof",
                ProfileSnapshotSchema {
                    sections: SPY_SECTIONS,
                    meta_keys: &[],
                },
            )],
        )
        .unwrap(),
    );
    let spy_id = PersistedIdentity {
        profile_id: "spy_prof".to_owned(),
        module_name: "spy".to_owned(),
        module_version: "0.1.0".to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
        chain_id: test_chain_id(),
    };

    let oversized_payload = vec![0xAAu8; MAX_MODULE_SECTION_PAYLOAD_BYTES + 1];
    let oversized_snap =
        append_raw_section(&base_bytes, "spy_prof::bounded_sec", 1, &oversized_payload);
    READER_CALLED.store(false, Ordering::SeqCst);
    let mut st_over = ChainState::new_in_memory(ReversibleLimits::default());
    let over_err = st_over
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&oversized_snap),
            SnapshotLoadOptions::default(),
            &spy_id,
            Arc::clone(&spy_snap_reg),
        )
        .expect_err("oversized module payload must fail closed");
    assert!(
        over_err.to_string().contains("exceeds bound"),
        "unexpected error: {over_err}"
    );
    assert!(
        !READER_CALLED.load(Ordering::SeqCst),
        "module reader must not even run when payload exceeds bound"
    );

    // 2. Inflated declared row count (> payload length) refused BEFORE module reader runs.
    let inflated_rows_snap = append_raw_section(&base_bytes, "spy_prof::bounded_sec", 999, b"tiny");
    READER_CALLED.store(false, Ordering::SeqCst);
    let mut st_rows = ChainState::new_in_memory(ReversibleLimits::default());
    let rows_err = st_rows
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&inflated_rows_snap),
            SnapshotLoadOptions::default(),
            &spy_id,
            Arc::clone(&spy_snap_reg),
        )
        .expect_err("inflated declared row count must fail closed");
    assert!(
        rows_err.to_string().contains("exceeds payload capacity"),
        "unexpected error: {rows_err}"
    );
    assert!(!READER_CALLED.load(Ordering::SeqCst));

    // 3. Sort memory budget cap enforced on module reader (`ModuleTableWriter`).
    let mut st_budget = ChainState::new_in_memory(ReversibleLimits::default());
    let budget_err = st_budget
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&valid_bytes),
            SnapshotLoadOptions {
                sort_memory_bytes: 64,
                temp_dir: None,
            },
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect_err("module rows exceeding sort_memory_bytes must fail closed");
    assert!(
        budget_err.to_string().contains("sort memory budget"),
        "unexpected budget error: {budget_err}"
    );
    assert!(st_budget.has_incomplete_snapshot_load().unwrap());
    assert!(st_budget.persisted_identity().unwrap().is_none());

    // 4. Failing module reader (invalid tag byte inside `test_v0::state_bundle_object`) on
    //    persistent MDBX + `SnapshotImportMarker`: leaves ZERO committed checkpoint, leaves
    //    `snap_loading:v1` + marker file active so resume is refused, and does NOT stamp DB.
    let corrupt_tv0_snap =
        append_raw_section(&base_bytes, TEST_V0_SNAPSHOT_SECTION_NAME, 1, &[0xFE]);
    let tmp = tempfile::tempdir().expect("tempdir");
    let mdbx_dir = tmp.path().join("failing_reader_mdbx");
    let mdbx_opts = resolved
        .apply_to_mdbx_options(MdbxOptions::default())
        .unwrap();

    let marker = SnapshotImportMarker::begin(&mdbx_dir).expect("begin import marker");
    let mut mdbx_state = ChainState::open_mdbx_with_options(
        &mdbx_dir,
        DurabilityMode::Durable,
        mdbx_opts,
        ReversibleLimits::default(),
    )
    .expect("open mdbx");
    let fail_err = mdbx_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&corrupt_tv0_snap),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect_err("failing module reader must fail closed");
    assert!(
        fail_err
            .to_string()
            .contains("unknown test_v0 state_bundle record tag"),
        "unexpected reader failure: {fail_err}"
    );
    assert!(
        mdbx_state.has_incomplete_snapshot_load().unwrap(),
        "snap_loading:v1 sentinel must stay durably set after failing module reader"
    );
    let ckpt_err = mdbx_state
        .get_finalized_checkpoint()
        .expect_err("checkpoint read must fail closed while snap_loading:v1 sentinel is set");
    assert!(
        ckpt_err.to_string().contains("incomplete v8 snapshot load"),
        "unexpected checkpoint error: {ckpt_err}"
    );
    assert!(
        mdbx_state
            .get_slot(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)
            .unwrap()
            .is_none(),
        "no checkpoint key may be committed when module reader fails"
    );
    assert!(
        mdbx_state.persisted_identity().unwrap().is_none(),
        "failed import must not stamp PersistedIdentity"
    );
    assert!(
        mdbx_state.persisted_slot_map().unwrap().is_none(),
        "failed import must not stamp SlotMap"
    );
    assert!(
        mdbx_state
            .get_module_table_row(TEST_V0_STATE_TABLE_NAME, b"alpha")
            .unwrap()
            .is_none(),
        "failing module reader must leave zero partial module rows"
    );
    // Both node-level crash-recovery guards must refuse to resume this incomplete DB.
    ensure_no_interrupted_snapshot_import(&mdbx_dir, false)
        .expect_err("marker must refuse resume without --reset-from-snapshot");
    ensure_no_incomplete_snapshot_load(&mdbx_state, &mdbx_dir, false)
        .expect_err("snap_loading:v1 must refuse resume without --reset-from-snapshot");
    drop(mdbx_state);
    drop(marker);

    // 5. Trailing unparsed bytes left by a module reader also fail closed and leave sentinel set.
    let trailing_tv0_snap =
        append_raw_section(&base_bytes, TEST_V0_SNAPSHOT_SECTION_NAME, 0, &[0x99, 0x88]);
    let mut st_trail = ChainState::new_in_memory(ReversibleLimits::default());
    let trail_err = st_trail
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&trailing_tv0_snap),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect_err("unparsed trailing bytes in module section must fail closed");
    assert!(
        trail_err.to_string().contains("unparsed trailing bytes"),
        "unexpected trailing error: {trail_err}"
    );
    assert!(st_trail.has_incomplete_snapshot_load().unwrap());
    assert!(st_trail.persisted_identity().unwrap().is_none());

    // 6. Recovery: clearing and re-importing valid `test_v0` snapshot succeeds cleanly.
    let marker2 = SnapshotImportMarker::begin(&mdbx_dir).expect("re-begin marker");
    let mut recovered = ChainState::open_mdbx_with_options(
        &mdbx_dir,
        DurabilityMode::Durable,
        mdbx_opts,
        ReversibleLimits::default(),
    )
    .expect("reopen mdbx");
    recovered.clear_all_state().expect("clear failed state");
    recovered
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&valid_bytes),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect("recovery import succeeds");
    assert!(!recovered.has_incomplete_snapshot_load().unwrap());
    assert!(recovered.get_finalized_checkpoint().unwrap().is_some());
    assert_eq!(
        recovered.persisted_identity().unwrap().as_ref(),
        Some(&identity)
    );
    assert_eq!(
        recovered.persisted_slot_map().unwrap().as_ref(),
        Some(&resolved.slot_map())
    );
    marker2.complete().expect("retire marker");
    ensure_no_interrupted_snapshot_import(&mdbx_dir, false).expect("marker retired");
    ensure_no_incomplete_snapshot_load(&recovered, &mdbx_dir, false).expect("sentinel cleared");
}

#[test]
fn snapshot_import_identity_and_slot_map_stamping_discipline() {
    let (dual_reg, _tv0_resolved, tv0_id, tv0_snap_reg, tv0_bytes) =
        make_test_v0_populated_snapshot();
    let spring_handle = dual_reg.builtin_spring();
    let spring_id = spring_handle.persisted_identity(test_chain_id());
    let spring_snap_reg = dual_reg.snapshot_registry(spring_handle).unwrap();

    let mut spring_src = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_core_singletons(&mut spring_src);
    let mut spring_bytes = Vec::new();
    spring_src
        .export_to_v8_snapshot_writer(&mut spring_bytes)
        .unwrap();

    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Existing DB stamped for `spring` refuses `test_v0` snapshot import without wiping state.
    let spring_db_path = tmp.path().join("existing_spring.redb");
    let mut spring_db = ChainState::open_redb(
        &spring_db_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    spring_db
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&spring_bytes),
            SnapshotLoadOptions::default(),
            &spring_id,
            Arc::clone(&spring_snap_reg),
        )
        .expect("stamp fresh spring db");
    let wrong_profile_err = spring_db
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&tv0_bytes),
            SnapshotLoadOptions::default(),
            &tv0_id,
            Arc::clone(&tv0_snap_reg),
        )
        .expect_err("importing under test_v0 into Spring-stamped DB must fail closed");
    assert!(
        wrong_profile_err.to_string().contains("identity mismatch")
            || wrong_profile_err.to_string().contains("spring"),
        "unexpected error: {wrong_profile_err}"
    );
    assert_eq!(
        spring_db.persisted_identity().unwrap().as_ref(),
        Some(&spring_id),
        "Spring DB identity must remain intact"
    );
    assert!(
        spring_db.get_block_state().unwrap().is_some(),
        "Spring DB data must not be wiped on refused cross-profile import"
    );

    // 2. Pre-PR-5 Spring DB (`identity:v1` = Spring, NO `slot_map:v1`) imports Spring snapshot
    //    with ZERO silent migration (`slot_map:v1` remains absent on disk).
    let pre_pr5_path = tmp.path().join("pre_pr5_spring.redb");
    {
        let backend = RedbBackend::open_or_create(&pre_pr5_path, DurabilityMode::Durable).unwrap();
        backend.write_persisted_identity(&spring_id).unwrap();
        assert!(backend.read_persisted_slot_map().unwrap().is_none());
    }
    let mut pre_pr5_db = ChainState::open_redb(
        &pre_pr5_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    pre_pr5_db
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&spring_bytes),
            SnapshotLoadOptions::default(),
            &spring_id,
            Arc::clone(&spring_snap_reg),
        )
        .expect("pre-PR-5 Spring DB may import Spring snapshot");
    assert_eq!(
        pre_pr5_db.persisted_identity().unwrap().as_ref(),
        Some(&spring_id)
    );
    assert!(
        pre_pr5_db.persisted_slot_map().unwrap().is_none(),
        "ZERO silent migration: pre-PR-5 Spring DB must NOT gain slot_map:v1 on import"
    );

    // 3. Existing non-empty unstamped DB refuses snapshot import stamping (stamps ONLY into a
    //    new, empty database!).
    let unstamped_path = tmp.path().join("unstamped_non_empty.redb");
    {
        let mut st = ChainState::open_redb(
            &unstamped_path,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        populate_minimal_core_singletons(&mut st);
        st.flush_uncommitted_to_finalized().unwrap();
        assert!(st.persisted_identity().unwrap().is_none());
        assert!(st.persisted_slot_map().unwrap().is_none());
    }
    let mut unstamped_db = ChainState::open_redb(
        &unstamped_path,
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )
    .unwrap();
    let unstamped_spring_err = unstamped_db
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&spring_bytes),
            SnapshotLoadOptions::default(),
            &spring_id,
            Arc::clone(&spring_snap_reg),
        )
        .expect_err("non-empty unstamped DB must refuse snapshot import stamping");
    assert!(
        unstamped_spring_err.to_string().contains("empty database"),
        "unexpected error: {unstamped_spring_err}"
    );
    assert!(unstamped_db.persisted_identity().unwrap().is_none());
    assert!(unstamped_db.persisted_slot_map().unwrap().is_none());
    assert!(
        unstamped_db
            .load_snapshot_for_profile(
                SnapshotInput::Bytes(&tv0_bytes),
                SnapshotLoadOptions::default(),
                &tv0_id,
                Arc::clone(&tv0_snap_reg),
            )
            .is_err()
    );
    assert!(unstamped_db.persisted_identity().unwrap().is_none());
    assert!(unstamped_db.persisted_slot_map().unwrap().is_none());

    // 4. `META_SNAPSHOT_LOADING_KEY` and `mtbl:` rows are counted by `is_empty_state()` and wiped
    //    by `clear_all_state()`.
    let mut empty_check = ChainState::new_in_memory(ReversibleLimits::default());
    empty_check
        .verify_or_stamp_identity_and_activate_slot_map(&tv0_id, tv0_snap_reg.slot_map())
        .unwrap();
    empty_check
        .activate_snapshot_registry(Arc::clone(&tv0_snap_reg))
        .unwrap();
    assert!(empty_check.is_empty_state().unwrap());
    empty_check
        .put_module_table_row(TEST_V0_STATE_TABLE_NAME, b"k1", b"v1".to_vec())
        .unwrap();
    assert!(!empty_check.is_empty_state().unwrap());
    empty_check.clear_all_state().unwrap();
    assert!(empty_check.is_empty_state().unwrap());
    assert!(
        empty_check
            .get_module_table_row(TEST_V0_STATE_TABLE_NAME, b"k1")
            .unwrap()
            .is_none()
    );

    // Confirm `META_SNAPSHOT_LOADING_KEY` is still listed in `CORE_SNAPSHOT_META_KEYS`.
    assert!(CORE_SNAPSHOT_META_KEYS.contains(&META_SNAPSHOT_LOADING_KEY));
}

#[test]
fn plain_spring_snapshot_missing_active_module_section_refused_under_test_v0() {
    let (_reg, resolved, tv0_id, tv0_snap_reg, _tv0_bytes) = make_test_v0_populated_snapshot();

    // Build a plain Spring v8 snapshot (carrying ZERO `test_v0` module sections).
    let mut spring_src = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_core_singletons(&mut spring_src);
    let mut plain_spring_bytes = Vec::new();
    spring_src
        .export_to_v8_snapshot_writer(&mut plain_spring_bytes)
        .expect("export plain spring snapshot");

    // 1. In-memory import under `test_v0` MUST fail closed (never silently initialize empty
    //    module tables or stamp DB).
    let mut mem_state = ChainState::new_in_memory(ReversibleLimits::default());
    let mem_err = mem_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&plain_spring_bytes),
            SnapshotLoadOptions::default(),
            &tv0_id,
            Arc::clone(&tv0_snap_reg),
        )
        .expect_err("plain Spring snapshot missing test_v0 section must be refused under test_v0");
    let mem_msg = mem_err.to_string();
    assert!(
        mem_msg.contains("missing required module section")
            && mem_msg.contains(TEST_V0_PROFILE_ID)
            && mem_msg.contains(TEST_V0_SNAPSHOT_SECTION_NAME),
        "unexpected missing-section error: {mem_msg}"
    );
    assert!(mem_state.has_incomplete_snapshot_load().unwrap());
    assert!(mem_state.get_finalized_checkpoint().is_err());
    assert!(mem_state.persisted_identity().unwrap().is_none());
    assert!(mem_state.persisted_slot_map().unwrap().is_none());

    // 2. Persistent MDBX + `SnapshotImportMarker`: leaves `snap_loading:v1` persisted, zero
    //    checkpoint, and DB unstamped so resume is refused.
    let tmp = tempfile::tempdir().expect("tempdir");
    let mdbx_dir = tmp.path().join("missing_mod_sec_mdbx");
    let mdbx_opts = resolved
        .apply_to_mdbx_options(MdbxOptions::default())
        .unwrap();
    let _marker = SnapshotImportMarker::begin(&mdbx_dir).expect("begin marker");
    let mut mdbx_state = ChainState::open_mdbx_with_options(
        &mdbx_dir,
        DurabilityMode::Durable,
        mdbx_opts,
        ReversibleLimits::default(),
    )
    .expect("open mdbx");
    let mdbx_err = mdbx_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&plain_spring_bytes),
            SnapshotLoadOptions::default(),
            &tv0_id,
            Arc::clone(&tv0_snap_reg),
        )
        .expect_err("MDBX import of plain Spring snapshot under test_v0 must fail closed");
    assert!(mdbx_err.to_string().contains(TEST_V0_SNAPSHOT_SECTION_NAME));
    assert!(mdbx_state.has_incomplete_snapshot_load().unwrap());
    assert!(
        mdbx_state
            .get_slot(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)
            .unwrap()
            .is_none()
    );
    assert!(mdbx_state.persisted_identity().unwrap().is_none());
    assert!(mdbx_state.persisted_slot_map().unwrap().is_none());
    ensure_no_interrupted_snapshot_import(&mdbx_dir, false).expect_err("marker must refuse resume");
    ensure_no_incomplete_snapshot_load(&mdbx_state, &mdbx_dir, false)
        .expect_err("sentinel must refuse resume");
}

#[test]
fn panicking_module_reader_and_writer_caught_as_snapshot_errors() {
    fn panicking_read(
        _input: &mut ModuleSnapshotSectionInput<'_>,
        writer: &mut ModuleSnapshotTableWriter<'_>,
    ) -> Result<(), ModuleSnapshotError> {
        // Buffer a row before panicking to verify zero partial module rows leak on unwind.
        writer.put("panic_tbl", b"partial", b"must-not-commit")?;
        panic!("boom-in-module-reader");
    }

    fn panicking_write(
        _reader: &ModuleSnapshotTableReader<'_>,
        _out: &mut ModuleSectionOutput,
    ) -> Result<(), ModuleSnapshotError> {
        panic!("boom-in-module-writer");
    }

    static PANIC_TABLES: &[ModuleTableDeclaration] = &[ModuleTableDeclaration::new("panic_tbl")];
    static PANIC_SECTIONS: &[ModuleSnapshotSection] = &[ModuleSnapshotSection {
        name: "panic_prof::panic_object",
        tables: &["panic_tbl"],
        read: panicking_read,
        write: panicking_write,
    }];
    let slot_map = SlotMap::from_declarations(PANIC_TABLES).unwrap();
    let schema = ProfileSnapshotSchema {
        sections: PANIC_SECTIONS,
        meta_keys: &[],
    };
    let snap_reg = Arc::new(
        SnapshotSectionRegistry::for_profile(
            "panic_prof",
            &slot_map,
            &schema,
            &[("panic_prof", schema)],
        )
        .unwrap(),
    );
    let identity = PersistedIdentity {
        profile_id: "panic_prof".to_owned(),
        module_name: "panic-mod".to_owned(),
        module_version: "0.1.0".to_owned(),
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
        chain_id: test_chain_id(),
    };

    // Build a snapshot carrying `panic_prof::panic_object`.
    let mut spring_src = ChainState::new_in_memory(ReversibleLimits::default());
    populate_minimal_core_singletons(&mut spring_src);
    let mut base_bytes = Vec::new();
    spring_src
        .export_to_v8_snapshot_writer(&mut base_bytes)
        .unwrap();
    let panic_snap = append_raw_section(&base_bytes, "panic_prof::panic_object", 1, &[0x01]);

    // 1. Panicking reader is caught and converted to `StateError::Snapshot`, leaving sentinel set,
    //    zero committed checkpoint, zero partial module rows, and unstamped DB.
    let mut rx_state = ChainState::new_in_memory(ReversibleLimits::default());
    let read_err = rx_state
        .load_snapshot_for_profile(
            SnapshotInput::Bytes(&panic_snap),
            SnapshotLoadOptions::default(),
            &identity,
            Arc::clone(&snap_reg),
        )
        .expect_err("panicking module reader must convert to StateError::Snapshot");
    let read_msg = read_err.to_string();
    assert!(
        read_msg.contains("reader panicked") && read_msg.contains("boom-in-module-reader"),
        "unexpected panicking reader error: {read_msg}"
    );
    assert!(rx_state.has_incomplete_snapshot_load().unwrap());
    assert!(
        rx_state
            .get_slot(StorageSlot::SnapshotMeta, META_CHECKPOINT_KEY)
            .unwrap()
            .is_none()
    );
    assert!(rx_state.persisted_identity().unwrap().is_none());
    assert!(rx_state.persisted_slot_map().unwrap().is_none());
    assert!(
        rx_state
            .get_module_table_row("panic_tbl", b"partial")
            .unwrap()
            .is_none(),
        "buffered row from panicking reader must never be persisted"
    );

    // 2. Panicking writer is caught and converted to `StateError::Snapshot` on both streaming
    //    and seekable exports (never crashes the node).
    let mut tx_state = ChainState::new_in_memory(ReversibleLimits::default());
    tx_state
        .verify_or_stamp_identity_and_activate_slot_map(&identity, &slot_map)
        .unwrap();
    tx_state
        .activate_snapshot_registry(Arc::clone(&snap_reg))
        .unwrap();
    populate_minimal_core_singletons(&mut tx_state);

    let mut out = Vec::new();
    let stream_err = tx_state
        .export_to_v8_snapshot_writer(&mut out)
        .expect_err("panicking module writer must fail cleanly on streaming export");
    assert!(
        stream_err.to_string().contains("writer panicked")
            && stream_err.to_string().contains("boom-in-module-writer"),
        "unexpected streaming writer panic error: {stream_err}"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let file_err = tx_state
        .export_to_v8_snapshot_file(tmp.path().join("panic_export.bin"))
        .expect_err("panicking module writer must fail cleanly on seekable export");
    assert!(
        file_err.to_string().contains("writer panicked")
            && file_err.to_string().contains("boom-in-module-writer"),
        "unexpected seekable writer panic error: {file_err}"
    );
}

#[test]
fn preserved_unknown_section_colliding_with_registered_section_refused_on_export() {
    let encode_unk = |rows: u64, name: &str, payload: &[u8]| -> Vec<u8> {
        let mut buf = Vec::with_capacity(12 + name.len() + payload.len());
        buf.extend_from_slice(&rows.to_le_bytes());
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(payload);
        buf
    };

    let dual_reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");
    let spring_snap_reg = dual_reg
        .snapshot_registry(dual_reg.builtin_spring())
        .unwrap();
    let mut tv0_spec = ChainSpec::from_toml_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml"),
    )
    .unwrap();
    tv0_spec.extensions.profile = ProtocolProfile::parse(TEST_V0_PROFILE_ID).unwrap();
    let tv0_resolved = dual_reg.resolve_spec(&tv0_spec).unwrap();
    let tv0_id = tv0_resolved.persisted_identity(test_chain_id());
    let tv0_snap_reg = dual_reg.snapshot_registry(tv0_resolved).unwrap();

    let tmp = tempfile::tempdir().expect("tempdir");

    // Case A: preserved `unk:` colliding with a core section.
    let mut st_core = ChainState::new_in_memory(ReversibleLimits::default());
    st_core
        .activate_snapshot_registry(Arc::clone(&spring_snap_reg))
        .unwrap();
    populate_minimal_core_singletons(&mut st_core);
    st_core
        .put_slot(
            StorageSlot::SnapshotMeta,
            b"unk:\x00\x00\x00\x00".to_vec(),
            encode_unk(0, "eosio::chain::account_object", &[]),
        )
        .unwrap();
    let mut buf = Vec::new();
    let err_stream = st_core
        .export_to_v8_snapshot_writer(&mut buf)
        .expect_err("streaming export must refuse unk: colliding with core section");
    assert!(err_stream.to_string().contains("collides with a core"));
    let err_seek = st_core
        .export_to_v8_snapshot_file(tmp.path().join("unk_core.bin"))
        .expect_err("seekable export must refuse unk: colliding with core section");
    assert!(err_seek.to_string().contains("collides with a core"));

    // Case B: preserved `unk:` colliding with an active module section (`test_v0`).
    let mut st_mod = ChainState::new_in_memory(ReversibleLimits::default());
    st_mod
        .verify_or_stamp_identity_and_activate_slot_map(&tv0_id, tv0_snap_reg.slot_map())
        .unwrap();
    st_mod
        .activate_snapshot_registry(Arc::clone(&tv0_snap_reg))
        .unwrap();
    populate_minimal_core_singletons(&mut st_mod);
    st_mod
        .put_slot(
            StorageSlot::SnapshotMeta,
            b"unk:\x00\x00\x00\x00".to_vec(),
            encode_unk(0, TEST_V0_SNAPSHOT_SECTION_NAME, &[]),
        )
        .unwrap();
    buf.clear();
    let err_mod_stream = st_mod
        .export_to_v8_snapshot_writer(&mut buf)
        .expect_err("streaming export must refuse unk: colliding with active module section");
    assert!(
        err_mod_stream
            .to_string()
            .contains("registered as a module section")
    );
    let err_mod_seek = st_mod
        .export_to_v8_snapshot_file(tmp.path().join("unk_mod.bin"))
        .expect_err("seekable export must refuse unk: colliding with active module section");
    assert!(
        err_mod_seek
            .to_string()
            .contains("registered as a module section")
    );

    // Case C: preserved `unk:` colliding with a foreign compiled-in module section under Spring.
    let mut st_foreign = ChainState::new_in_memory(ReversibleLimits::default());
    st_foreign
        .activate_snapshot_registry(Arc::clone(&spring_snap_reg))
        .unwrap();
    populate_minimal_core_singletons(&mut st_foreign);
    st_foreign
        .put_slot(
            StorageSlot::SnapshotMeta,
            b"unk:\x00\x00\x00\x00".to_vec(),
            encode_unk(0, TEST_V0_SNAPSHOT_SECTION_NAME, &[]),
        )
        .unwrap();
    buf.clear();
    let err_for_stream = st_foreign
        .export_to_v8_snapshot_writer(&mut buf)
        .expect_err("streaming export must refuse unk: belonging to foreign compiled-in module");
    assert!(
        err_for_stream
            .to_string()
            .contains("belongs to compiled-in profile module")
    );
    let err_for_seek = st_foreign
        .export_to_v8_snapshot_file(tmp.path().join("unk_foreign.bin"))
        .expect_err("seekable export must refuse unk: belonging to foreign compiled-in module");
    assert!(
        err_for_seek
            .to_string()
            .contains("belongs to compiled-in profile module")
    );
}
