//! Step 3 PR 5 integration tests exercising module-table declarations, core-registry slot
//! assignment (`>= 64`, never `0..=63` or retired `34`/`35`), dynamic MDBX `max_tables` +
//! creation storage options, L1 cache pass-through defaults, pre-PR-5 Spring DB compatibility
//! with zero silent migration, and cross-profile slot-map isolation using `test_v0`.

use std::fs;

use antelope_node::replay::ReplayBackendKind;
use antelope_node::store_identity::{
    ColocatedStoreCheck, verify_colocated_stores_with_slot_map_read_only,
    verify_existing_state_db_with_slot_map_read_only,
};
use antelope_node::{
    ModuleTableCachePolicy, ModuleTableDeclaration, ProfileModule, ProfileModuleDescriptor,
    ProfileRegistry, ProfileRegistryError, ProfileStorageOptions, ProfileStorageSchema,
    ProfileValidationError, ResolvedSlot, SlotMap, SlotMapError, SlotResolveError,
    reject_unclaimed_extension_keys,
};
use antelope_primitives::{ChainSpec, Checksum256, PROFILE_INTERFACE_VERSION};
use antelope_profile_test_v0::slot_map::{
    TEST_V0_HOT_LOOKUP_SLOT_ID, TEST_V0_HOT_LOOKUP_TABLE_NAME, TEST_V0_MODULE_TABLES,
    TEST_V0_STATE_SLOT_ID, TEST_V0_STATE_TABLE_NAME, TEST_V0_STORAGE_OPTIONS,
};
use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_PROFILE_ID};
use antelope_state::types::{AccountRow, ChainConfig, GlobalPropertyRow, WasmConfig};
use antelope_state::{
    CachedFinalizedBackend, ChainState, DEFAULT_MDBX_MAX_TABLES, DurabilityMode,
    IdentityAndSlotMapOutcome, L1CacheConfig, MIN_MDBX_MAX_TABLES, MdbxBackend, MdbxOptions,
    MemBackend, NUM_STORAGE_SLOTS, ReversibleLimits, is_resolved_slot_cacheable,
};
use tempfile::TempDir;

const CHAIN_A: Checksum256 = Checksum256([0x11; 32]);

fn load_spec_for_profile(profile: &str, chain_id: Checksum256) -> ChainSpec {
    let toml = format!(
        r#"
[network]
name = "spring-test"
chain_id = "{chain_id}"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
profile = "{profile}"
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#
    );
    ChainSpec::from_toml_str(&toml).expect("parse synthetic spec")
}

struct CustomStorageModule {
    desc: ProfileModuleDescriptor,
    schema: ProfileStorageSchema,
}

impl ProfileModule for CustomStorageModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.desc
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        self.schema
    }

    fn snapshot_schema(&self) -> antelope_node::ProfileSnapshotSchema {
        antelope_node::ProfileSnapshotSchema::SPRING
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.desc.profile_id, spec, &[])
    }

    fn register_protocol_features(
        &self,
        _registry: &mut antelope_chain::ProtocolFeatureRegistryBuilder,
    ) -> Result<(), antelope_chain::FeatureRegistryError> {
        Ok(())
    }

    fn custom_feature_policy(&self) -> antelope_chain::CustomFeaturePolicy {
        antelope_chain::CustomFeaturePolicy::InheritDeclared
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

#[test]
fn registry_assigns_test_v0_module_slots_above_63_and_keeps_spring_empty() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("build dual registry");
    let spring_spec = load_spec_for_profile("spring", CHAIN_A);
    let tv0_spec = load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A);

    let spring_handle = registry.resolve_spec(&spring_spec).expect("resolve spring");
    let tv0_handle = registry.resolve_spec(&tv0_spec).expect("resolve test_v0");

    // Spring has zero module tables and canonical core-only slot map.
    let spring_map = registry.slot_map(spring_handle).expect("spring slot map");
    assert!(spring_map.is_canonical_spring());
    assert_eq!(spring_map.module_slot_count(), 0);
    assert_eq!(spring_handle.module_tables().len(), 0);
    assert_eq!(
        spring_handle.storage_options(),
        ProfileStorageOptions::DEFAULT
    );
    assert_eq!(
        spring_handle
            .apply_to_mdbx_options(MdbxOptions::default())
            .unwrap()
            .max_tables,
        DEFAULT_MDBX_MAX_TABLES
    );

    // `test_v0` gets deterministic registry-assigned slot IDs 64 and 65.
    let tv0_map = registry.slot_map(tv0_handle).expect("test_v0 slot map");
    assert!(!tv0_map.is_canonical_spring());
    assert_eq!(tv0_map.module_slot_count(), TEST_V0_MODULE_TABLES.len());
    assert_eq!(tv0_map.module_slot_count(), 2);

    let s64 = tv0_map
        .resolve(TEST_V0_STATE_SLOT_ID)
        .expect("resolve slot 64");
    let m64 = s64.as_module().expect("slot 64 must be module");
    assert_eq!(m64.slot_id, 64);
    assert_eq!(m64.table_name, TEST_V0_STATE_TABLE_NAME);
    assert_eq!(m64.l1_cache, ModuleTableCachePolicy::Bypass);
    assert!(!is_resolved_slot_cacheable(s64));

    let s65 = tv0_map
        .resolve(TEST_V0_HOT_LOOKUP_SLOT_ID)
        .expect("resolve slot 65");
    let m65 = s65.as_module().expect("slot 65 must be module");
    assert_eq!(m65.slot_id, 65);
    assert_eq!(m65.table_name, TEST_V0_HOT_LOOKUP_TABLE_NAME);
    assert_eq!(m65.l1_cache, ModuleTableCachePolicy::PointLookupOptIn);
    assert!(is_resolved_slot_cacheable(s65));

    // Retired slots 34 and 35 are refused on BOTH Spring and test_v0.
    for retired in [34u8, 35u8] {
        assert_eq!(
            spring_map.resolve(retired),
            Err(SlotResolveError::Retired { slot_id: retired })
        );
        assert_eq!(
            tv0_map.resolve(retired),
            Err(SlotResolveError::Retired { slot_id: retired })
        );
    }

    // Spring does NOT see test_v0's module slots 64/65.
    assert_eq!(
        spring_map.resolve(64),
        Err(SlotResolveError::UnknownModule { slot_id: 64 })
    );
    assert_eq!(
        spring_map.resolve(65),
        Err(SlotResolveError::UnknownModule { slot_id: 65 })
    );

    // Core hot-path constant remains strictly 34.
    assert_eq!(NUM_STORAGE_SLOTS, 34);

    // L1 cache wrapper enforces pass-through default on 64 and opt-in on 65.
    let cached = CachedFinalizedBackend::new_with_slot_map(
        MemBackend::new(),
        L1CacheConfig::with_capacity_bytes(128 * 1024),
        tv0_map.clone(),
    );
    let (_writer, reader) = cached.into_split_handles();
    assert_eq!(reader.is_raw_slot_cacheable(64), Ok(false));
    assert_eq!(reader.is_raw_slot_cacheable(65), Ok(true));
    assert_eq!(
        reader.is_raw_slot_cacheable(34),
        Err(SlotResolveError::Retired { slot_id: 34 })
    );
    assert_eq!(
        reader.is_raw_slot_cacheable(66),
        Err(SlotResolveError::UnknownModule { slot_id: 66 })
    );

    // `test_v0` preserves the 64-table headroom (`max(64, 37 + 2) = 64`) and applies `txn_dp_limit`.
    let tv0_mdbx_opts = tv0_handle
        .apply_to_mdbx_options(MdbxOptions::default())
        .expect("apply test_v0 mdbx options");
    assert_eq!(tv0_mdbx_opts.max_tables, DEFAULT_MDBX_MAX_TABLES);
    assert_eq!(
        tv0_mdbx_opts.txn_dp_limit,
        TEST_V0_STORAGE_OPTIONS.mdbx_txn_dp_limit
    );
}

#[test]
fn registry_rejects_invalid_module_tables_and_storage_options_at_startup() {
    let base_desc = ProfileModuleDescriptor {
        profile_id: "test_v0_bad",
        module_name: "test-v0-bad",
        module_version: "0.1.0",
        interface_version: PROFILE_INTERFACE_VERSION,
        storage_schema_version: 1,
    };

    // 1. Core table name collision
    static CORE_COLLISION: &[ModuleTableDeclaration] = &[ModuleTableDeclaration::new("account")];
    let mod_core_collision = CustomStorageModule {
        desc: base_desc,
        schema: ProfileStorageSchema {
            tables: CORE_COLLISION,
            options: ProfileStorageOptions::DEFAULT,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&mod_core_collision]),
        Err(ProfileRegistryError::InvalidStorageSchema {
            source: SlotMapError::ReservedTableName { .. },
            ..
        })
    ));

    // 2. Duplicate table name
    static DUP_TABLES: &[ModuleTableDeclaration] = &[
        ModuleTableDeclaration::new("test_v0_dup"),
        ModuleTableDeclaration::new("test_v0_dup"),
    ];
    let mod_dup = CustomStorageModule {
        desc: base_desc,
        schema: ProfileStorageSchema {
            tables: DUP_TABLES,
            options: ProfileStorageOptions::DEFAULT,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&mod_dup]),
        Err(ProfileRegistryError::InvalidStorageSchema {
            source: SlotMapError::DuplicateTableName { .. },
            ..
        })
    ));

    // 3. Invalid table name syntax (leading underscore / uppercase)
    static BAD_SYNTAX: &[ModuleTableDeclaration] =
        &[ModuleTableDeclaration::new("_antelope_custom")];
    let mod_syntax = CustomStorageModule {
        desc: base_desc,
        schema: ProfileStorageSchema {
            tables: BAD_SYNTAX,
            options: ProfileStorageOptions::DEFAULT,
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&mod_syntax]),
        Err(ProfileRegistryError::InvalidStorageSchema {
            source: SlotMapError::InvalidTableName { .. },
            ..
        })
    ));

    // 4. Invalid MDBX creation storage option (non-power-of-two page size)
    let mod_bad_opts = CustomStorageModule {
        desc: base_desc,
        schema: ProfileStorageSchema {
            tables: &[],
            options: ProfileStorageOptions {
                mdbx_page_size: Some(12_345),
                ..ProfileStorageOptions::DEFAULT
            },
        },
    };
    assert!(matches!(
        ProfileRegistry::new(&[&mod_bad_opts]),
        Err(ProfileRegistryError::InvalidStorageSchema {
            source: SlotMapError::InvalidStorageOption { .. },
            ..
        })
    ));
}

#[test]
fn large_module_table_count_sizes_mdbx_max_tables_and_applies_creation_options_without_geometry_drift()
 {
    static FORTY_TABLES: &[ModuleTableDeclaration] = &[
        ModuleTableDeclaration::new("test_v0_tbl_00"),
        ModuleTableDeclaration::new("test_v0_tbl_01"),
        ModuleTableDeclaration::new("test_v0_tbl_02"),
        ModuleTableDeclaration::new("test_v0_tbl_03"),
        ModuleTableDeclaration::new("test_v0_tbl_04"),
        ModuleTableDeclaration::new("test_v0_tbl_05"),
        ModuleTableDeclaration::new("test_v0_tbl_06"),
        ModuleTableDeclaration::new("test_v0_tbl_07"),
        ModuleTableDeclaration::new("test_v0_tbl_08"),
        ModuleTableDeclaration::new("test_v0_tbl_09"),
        ModuleTableDeclaration::new("test_v0_tbl_10"),
        ModuleTableDeclaration::new("test_v0_tbl_11"),
        ModuleTableDeclaration::new("test_v0_tbl_12"),
        ModuleTableDeclaration::new("test_v0_tbl_13"),
        ModuleTableDeclaration::new("test_v0_tbl_14"),
        ModuleTableDeclaration::new("test_v0_tbl_15"),
        ModuleTableDeclaration::new("test_v0_tbl_16"),
        ModuleTableDeclaration::new("test_v0_tbl_17"),
        ModuleTableDeclaration::new("test_v0_tbl_18"),
        ModuleTableDeclaration::new("test_v0_tbl_19"),
        ModuleTableDeclaration::new("test_v0_tbl_20"),
        ModuleTableDeclaration::new("test_v0_tbl_21"),
        ModuleTableDeclaration::new("test_v0_tbl_22"),
        ModuleTableDeclaration::new("test_v0_tbl_23"),
        ModuleTableDeclaration::new("test_v0_tbl_24"),
        ModuleTableDeclaration::new("test_v0_tbl_25"),
        ModuleTableDeclaration::new("test_v0_tbl_26"),
        ModuleTableDeclaration::new("test_v0_tbl_27"),
        ModuleTableDeclaration::new("test_v0_tbl_28"),
        ModuleTableDeclaration::new("test_v0_tbl_29"),
        ModuleTableDeclaration::new("test_v0_tbl_30"),
        ModuleTableDeclaration::new("test_v0_tbl_31"),
        ModuleTableDeclaration::new("test_v0_tbl_32"),
        ModuleTableDeclaration::new("test_v0_tbl_33"),
        ModuleTableDeclaration::new("test_v0_tbl_34"),
        ModuleTableDeclaration::new("test_v0_tbl_35"),
        ModuleTableDeclaration::new("test_v0_tbl_36"),
        ModuleTableDeclaration::new("test_v0_tbl_37"),
        ModuleTableDeclaration::new("test_v0_tbl_38"),
        ModuleTableDeclaration::new("test_v0_tbl_39").with_l1_point_lookup_cache(),
    ];

    let large_module = CustomStorageModule {
        desc: ProfileModuleDescriptor {
            profile_id: "test_v0_large",
            module_name: "antelope-profile-test-v0-large",
            module_version: "0.1.0",
            interface_version: PROFILE_INTERFACE_VERSION,
            storage_schema_version: 1,
        },
        schema: ProfileStorageSchema {
            tables: FORTY_TABLES,
            options: ProfileStorageOptions {
                mdbx_page_size: Some(16 * 1024),
                mdbx_min_max_key_size_bytes: Some(3_084),
                mdbx_txn_dp_limit: Some(16_384),
            },
        },
    };

    let registry = ProfileRegistry::new(&[&large_module]).expect("register 40-table module");
    let spec = load_spec_for_profile("test_v0_large", CHAIN_A);
    let handle = registry.resolve_spec(&spec).expect("resolve large profile");
    let slot_map = handle.slot_map();
    assert_eq!(slot_map.module_slot_count(), 40);
    assert_eq!(slot_map.resolve(64).unwrap().table_name(), "test_v0_tbl_00");
    assert_eq!(
        slot_map.resolve(103).unwrap().table_name(),
        "test_v0_tbl_39"
    );
    assert!(matches!(
        slot_map.resolve(104),
        Err(SlotResolveError::UnknownModule { slot_id: 104 })
    ));

    let base_opts = MdbxOptions {
        min_size_bytes: 512 * 1024,
        max_size_bytes: 32 * 1024 * 1024,
        growth_step_bytes: 512 * 1024,
        max_readers: 64,
        ..MdbxOptions::default()
    };
    let profile_opts = handle
        .apply_to_mdbx_options(base_opts)
        .expect("apply 40-table profile options");
    // Dynamically sized above old hardcoded 64 limit (`37 + 40 = 77`)!
    assert_eq!(profile_opts.max_tables, MIN_MDBX_MAX_TABLES + 40);
    assert_eq!(profile_opts.page_size, Some(16 * 1024));
    assert_eq!(profile_opts.min_max_key_size_bytes, Some(3_084));
    assert_eq!(profile_opts.txn_dp_limit, Some(16_384));

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("large-mdbx");
    let id = handle.persisted_identity(CHAIN_A);
    let created_geo = {
        let mut st = ChainState::open_mdbx_with_options(
            &dir,
            DurabilityMode::Durable,
            profile_opts,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            st.backend().max_tables_limit().unwrap(),
            MIN_MDBX_MAX_TABLES + 40
        );
        assert_eq!(st.backend().page_size().unwrap(), 16 * 1024);
        assert!(st.backend().max_key_size().unwrap() >= 3_084);
        assert_eq!(
            st.verify_or_stamp_identity_and_activate_slot_map(&id, &slot_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::StampedNew
        );
        st.backend().geometry().unwrap()
    };

    // Reopen with a different `max_tables` verifies identical geometry and clean read-only check!
    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Mdbx,
        &dir,
        &id,
        &slot_map,
        false,
    )
    .expect("RO preflight must accept 40-table MDBX DB");

    let reopened = MdbxBackend::open_or_create_with_options(
        &dir,
        DurabilityMode::NoMetaSync,
        MdbxOptions {
            max_tables: MIN_MDBX_MAX_TABLES + 80,
            ..profile_opts
        },
    )
    .unwrap();
    assert_eq!(reopened.geometry().unwrap(), created_geo);
}

#[test]
fn cross_profile_slot_map_isolation_and_pre_pr5_spring_compatibility() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("dual registry");
    let spring_spec = load_spec_for_profile("spring", CHAIN_A);
    let tv0_spec = load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A);

    let spring_handle = registry.resolve_spec(&spring_spec).unwrap();
    let tv0_handle = registry.resolve_spec(&tv0_spec).unwrap();

    let spring_id = spring_handle.persisted_identity(CHAIN_A);
    let spring_map = spring_handle.slot_map();
    let tv0_id = tv0_handle.persisted_identity(CHAIN_A);
    let tv0_map = tv0_handle.slot_map();

    let tmp = TempDir::new().unwrap();

    // 1. Fresh `test_v0` DB stamps both identity and slot map; reopening with mismatched slot map
    //    (same `PersistedIdentity`!) fails closed at RO preflight!
    let tv0_redb = tmp.path().join("tv0.redb");
    {
        let mut st = ChainState::open_redb(
            &tv0_redb,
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
    let tv0_bytes_before = fs::read(&tv0_redb).unwrap();

    // Exact match passes RO preflight.
    verify_colocated_stores_with_slot_map_read_only(
        &ColocatedStoreCheck {
            expected: &tv0_id,
            state_backend: ReplayBackendKind::Redb,
            state_path: Some(&tv0_redb),
            blocks_dir: None,
            blocks_retained_dir: None,
            blocks_spring_dir: None,
            blocks_spring_retained_dir: None,
            fork_db_path: None,
            ship_dir: None,
            ship_retained_dir: None,
            ship_spring_dir: None,
            reset_from_snapshot: false,
            skip_ship_initial_state_manifest: false,
        },
        &tv0_map,
    )
    .expect("matching test_v0 identity + slot map passes RO preflight");

    // Retuning runtime L1 cache policy with identical table layout MUST still open cleanly.
    let retuned_l1_map = SlotMap::from_declarations(&[
        ModuleTableDeclaration::new(TEST_V0_STATE_TABLE_NAME).with_l1_point_lookup_cache(),
        ModuleTableDeclaration::new(TEST_V0_HOT_LOOKUP_TABLE_NAME).with_l1_point_lookup_cache(),
    ])
    .unwrap();
    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Redb,
        &tv0_redb,
        &tv0_id,
        &retuned_l1_map,
        false,
    )
    .expect("retuning L1 cache policy must still match persisted slot-map layout");

    // Drifted slot-map layout (renamed table) with IDENTICAL `test_v0` `PersistedIdentity` fails closed!
    let drifted_map = SlotMap::from_declarations(&[
        ModuleTableDeclaration::new("test_v0_state_renamed"),
        ModuleTableDeclaration::new(TEST_V0_HOT_LOOKUP_TABLE_NAME).with_l1_point_lookup_cache(),
    ])
    .unwrap();
    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Redb,
        &tv0_redb,
        &tv0_id,
        &drifted_map,
        false,
    )
    .expect_err("drifted slot-map layout with same PersistedIdentity must fail closed");

    // Spring refuses `test_v0` DB.
    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Redb,
        &tv0_redb,
        &spring_id,
        &spring_map,
        false,
    )
    .expect_err("Spring must refuse test_v0 DB");

    assert_eq!(
        fs::read(&tv0_redb).unwrap(),
        tv0_bytes_before,
        "RO preflight checks must never mutate test_v0 DB bytes"
    );

    // 2. Pre-PR-5 Spring DB (stamped with PR 1a `identity:v1` only, NO `slot_map:v1`) opens
    //    cleanly under `spring` with ZERO silent migration, even when `test_v0` is compiled in.
    let pre_pr5_spring = tmp.path().join("pre_pr5_spring.redb");
    {
        let mut st = ChainState::open_redb(
            &pre_pr5_spring,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        st.put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig::default(),
            chain_id: CHAIN_A.0,
            wasm_configuration: WasmConfig::default(),
        })
        .unwrap();
        st.put_account(&AccountRow {
            name: 7,
            creation_date: 1,
            abi: vec![],
        })
        .unwrap();
        st.flush_uncommitted_to_finalized().unwrap();
        st.verify_or_stamp_identity(&spring_id).unwrap();
    }
    let pre_pr5_bytes = fs::read(&pre_pr5_spring).unwrap();

    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Redb,
        &pre_pr5_spring,
        &spring_id,
        &spring_map,
        false,
    )
    .expect("pre-PR-5 Spring DB must pass RO preflight cleanly");
    assert_eq!(fs::read(&pre_pr5_spring).unwrap(), pre_pr5_bytes);

    {
        let mut rw = ChainState::open_redb(
            &pre_pr5_spring,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )
        .unwrap();
        assert_eq!(
            rw.verify_or_stamp_identity_and_activate_slot_map(&spring_id, &spring_map)
                .unwrap(),
            IdentityAndSlotMapOutcome::MatchedPrePr5SpringInMemory
        );
        assert_eq!(rw.persisted_slot_map().unwrap(), None);
        assert_eq!(
            rw.slot_map().resolve(0),
            Ok(ResolvedSlot::Core(antelope_state::StorageSlot::Account))
        );
        assert_eq!(
            rw.slot_map().resolve(64),
            Err(SlotResolveError::UnknownModule { slot_id: 64 })
        );
    }

    // And `test_v0` refuses the pre-PR-5 Spring DB.
    verify_existing_state_db_with_slot_map_read_only(
        ReplayBackendKind::Redb,
        &pre_pr5_spring,
        &tv0_id,
        &tv0_map,
        false,
    )
    .expect_err("test_v0 must refuse pre-PR-5 Spring DB");
}
