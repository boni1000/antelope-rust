//! Step 3 PR 8 integration tests: immutable startup SHiP Table Registry, profile-scoped
//! module SHiP tables and fixed startup ABI, single `SlotMap::resolve` resolution path, pure
//! bounded module encoders with fail-closed node/writer stop, and PR 1a `ship_identity.bin`
//! cross-profile isolation.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use antelope_chain::{
    ChainController, ChainError, CustomFeaturePolicy, EOSIO_ACCOUNT, ExecutionTier,
    FeatureRegistryError, MAX_SHIP_ROW_BYTES, ModuleShipEncodeError, ModuleShipTable,
    ProduceBlockRequest, ProfileShipTables, ProtocolFeatureRegistryBuilder, SHIP_TABLE_ORDER,
    SavannaChainController, ShipAbiField, ShipAbiStruct, ShipBlockDeltas, ShipRegistryError,
    ShipSlotDiff, ShipSlotEncoder, ShipTableRegistry, build_ship_block_deltas_ordered,
    write_ship_full_state_deltas,
};
use antelope_crypto::{LocalKeyStore, PrivateKey, bls_public_key_to_str, format_ecdsa_public_key};
use antelope_finality::BlsSecretKey;
use antelope_node::genesis::{parse_and_resolve_genesis_str, write_genesis_v8_snapshot_atomic};
use antelope_node::ship_server::{
    BlockPosition, DEFAULT_SHIP_MAX_FRAME_BYTES, GetBlocksRequestV0, SHIP_ABI_JSON, ShipArchive,
    ShipBlockRecord, ShipRequest, ShipResult, ShipServer, ShipServerConfig, ShipWsClient,
};
use antelope_node::ship_store::{
    SHIP_IDENTITY_FILENAME, ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask,
};
use antelope_node::{
    ModuleTableDeclaration, ProfileModule, ProfileModuleDescriptor, ProfileRegistry,
    ProfileRegistryError, ProfileSnapshotSchema, ProfileStorageOptions, ProfileStorageSchema,
    ProfileValidationError, ShipRegistry, SlotResolveError, reject_unclaimed_extension_keys,
};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, FcEncode, FcWriter, PROFILE_INTERFACE_VERSION,
    ProtocolProfile,
};
use antelope_profile_test_v0::ship::{
    TEST_V0_SHIP_ROW_STRUCT_NAME, TEST_V0_SHIP_TABLE_NAME, decode_test_v0_state_ship_row,
};
use antelope_profile_test_v0::slot_map::{
    TEST_V0_HOT_LOOKUP_SLOT_ID, TEST_V0_HOT_LOOKUP_TABLE_NAME, TEST_V0_STATE_SLOT_ID,
    TEST_V0_STATE_TABLE_NAME,
};
use antelope_profile_test_v0::snapshot::TEST_V0_SNAPSHOT_SECTION_NAME;
use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_PROFILE_ID};
use antelope_state::types::AccountRow;
use antelope_state::{
    ChainState, ChainbaseTable, OrderedTableDiff, RETIRED_SLOT_IDS, ReversibleLimits,
    SnapshotInput, StateStore, StorageSlot,
};
use tempfile::TempDir;

const CHAIN_A: Checksum256 = Checksum256([0x88; 32]);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

fn load_spec_for_profile(profile_id: &str, chain_id: Checksum256) -> ChainSpec {
    let mut spec =
        ChainSpec::from_toml_file(workspace_root().join("specs/vaulta.toml")).expect("spec");
    spec.network.chain_id = chain_id;
    spec.extensions.profile = ProtocolProfile::parse(profile_id).expect("valid profile id");
    spec
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn sample_block_id(block_num: u32, salt: u8) -> Checksum256 {
    let mut b = [salt; 32];
    b[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256(b)
}

fn encode_account_value(name: u64, creation_date: u32, abi: &[u8]) -> Vec<u8> {
    let row = AccountRow {
        name,
        creation_date,
        abi: abi.to_vec(),
    };
    let mut w = FcWriter::new();
    row.name.fc_encode(&mut w).unwrap();
    row.creation_date.fc_encode(&mut w).unwrap();
    w.write_bytes(&row.abi).unwrap();
    w.into_bytes()
}

fn sample_account_core_diff(name: u64, seq: u64) -> OrderedTableDiff {
    let val = encode_account_value(name, 1234, b"");
    OrderedTableDiff {
        table: ChainbaseTable::Account,
        key: name.to_le_bytes().to_vec(),
        pre_value: None,
        post_value: Some(val),
        first_modify_seq: Some(seq),
        remove_seq: None,
        recreate_seq: None,
    }
}

struct ShipProbeModule {
    desc: ProfileModuleDescriptor,
    storage: ProfileStorageSchema,
    ship: ProfileShipTables,
}

impl ShipProbeModule {
    const fn new(
        profile_id: &'static str,
        storage: ProfileStorageSchema,
        ship: ProfileShipTables,
    ) -> Self {
        Self {
            desc: ProfileModuleDescriptor {
                profile_id,
                module_name: "ship-probe-module",
                module_version: "0.1.0",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
            storage,
            ship,
        }
    }
}

impl ProfileModule for ShipProbeModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.desc
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        self.storage
    }

    fn snapshot_schema(&self) -> ProfileSnapshotSchema {
        ProfileSnapshotSchema::SPRING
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

    fn ship_tables(&self) -> ProfileShipTables {
        self.ship
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        antelope_node::ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }
}

const PROBE_STORAGE_TABLES: &[ModuleTableDeclaration] = &[
    ModuleTableDeclaration::new("probe_mod_a"),
    ModuleTableDeclaration::new("probe_mod_b"),
];

const PROBE_STORAGE: ProfileStorageSchema = ProfileStorageSchema {
    tables: PROBE_STORAGE_TABLES,
    options: ProfileStorageOptions::DEFAULT,
};

const PROBE_FIELDS: &[ShipAbiField] = &[
    ShipAbiField::new("id", "uint64"),
    ShipAbiField::new("data", "bytes"),
];

fn ok_probe_encoder(key: &[u8], value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
    let mut out = Vec::with_capacity(1 + key.len() + value.len());
    out.push(0);
    out.extend_from_slice(key);
    out.extend_from_slice(value);
    Ok(out)
}

fn failing_probe_encoder(_key: &[u8], _value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
    Err(ModuleShipEncodeError::new(
        "synthetic module encoder failure",
    ))
}

fn overbound_probe_encoder(_key: &[u8], _value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
    Ok(vec![0xAB; MAX_SHIP_ROW_BYTES + 1])
}

fn exact_bound_probe_encoder(_key: &[u8], _value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
    Ok(vec![0xCD; MAX_SHIP_ROW_BYTES])
}

fn panicking_probe_encoder(_key: &[u8], _value: &[u8]) -> Result<Vec<u8>, ModuleShipEncodeError> {
    panic!("synthetic module encoder panic")
}

// ============================================================================
// Invariant 1 & 2: Byte-identical Spring SHiP (stock & with test_v0) +
//                  Appended profile-scoped test_v0 table + fixed startup ABI
// ============================================================================

#[tokio::test]
async fn invariant_1_and_2_spring_byte_identical_and_test_v0_appended_after_core() {
    let stock_registry = ProfileRegistry::builtin_spring_only();
    let dual_registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("dual registry");

    let spring_spec = load_spec_for_profile("spring", CHAIN_A);
    let tv0_spec = load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A);

    let stock_spring = stock_registry.resolve_spec(&spring_spec).unwrap();
    let dual_spring = dual_registry.resolve_spec(&spring_spec).unwrap();
    let tv0 = dual_registry.resolve_spec(&tv0_spec).unwrap();

    let stock_ship = stock_spring.ship_registry();
    let dual_ship = dual_spring.ship_registry();
    let tv0_ship = tv0.ship_registry();

    // 1. Exact 19 core table names & order for Spring (both stock and with test_v0 compiled in).
    let expected_core_names: Vec<&str> = SHIP_TABLE_ORDER
        .iter()
        .map(|t| t.ship_table_name().unwrap())
        .collect();
    assert_eq!(expected_core_names.len(), 19);
    assert_eq!(stock_ship.table_names(), expected_core_names);
    assert_eq!(dual_ship.table_names(), expected_core_names);
    assert!(stock_ship.tables().is_core_only());
    assert!(dual_ship.tables().is_core_only());
    assert!(!dual_ship.table_names().contains(&TEST_V0_SHIP_TABLE_NAME));

    // 2. Exact verbatim Spring ABI text (greeting payload) for Spring both stock and dual.
    assert_eq!(stock_ship.abi_json(), SHIP_ABI_JSON);
    assert_eq!(dual_ship.abi_json(), SHIP_ABI_JSON);
    assert!(stock_ship.abi_text().is_spring());
    assert!(dual_ship.abi_text().is_spring());

    // 3. test_v0 appends its module table strictly AFTER the 19 core tables.
    let mut expected_tv0_names = expected_core_names.clone();
    expected_tv0_names.push(TEST_V0_SHIP_TABLE_NAME);
    assert_eq!(tv0_ship.table_names(), expected_tv0_names);
    assert!(!tv0_ship.tables().is_core_only());
    assert_eq!(tv0_ship.tables().module_tables().len(), 1);
    assert_eq!(
        tv0_ship.tables().module_tables()[0].slot_id,
        TEST_V0_STATE_SLOT_ID
    );
    assert_eq!(
        tv0_ship.tables().module_tables()[0].storage_table,
        TEST_V0_STATE_TABLE_NAME
    );
    let _: ShipRegistry = tv0_ship.clone();

    // 4. Live ShipServer WebSocket greeting payload: Spring gets verbatim SHIP_ABI_JSON;
    //    test_v0 gets fixed startup ABI with test_v0_state strictly at index 19.
    let spring_archive = ShipArchive::new(CHAIN_A, 16, true, true, false);
    let mut spring_cfg = ShipServerConfig::new(loopback_ephemeral());
    spring_cfg.abi = dual_ship.abi_text();
    let spring_srv = ShipServer::bind(spring_cfg, spring_archive).await.unwrap();
    let (_spring_ws, spring_greeting) = ShipWsClient::connect(
        spring_srv.local_addr(),
        Duration::from_secs(5),
        DEFAULT_SHIP_MAX_FRAME_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(
        spring_greeting, SHIP_ABI_JSON,
        "Spring SHiP greeting ABI must stay byte-identical with test_v0 compiled in"
    );
    spring_srv.wait_stopped().await;

    let tv0_archive = ShipArchive::new(CHAIN_A, 16, true, true, false);
    let mut tv0_cfg = ShipServerConfig::new(loopback_ephemeral());
    tv0_cfg.abi = tv0_ship.abi_text();
    let tv0_srv = ShipServer::bind(tv0_cfg, tv0_archive).await.unwrap();
    let (_tv0_ws, tv0_greeting) = ShipWsClient::connect(
        tv0_srv.local_addr(),
        Duration::from_secs(5),
        DEFAULT_SHIP_MAX_FRAME_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(tv0_greeting, tv0_ship.abi_json());
    let abi_val: serde_json::Value =
        serde_json::from_str(&tv0_greeting).expect("valid test_v0 SHiP ABI JSON");
    let abi_tables: Vec<&str> = abi_val["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(abi_tables, expected_tv0_names);
    assert!(
        abi_val["structs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == TEST_V0_SHIP_ROW_STRUCT_NAME)
    );
    assert!(
        abi_val["variants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == TEST_V0_SHIP_TABLE_NAME)
    );
    tv0_srv.wait_stopped().await;

    // 5. Delta encoding: Spring core deltas are byte-identical stock vs dual;
    //    test_v0 emits core tables first (byte-identical to Spring) and test_v0_state strictly after.
    let block_id = Checksum256([0x11; 32]);
    let core_diffs = vec![sample_account_core_diff(0x0000_0000_5530_EA00, 1)];
    let legacy_deltas = build_ship_block_deltas_ordered(1, block_id, &core_diffs).unwrap();
    let stock_deltas = stock_ship
        .tables()
        .build_block_deltas(1, block_id, &core_diffs, &[])
        .unwrap();
    let dual_spring_deltas = dual_ship
        .tables()
        .build_block_deltas(1, block_id, &core_diffs, &[])
        .unwrap();
    assert_eq!(
        stock_deltas.to_ship_bytes().unwrap(),
        legacy_deltas.to_ship_bytes().unwrap()
    );
    assert_eq!(
        dual_spring_deltas.to_ship_bytes().unwrap(),
        legacy_deltas.to_ship_bytes().unwrap()
    );

    // Module diffs exercising all 3 Spring phases: modified (LIFO), removed (LIFO), created (ASC).
    let mod_diffs = vec![
        ShipSlotDiff {
            slot_id: TEST_V0_STATE_SLOT_ID,
            key: 10u64.to_le_bytes().to_vec(),
            pre_value: Some(b"old-10".to_vec()),
            post_value: Some(b"new-10".to_vec()),
            first_modify_seq: Some(2),
            remove_seq: None,
            recreate_seq: None,
        },
        ShipSlotDiff {
            slot_id: TEST_V0_STATE_SLOT_ID,
            key: 20u64.to_le_bytes().to_vec(),
            pre_value: Some(b"del-20".to_vec()),
            post_value: None,
            first_modify_seq: None,
            remove_seq: Some(3),
            recreate_seq: None,
        },
        ShipSlotDiff {
            slot_id: TEST_V0_STATE_SLOT_ID,
            key: 30u64.to_le_bytes().to_vec(),
            pre_value: None,
            post_value: Some(b"new-30".to_vec()),
            first_modify_seq: Some(4),
            remove_seq: None,
            recreate_seq: None,
        },
    ];
    let tv0_deltas = tv0_ship
        .tables()
        .build_block_deltas(1, block_id, &core_diffs, &mod_diffs)
        .unwrap();
    assert_eq!(tv0_deltas.tables.len(), 2);
    assert_eq!(tv0_deltas.tables[0].name, "account");
    assert_eq!(
        tv0_deltas.tables[0], legacy_deltas.tables[0],
        "core table delta must be byte-identical even when module tables are active"
    );
    assert_eq!(tv0_deltas.tables[1].name, TEST_V0_SHIP_TABLE_NAME);
    assert_eq!(tv0_deltas.tables[1].rows.len(), 3);
    // Modified -> Removed -> Created
    assert!(tv0_deltas.tables[1].rows[0].present);
    assert_eq!(
        decode_test_v0_state_ship_row(&tv0_deltas.tables[1].rows[0].data).unwrap(),
        (10, b"new-10".to_vec())
    );
    assert!(!tv0_deltas.tables[1].rows[1].present);
    assert_eq!(
        decode_test_v0_state_ship_row(&tv0_deltas.tables[1].rows[1].data).unwrap(),
        (20, b"del-20".to_vec())
    );
    assert!(tv0_deltas.tables[1].rows[2].present);
    assert_eq!(
        decode_test_v0_state_ship_row(&tv0_deltas.tables[1].rows[2].data).unwrap(),
        (30, b"new-30".to_vec())
    );

    // Wire round-trip and unified `build_slot_deltas` parity.
    let wire = tv0_deltas.to_ship_bytes().unwrap();
    let decoded = ShipBlockDeltas::from_ship_bytes(&wire).unwrap();
    assert_eq!(decoded.tables, tv0_deltas.tables);

    let mut unified_diffs = vec![ShipSlotDiff {
        slot_id: StorageSlot::Account as u8,
        key: core_diffs[0].key.clone(),
        pre_value: core_diffs[0].pre_value.clone(),
        post_value: core_diffs[0].post_value.clone(),
        first_modify_seq: core_diffs[0].first_modify_seq,
        remove_seq: core_diffs[0].remove_seq,
        recreate_seq: core_diffs[0].recreate_seq,
    }];
    unified_diffs.extend(mod_diffs);
    let unified = tv0_ship
        .tables()
        .build_slot_deltas(1, block_id, &unified_diffs)
        .unwrap();
    assert_eq!(unified.to_ship_bytes().unwrap(), wire);
}

#[test]
fn invariant_2_profile_scoping_isolates_two_distinct_modules_and_spring() {
    static PEER_TABLES: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "peer_custom_ship",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "peer_custom_ship_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let peer = ShipProbeModule::new(
        "peer_v0",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &PEER_TABLES,
        },
    );

    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE, &peer]).expect("dual distinct modules");
    let spring = reg
        .resolve_spec(&load_spec_for_profile("spring", CHAIN_A))
        .unwrap()
        .ship_registry();
    let tv0 = reg
        .resolve_spec(&load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A))
        .unwrap()
        .ship_registry();
    let peer_ship = reg
        .resolve_spec(&load_spec_for_profile("peer_v0", CHAIN_A))
        .unwrap()
        .ship_registry();

    assert_eq!(spring.table_names().len(), 19);
    assert_eq!(spring.abi_json(), SHIP_ABI_JSON);

    assert_eq!(tv0.table_names().len(), 20);
    assert_eq!(tv0.table_names()[19], TEST_V0_SHIP_TABLE_NAME);
    assert!(!tv0.abi_json().contains("peer_custom_ship"));

    assert_eq!(peer_ship.table_names().len(), 20);
    assert_eq!(peer_ship.table_names()[19], "peer_custom_ship");
    assert!(!peer_ship.abi_json().contains(TEST_V0_SHIP_TABLE_NAME));
}

// ============================================================================
// Invariant 2: Startup fail-closed refusal on collisions, core/retired/unmapped
//              slots, cross-module collisions, and invalid ABI
// ============================================================================

fn expect_invalid_ship_tables(
    res: Result<ProfileRegistry<'_>, ProfileRegistryError>,
) -> ShipRegistryError {
    match res {
        Err(ProfileRegistryError::InvalidShipTables { source, .. }) => *source,
        other => panic!("expected InvalidShipTables, got {other:?}"),
    }
}

#[test]
fn invariant_2_startup_refuses_core_collisions_overrides_retired_unmapped_and_bad_abi() {
    // 1. Core SHiP table name collision ("account").
    static CORE_NAME: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "account",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_account_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_core_name",
        PROBE_STORAGE,
        ProfileShipTables { tables: &CORE_NAME },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::CoreTableNameCollision { .. }
    ));

    // 2. Core SHiP ABI struct name collision ("account_v0").
    static CORE_ABI_STRUCT: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_custom",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "account_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_core_struct",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &CORE_ABI_STRUCT,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::InvalidAbi { .. }
    ));

    // 3. Core slot override (slot 0 = Account).
    static CORE_SLOT: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_core_slot",
        slot_id: StorageSlot::Account as u8,
        storage_table: "account",
        row_struct: ShipAbiStruct {
            name: "probe_core_slot_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_core_slot",
        PROBE_STORAGE,
        ProfileShipTables { tables: &CORE_SLOT },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::CoreSlotOverride { slot_id: 0, .. }
    ));

    // 4. Permanently retired slot IDs (34 and 35).
    for retired in RETIRED_SLOT_IDS {
        let tbl = Box::leak(Box::new([ModuleShipTable {
            name: "probe_retired",
            slot_id: retired,
            storage_table: "probe_mod_a",
            row_struct: ShipAbiStruct {
                name: "probe_retired_v0",
                fields: PROBE_FIELDS,
            },
            key_names: &["id"],
            encoder: ok_probe_encoder,
        }]));
        let m = ShipProbeModule::new(
            "bad_retired",
            PROBE_STORAGE,
            ProfileShipTables { tables: tbl },
        );
        assert!(matches!(
            expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
            ShipRegistryError::UnresolvableSlot {
                source: SlotResolveError::Retired { slot_id },
                ..
            } if slot_id == retired
        ));
    }

    // 5. Unmapped reserved core slot (36..=63) and unassigned module slot (70).
    static UNMAPPED_CORE: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_unmapped_core",
        slot_id: 40,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_unmapped_core_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_unmapped_core",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &UNMAPPED_CORE,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::UnresolvableSlot {
            source: SlotResolveError::UnmappedCore { slot_id: 40 },
            ..
        }
    ));

    static UNASSIGNED_MOD: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_unassigned_mod",
        slot_id: 70,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_unassigned_mod_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_unassigned_mod",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &UNASSIGNED_MOD,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::UnresolvableSlot {
            source: SlotResolveError::UnknownModule { slot_id: 70 },
            ..
        }
    ));

    // 6. Cross-module table name collision with `test_v0` ("test_v0_state").
    static CROSS_MOD_COLLIDE: [ModuleShipTable; 1] = [ModuleShipTable {
        name: TEST_V0_SHIP_TABLE_NAME,
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "other_struct_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let collider = ShipProbeModule::new(
        "collider_v0",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &CROSS_MOD_COLLIDE,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&TEST_V0_MODULE, &collider])),
        ShipRegistryError::DuplicateName { .. }
    ));

    // 7. Invalid ABI (unknown field type, key name missing from struct fields).
    static BAD_FIELD_TYPE: [ShipAbiField; 1] = [ShipAbiField::new("id", "nonexistent_type")];
    static BAD_ABI_TYPE: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_bad_type",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_bad_type_v0",
            fields: &BAD_FIELD_TYPE,
        },
        key_names: &["id"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_abi_type",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &BAD_ABI_TYPE,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::InvalidAbi { .. }
    ));

    static BAD_ABI_KEY: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_bad_key",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_bad_key_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["missing_field"],
        encoder: ok_probe_encoder,
    }];
    let m = ShipProbeModule::new(
        "bad_abi_key",
        PROBE_STORAGE,
        ProfileShipTables {
            tables: &BAD_ABI_KEY,
        },
    );
    assert!(matches!(
        expect_invalid_ship_tables(ProfileRegistry::new(&[&m])),
        ShipRegistryError::InvalidAbi { .. }
    ));
}

// ============================================================================
// Invariant 3: Keyed by slot through SlotMap::resolve; unregistered slot delta
//              returns an explicit error (NEVER silently skipped)
// ============================================================================

#[test]
fn invariant_3_unregistered_and_unresolvable_slot_deltas_return_explicit_error() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();
    let tv0 = reg
        .resolve_spec(&load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A))
        .unwrap()
        .ship_registry();
    let spring = reg
        .resolve_spec(&load_spec_for_profile("spring", CHAIN_A))
        .unwrap()
        .ship_registry();

    // `test_v0` declares slot 65 (`test_v0_hot_lookup`) in its SlotMap, with NO SHiP encoder.
    assert!(matches!(
        tv0.tables().resolve_slot(TEST_V0_STATE_SLOT_ID),
        Ok(ShipSlotEncoder::Module(_))
    ));
    assert!(matches!(
        tv0.tables().resolve_slot(TEST_V0_HOT_LOOKUP_SLOT_ID),
        Err(ShipRegistryError::NoShipEncoder {
            slot_id: TEST_V0_HOT_LOOKUP_SLOT_ID,
            ..
        })
    ));

    let make_diff = |slot_id: u8| ShipSlotDiff {
        slot_id,
        key: 1u64.to_le_bytes().to_vec(),
        pre_value: None,
        post_value: Some(b"hello".to_vec()),
        first_modify_seq: Some(1),
        remove_seq: None,
        recreate_seq: None,
    };

    // Unregistered module slot (65) fails closed in BOTH build_block_deltas and build_slot_deltas.
    for res in [
        tv0.tables().build_block_deltas(
            5,
            Checksum256::ZERO,
            &[],
            &[make_diff(TEST_V0_HOT_LOOKUP_SLOT_ID)],
        ),
        tv0.tables().build_slot_deltas(
            5,
            Checksum256::ZERO,
            &[make_diff(TEST_V0_HOT_LOOKUP_SLOT_ID)],
        ),
    ] {
        let err = res.expect_err("unregistered module slot must not be silently skipped");
        assert!(
            matches!(err, ChainError::ValidationFailed { block_num: 5, .. }),
            "unexpected error variant: {err:?}"
        );
        assert!(
            err.to_string().contains("no registered SHiP table encoder"),
            "{err}"
        );
    }

    // Retired slots (34, 35), unmapped core slot (36), unassigned module slot (99), and
    // non-chainbase core slot (`SnapshotMeta`) all fail closed via `SlotMap::resolve`.
    for bad_slot in [
        RETIRED_SLOT_IDS[0],
        RETIRED_SLOT_IDS[1],
        36,
        99,
        StorageSlot::SnapshotMeta as u8,
    ] {
        let err = tv0
            .tables()
            .build_slot_deltas(6, Checksum256::ZERO, &[make_diff(bad_slot)])
            .expect_err("unresolvable/non-SHiP slot must return explicit error");
        assert!(
            matches!(err, ChainError::ValidationFailed { block_num: 6, .. }),
            "slot {bad_slot}: unexpected error {err:?}"
        );
    }

    // Under Spring, `test_v0`'s slot 64 is unknown to `SlotMap::resolve` and fails closed.
    let spring_err = spring
        .tables()
        .build_block_deltas(
            7,
            Checksum256::ZERO,
            &[],
            &[make_diff(TEST_V0_STATE_SLOT_ID)],
        )
        .expect_err("Spring must refuse test_v0 module slot delta");
    assert!(
        spring_err
            .to_string()
            .contains("unknown module storage slot"),
        "{spring_err}"
    );
}

// ============================================================================
// Invariant 4: Pure, bounded module encoders & deterministic SHiP writer/node
//              fail-closed stop on encoder failure (same as corrupt core row)
// ============================================================================

#[tokio::test]
async fn invariant_4_failing_overbound_and_panicking_encoders_fail_closed_and_stop_ship_writer() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();
    let tv0 = reg
        .resolve_spec(&load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A))
        .unwrap();
    let tv0_ship = tv0.ship_registry();

    // Baseline: corrupt core row returns `ChainError::ValidationFailed`.
    let corrupt_core_diff = OrderedTableDiff {
        table: ChainbaseTable::Account,
        key: 1u64.to_le_bytes().to_vec(),
        pre_value: None,
        post_value: Some(vec![0xFF; 2]), // truncated account row
        first_modify_seq: Some(1),
        remove_seq: None,
        recreate_seq: None,
    };
    let core_err = tv0_ship
        .tables()
        .build_block_deltas(10, Checksum256::ZERO, &[corrupt_core_diff], &[])
        .expect_err("corrupt core row must fail");
    assert!(matches!(
        core_err,
        ChainError::ValidationFailed { block_num: 10, .. }
    ));

    // 1. Module encoder returning Err (malformed 4-byte key for `test_v0_state`) produces the
    //    exact same `ChainError::ValidationFailed` variant, even alongside valid core + module rows.
    let valid_core = sample_account_core_diff(0x0000_0000_5530_EA00, 1);
    let bad_key_mod = ShipSlotDiff {
        slot_id: TEST_V0_STATE_SLOT_ID,
        key: vec![1, 2, 3, 4], // invalid: must be 8B u64
        pre_value: None,
        post_value: Some(b"ok".to_vec()),
        first_modify_seq: Some(2),
        remove_seq: None,
        recreate_seq: None,
    };
    let mod_err = tv0_ship
        .tables()
        .build_block_deltas(
            10,
            Checksum256::ZERO,
            std::slice::from_ref(&valid_core),
            &[bad_key_mod],
        )
        .expect_err("failing module encoder must abort whole delta build");
    assert!(matches!(
        mod_err,
        ChainError::ValidationFailed { block_num: 10, .. }
    ));
    assert!(mod_err.to_string().contains("encoder error"), "{mod_err}");

    // 2. Over-bound output (> MAX_SHIP_ROW_BYTES) fails closed; exact MAX_SHIP_ROW_BYTES passes.
    let map = antelope_node::SlotMap::from_declarations(PROBE_STORAGE_TABLES).unwrap();
    static OVERBOUND: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_overbound",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_overbound_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: overbound_probe_encoder,
    }];
    let overbound_reg =
        ShipTableRegistry::build(&map, ProfileShipTables { tables: &OVERBOUND }).unwrap();
    let sample_mod = ShipSlotDiff {
        slot_id: 64,
        key: 1u64.to_le_bytes().to_vec(),
        pre_value: None,
        post_value: Some(b"x".to_vec()),
        first_modify_seq: Some(1),
        remove_seq: None,
        recreate_seq: None,
    };
    let over_err = overbound_reg
        .build_block_deltas(
            11,
            Checksum256::ZERO,
            std::slice::from_ref(&valid_core),
            std::slice::from_ref(&sample_mod),
        )
        .expect_err("over-bound module encoder output must fail closed");
    assert!(matches!(
        over_err,
        ChainError::ValidationFailed { block_num: 11, .. }
    ));
    assert!(
        over_err.to_string().contains("MAX_SHIP_ROW_BYTES"),
        "{over_err}"
    );

    // Core-only block delta build is completely unaffected even on a registry with a failing encoder!
    static ALWAYS_FAIL: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_always_fail",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_always_fail_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: failing_probe_encoder,
    }];
    let failing_reg = ShipTableRegistry::build(
        &map,
        ProfileShipTables {
            tables: &ALWAYS_FAIL,
        },
    )
    .unwrap();
    let core_only = failing_reg
        .build_block_deltas(
            11,
            Checksum256::ZERO,
            std::slice::from_ref(&valid_core),
            &[],
        )
        .expect("module encoder cannot stall or alter core table delta encoding");
    let spring_only = ShipTableRegistry::spring()
        .build_block_deltas(
            11,
            Checksum256::ZERO,
            std::slice::from_ref(&valid_core),
            &[],
        )
        .unwrap();
    assert_eq!(
        core_only.to_ship_bytes().unwrap(),
        spring_only.to_ship_bytes().unwrap()
    );

    // Exact MAX_SHIP_ROW_BYTES succeeds cleanly.
    static EXACT_BOUND: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_exact",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_exact_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: exact_bound_probe_encoder,
    }];
    let exact_reg = ShipTableRegistry::build(
        &map,
        ProfileShipTables {
            tables: &EXACT_BOUND,
        },
    )
    .unwrap();
    let exact_deltas = exact_reg
        .build_block_deltas(
            11,
            Checksum256::ZERO,
            &[],
            std::slice::from_ref(&sample_mod),
        )
        .expect("exact MAX_SHIP_ROW_BYTES must succeed");
    assert_eq!(
        exact_deltas.tables[0].rows[0].data.len(),
        MAX_SHIP_ROW_BYTES
    );

    // 3. Panicking module encoder is caught and converted to `ChainError::ValidationFailed`.
    static PANICKING: [ModuleShipTable; 1] = [ModuleShipTable {
        name: "probe_panic",
        slot_id: 64,
        storage_table: "probe_mod_a",
        row_struct: ShipAbiStruct {
            name: "probe_panic_v0",
            fields: PROBE_FIELDS,
        },
        key_names: &["id"],
        encoder: panicking_probe_encoder,
    }];
    let panic_reg =
        ShipTableRegistry::build(&map, ProfileShipTables { tables: &PANICKING }).unwrap();
    let panic_err = panic_reg
        .build_block_deltas(
            12,
            Checksum256::ZERO,
            &[],
            std::slice::from_ref(&sample_mod),
        )
        .expect_err("panicking module encoder must fail closed");
    assert!(matches!(
        panic_err,
        ChainError::ValidationFailed { block_num: 12, .. }
    ));
    assert!(
        panic_err.to_string().contains("encoder panicked"),
        "{panic_err}"
    );

    // 4. End-to-end SHiP archive/store stop on encoder failure:
    //    Block #1 commits cleanly; block #2 hits a failing module encoder (and over-bound /
    //    panicking cases) -> pipeline fails closed before writing block #2, never drops rows or
    //    writes a partial/corrupt entry, and block #1 remains intact even after reopening disk.
    let tmp = TempDir::new().unwrap();
    let ship_dir = tmp.path().join("ship_tv0");
    let make_tv0_opts = || {
        let mut opts =
            ShipDiskStoreOptions::default().with_expected_identity(tv0.persisted_identity(CHAIN_A));
        opts.chain_id = Some(CHAIN_A);
        opts.format = ShipStorageFormat::NativeV2;
        opts.sync_on_append = false;
        opts
    };
    let disk = ShipDiskStore::open_with_options(&ship_dir, make_tv0_opts()).unwrap();
    let archive = ShipArchive::with_disk_store(CHAIN_A, 16, true, true, false, disk);

    let b1_id = Checksum256([0x01; 32]);
    let b1_deltas = tv0_ship
        .tables()
        .build_block_deltas(
            1,
            b1_id,
            std::slice::from_ref(&valid_core),
            &[ShipSlotDiff {
                slot_id: TEST_V0_STATE_SLOT_ID,
                key: 77u64.to_le_bytes().to_vec(),
                pre_value: None,
                post_value: Some(b"committed-b1".to_vec()),
                first_modify_seq: Some(2),
                remove_seq: None,
                recreate_seq: None,
            }],
        )
        .unwrap();
    let b1_wire = b1_deltas.to_ship_bytes().unwrap();
    let b1_pos = BlockPosition {
        block_num: 1,
        block_id: b1_id,
    };
    archive
        .try_record_block(
            ShipBlockRecord {
                block_num: 1,
                block_id: b1_id,
                prev_block_id: Some(Checksum256::ZERO),
                raw_block: Some(vec![0x01; 8]),
                traces: Some(vec![0x00]),
                deltas: Some(b1_wire.clone()),
                finality_data: None,
            },
            b1_pos,
            b1_pos,
        )
        .expect("block #1 commits cleanly");

    // Block #2: failing / over-bound / panicking module encoder aborts delta build cleanly before
    // any SHiP append occurs (exact same fail-closed path as a corrupt core row).
    let b2_id = Checksum256([0x02; 32]);
    for (label, reg_under_test) in [
        ("err", &failing_reg),
        ("overbound", &overbound_reg),
        ("panic", &panic_reg),
    ] {
        let b2_res: Result<(), ChainError> = (|| {
            let b2_deltas = reg_under_test.build_block_deltas(
                2,
                b2_id,
                std::slice::from_ref(&valid_core),
                std::slice::from_ref(&sample_mod),
            )?;
            let b2_pos = BlockPosition {
                block_num: 2,
                block_id: b2_id,
            };
            archive
                .try_record_block(
                    ShipBlockRecord {
                        block_num: 2,
                        block_id: b2_id,
                        prev_block_id: Some(b1_id),
                        raw_block: Some(vec![0x02; 8]),
                        traces: Some(vec![0x00]),
                        deltas: Some(b2_deltas.to_ship_bytes().unwrap()),
                        finality_data: None,
                    },
                    b2_pos,
                    b2_pos,
                )
                .map_err(|e| ChainError::ValidationFailed {
                    block_num: 2,
                    reason: e.to_string(),
                })?;
            Ok(())
        })();
        assert!(
            matches!(
                b2_res,
                Err(ChainError::ValidationFailed { block_num: 2, .. })
            ),
            "{label}: expected fail-closed ValidationFailed, got {b2_res:?}"
        );
    }

    // Block #1 is intact and block #2 was NEVER partially written to the SHiP store.
    assert_eq!(archive.status_v0().head.block_num, 1);
    assert_eq!(archive.get_block(1).unwrap().deltas.unwrap(), b1_wire);
    assert!(archive.get_block(2).is_none());
    drop(archive);

    // Reopening from disk confirms zero corruption and exact block #1 continuity.
    let reopened = ShipDiskStore::open_with_options(&ship_dir, make_tv0_opts()).unwrap();
    assert_eq!(reopened.head().block_num, 1);
    assert_eq!(reopened.last_block_num(), Some(1));
}

// ============================================================================
// Invariant 5: SHiP store persisted-identity isolation (`ship_identity.bin`,
//              PR 1a continuity) across `test_v0` <-> `spring`
// ============================================================================

#[tokio::test]
async fn invariant_5_ship_identity_isolates_history_between_test_v0_and_spring() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();
    let spring = reg
        .resolve_spec(&load_spec_for_profile("spring", CHAIN_A))
        .unwrap();
    let tv0 = reg
        .resolve_spec(&load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A))
        .unwrap();

    let spring_id = spring.persisted_identity(CHAIN_A);
    let tv0_id = tv0.persisted_identity(CHAIN_A);
    let tv0_ship = tv0.ship_registry();

    let tmp = TempDir::new().unwrap();

    for (label, format) in [
        ("native_v1", ShipStorageFormat::NativeV1),
        ("native_v2", ShipStorageFormat::NativeV2),
        ("spring_fmt", ShipStorageFormat::Spring),
    ] {
        // Direction A: history written under `test_v0` (containing `test_v0_state` module table)
        // MUST refuse to open, serve, or extend under `spring`.
        let tv0_dir = tmp.path().join(format!("tv0_{label}"));
        let make_opts = |id| {
            let mut opts = ShipDiskStoreOptions::default().with_expected_identity(id);
            opts.chain_id = Some(CHAIN_A);
            opts.format = format;
            opts.sync_on_append = false;
            if format == ShipStorageFormat::Spring {
                opts.streams = ShipStreamMask::SHIP_DEFAULT;
            }
            opts
        };

        let b1_id = sample_block_id(1, 0xA1);
        let b1_deltas = tv0_ship
            .tables()
            .build_block_deltas(
                1,
                b1_id,
                &[sample_account_core_diff(0x0000_0000_5530_EA00, 1)],
                &[ShipSlotDiff {
                    slot_id: TEST_V0_STATE_SLOT_ID,
                    key: 42u64.to_le_bytes().to_vec(),
                    pre_value: None,
                    post_value: Some(b"tv0-history".to_vec()),
                    first_modify_seq: Some(2),
                    remove_seq: None,
                    recreate_seq: None,
                }],
            )
            .unwrap();
        let b1_wire = b1_deltas.to_ship_bytes().unwrap();

        {
            let mut store = ShipDiskStore::open_with_options(&tv0_dir, make_opts(tv0_id.clone()))
                .unwrap_or_else(|e| panic!("{label}: open tv0 failed: {e}"));
            assert_eq!(store.persisted_identity(), Some(&tv0_id));
            store
                .append(&ShipBlockRecord {
                    block_num: 1,
                    block_id: b1_id,
                    prev_block_id: Some(Checksum256::ZERO),
                    raw_block: if format == ShipStorageFormat::Spring {
                        None
                    } else {
                        Some(vec![0x42; 8])
                    },
                    traces: Some(vec![0x00]),
                    deltas: Some(b1_wire.clone()),
                    finality_data: None,
                })
                .unwrap();
            store.sync_all().unwrap();
        }
        let tv0_identity_bytes = fs::read(tv0_dir.join(SHIP_IDENTITY_FILENAME)).unwrap();

        // Refused under Spring (both open and read-only verify)!
        let ro_err = ShipDiskStore::verify_identity_read_only(&tv0_dir, &spring_id, None)
            .expect_err("read-only Spring verify MUST refuse test_v0 SHiP store");
        assert!(
            ro_err.to_string().contains("profile_id"),
            "{label}: expected profile_id mismatch in read-only verify, got: {ro_err}"
        );
        let err = ShipDiskStore::open_with_options(&tv0_dir, make_opts(spring_id.clone()))
            .expect_err("Spring MUST refuse SHiP store written under test_v0");
        assert!(
            err.to_string().contains("profile_id"),
            "{label}: expected profile_id mismatch error, got: {err}"
        );
        assert_eq!(
            fs::read(tv0_dir.join(SHIP_IDENTITY_FILENAME)).unwrap(),
            tv0_identity_bytes,
            "{label}: ship_identity.bin must not be mutated on refusal"
        );

        // Reopen under `test_v0` succeeds and serves the exact persisted delta over WebSocket!
        if format == ShipStorageFormat::NativeV2 {
            let reopened =
                ShipDiskStore::open_with_options(&tv0_dir, make_opts(tv0_id.clone())).unwrap();
            let archive = ShipArchive::with_disk_store(CHAIN_A, 16, true, true, false, reopened);
            let mut cfg = ShipServerConfig::new(loopback_ephemeral());
            cfg.abi = tv0_ship.abi_text();
            let srv = ShipServer::bind(cfg, archive).await.unwrap();
            let (mut client, abi) = ShipWsClient::connect(
                srv.local_addr(),
                Duration::from_secs(5),
                DEFAULT_SHIP_MAX_FRAME_BYTES,
            )
            .await
            .unwrap();
            assert_eq!(abi, tv0_ship.abi_json());
            client
                .send_request(&ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
                    start_block_num: 1,
                    end_block_num: 2,
                    max_messages_in_flight: 4,
                    have_positions: Vec::new(),
                    irreversible_only: false,
                    fetch_block: false,
                    fetch_traces: false,
                    fetch_deltas: true,
                }))
                .await
                .unwrap();
            let res = tokio::time::timeout(Duration::from_secs(5), client.recv_result())
                .await
                .expect("recv timeout")
                .unwrap();
            match res {
                ShipResult::GetBlocksV0(blk) => {
                    let served_wire = blk.deltas.expect("deltas present");
                    assert_eq!(served_wire, b1_wire);
                    let served = ShipBlockDeltas::from_ship_bytes(&served_wire).unwrap();
                    assert_eq!(served.tables.len(), 2);
                    assert_eq!(served.tables[0].name, "account");
                    assert_eq!(served.tables[1].name, TEST_V0_SHIP_TABLE_NAME);
                    assert_eq!(
                        decode_test_v0_state_ship_row(&served.tables[1].rows[0].data).unwrap(),
                        (42, b"tv0-history".to_vec())
                    );
                }
                other => panic!("unexpected SHiP result: {other:?}"),
            }
            srv.wait_stopped().await;
        }

        // Direction B: history written under `spring` MUST refuse to open/serve/extend under `test_v0`.
        let spring_dir = tmp.path().join(format!("spring_{label}"));
        {
            let mut store =
                ShipDiskStore::open_with_options(&spring_dir, make_opts(spring_id.clone()))
                    .unwrap_or_else(|e| panic!("{label}: open spring failed: {e}"));
            assert_eq!(store.persisted_identity(), Some(&spring_id));
            let spring_deltas = ShipTableRegistry::spring()
                .build_block_deltas(
                    1,
                    b1_id,
                    &[sample_account_core_diff(0x0000_0000_5530_EA00, 1)],
                    &[],
                )
                .unwrap()
                .to_ship_bytes()
                .unwrap();
            store
                .append(&ShipBlockRecord {
                    block_num: 1,
                    block_id: b1_id,
                    prev_block_id: Some(Checksum256::ZERO),
                    raw_block: if format == ShipStorageFormat::Spring {
                        None
                    } else {
                        Some(vec![0x11; 8])
                    },
                    traces: Some(vec![0x00]),
                    deltas: Some(spring_deltas),
                    finality_data: None,
                })
                .unwrap();
            store.sync_all().unwrap();
        }
        let spring_identity_bytes = fs::read(spring_dir.join(SHIP_IDENTITY_FILENAME)).unwrap();

        let err = ShipDiskStore::open_with_options(&spring_dir, make_opts(tv0_id.clone()))
            .expect_err("test_v0 MUST refuse SHiP store written under Spring");
        assert!(
            err.to_string().contains("profile_id"),
            "{label}: expected profile_id mismatch error, got: {err}"
        );
        assert_eq!(
            fs::read(spring_dir.join(SHIP_IDENTITY_FILENAME)).unwrap(),
            spring_identity_bytes,
            "{label}: ship_identity.bin must not be mutated on refusal"
        );
    }

    // Confirm Arc<ShipTableRegistry> is Send + Sync and immutable once constructed.
    let _: Arc<ShipTableRegistry> = Arc::clone(tv0_ship.tables());
}

// ============================================================================
// Controller slot-map / non-Spring fail-closed guards & fail-closed full-state
// SHiP streaming when module SHiP tables are registered
// ============================================================================

#[test]
fn controller_enforces_ship_registry_slot_map_and_full_state_stream_fails_closed() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();

    // Build a real minimal Savanna genesis v8 snapshot for testing both `spring` and `test_v0`.
    let mut scalar = [0u8; 32];
    scalar[0] = 0x11;
    scalar[1] = 0x22;
    scalar[31] = 0x05;
    let prod_sk = PrivateKey::from_k1_bytes(scalar).expect("k1 key");
    let prod_pub = format_ecdsa_public_key(&prod_sk.public_key()).expect("k1 pub");
    let mut fin_scalar = scalar;
    fin_scalar[2] ^= 0x5A;
    let fin_sk = BlsSecretKey::from_bytes(fin_scalar).expect("bls key");
    let fin_pub = bls_public_key_to_str(&fin_sk.public_key());

    let genesis_doc = serde_json::json!({
        "initial_timestamp": "2026-01-10T00:00:00.000",
        "initial_key": prod_pub,
        "initial_configuration": {
            "max_block_net_usage": 1048576,
            "target_block_net_usage_pct": 1000,
            "max_transaction_net_usage": 524288,
            "base_per_transaction_net_usage": 12,
            "net_usage_leeway": 500,
            "context_free_discount_net_usage_num": 20,
            "context_free_discount_net_usage_den": 100,
            "max_block_cpu_usage": 200000,
            "target_block_cpu_usage_pct": 1000,
            "max_transaction_cpu_usage": 150000,
            "min_transaction_cpu_usage": 100,
            "max_transaction_lifetime": 3600,
            "deferred_trx_expiration_window": 600,
            "max_transaction_delay": 3888000,
            "max_inline_action_size": 524288,
            "max_inline_action_depth": 4,
            "max_authority_depth": 6
        },
        "savanna": {
            "initial_finalizers": [
                {
                    "description": "pr8-fin-0",
                    "weight": 1,
                    "public_key": fin_pub
                }
            ]
        }
    });
    let base_spec =
        ChainSpec::from_toml_file(workspace_root().join("specs/vaulta.toml")).expect("spec");
    let resolved_gen =
        parse_and_resolve_genesis_str(&genesis_doc.to_string(), &base_spec, &[]).unwrap();
    let tmp = TempDir::new().unwrap();
    let snap_path = tmp.path().join("savanna_genesis.bin");
    write_genesis_v8_snapshot_atomic(&resolved_gen, &snap_path).unwrap();
    let snap_bytes = fs::read(&snap_path).unwrap();
    let chain_id = resolved_gen.chain_id;

    let spring_spec = load_spec_for_profile("spring", chain_id);
    let tv0_spec = load_spec_for_profile(TEST_V0_PROFILE_ID, chain_id);
    let spring_handle = reg.resolve_spec(&spring_spec).unwrap();
    let tv0_handle = reg.resolve_spec(&tv0_spec).unwrap();
    let tv0_feature_reg = reg.build_feature_registry(tv0_handle, &tv0_spec).unwrap();
    let tv0_ship = tv0_handle.ship_registry();
    let spring_ship = spring_handle.ship_registry();

    // Load finalized state under `test_v0`'s SlotMap, SnapshotSectionRegistry & PersistedIdentity.
    // Append an empty `test_v0::state_bundle_object` section before the v8 EOF sentinel so the
    // genesis snapshot satisfies PR 6's fail-closed module-section requirement for `test_v0`.
    let eof_marker = u64::MAX.to_le_bytes();
    assert!(snap_bytes.ends_with(&eof_marker));
    let mut tv0_snap_bytes = snap_bytes[..snap_bytes.len() - 8].to_vec();
    let sec_name = TEST_V0_SNAPSHOT_SECTION_NAME.as_bytes();
    let sec_size = 8u64 + sec_name.len() as u64 + 1;
    tv0_snap_bytes.extend_from_slice(&sec_size.to_le_bytes());
    tv0_snap_bytes.extend_from_slice(&0u64.to_le_bytes());
    tv0_snap_bytes.extend_from_slice(sec_name);
    tv0_snap_bytes.push(0u8);
    tv0_snap_bytes.extend_from_slice(&eof_marker);

    let tv0_snap_reg = reg.snapshot_registry(tv0_handle).unwrap();
    let mut tv0_state = ChainState::new_in_memory(ReversibleLimits::default());
    tv0_state
        .verify_or_stamp_identity_and_activate_slot_map(
            &tv0_handle.persisted_identity(chain_id),
            &tv0_handle.slot_map(),
        )
        .unwrap();
    tv0_state
        .activate_snapshot_registry(Arc::clone(&tv0_snap_reg))
        .unwrap();
    tv0_state
        .load_from_v8_snapshot(SnapshotInput::Bytes(&tv0_snap_bytes))
        .unwrap();

    // Load identical finalized state under `spring`'s SlotMap & PersistedIdentity.
    let mut spring_state = ChainState::new_in_memory(ReversibleLimits::default());
    spring_state
        .verify_or_stamp_identity_and_activate_slot_map(
            &spring_handle.persisted_identity(chain_id),
            &spring_handle.slot_map(),
        )
        .unwrap();
    spring_state
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_bytes))
        .unwrap();

    // (c) `write_full_state_deltas` & `write_genesis_deltas` fail closed when `!is_core_only()`
    //     or when `registry.slot_map() != state.slot_map()`, while succeeding for Spring.
    let mut buf = Vec::new();
    let err_non_core = tv0_ship
        .tables()
        .write_full_state_deltas(&tv0_state, 1, &mut buf, &mut |_, _| {})
        .expect_err("write_full_state_deltas must fail closed when module SHiP tables exist");
    assert!(
        err_non_core.to_string().contains("module SHiP table"),
        "{err_non_core}"
    );
    assert!(
        buf.is_empty(),
        "failed full-state stream must write 0 bytes"
    );

    let err_genesis = tv0_ship
        .tables()
        .write_genesis_deltas(&tv0_state, &mut buf)
        .expect_err("write_genesis_deltas must fail closed when module SHiP tables exist");
    assert!(
        err_genesis.to_string().contains("module SHiP table"),
        "{err_genesis}"
    );
    assert!(buf.is_empty());

    let err_slot_mismatch = spring_ship
        .tables()
        .write_full_state_deltas(&tv0_state, 1, &mut buf, &mut |_, _| {})
        .expect_err("Spring full-state stream must refuse test_v0 SlotMap state");
    assert!(
        err_slot_mismatch.to_string().contains("slot map"),
        "{err_slot_mismatch}"
    );
    assert!(buf.is_empty());

    let mut spring_via_reg = Vec::new();
    let mut spring_legacy = Vec::new();
    spring_ship
        .tables()
        .write_full_state_deltas(&spring_state, 1, &mut spring_via_reg, &mut |_, _| {})
        .expect("Spring full-state stream must succeed");
    write_ship_full_state_deltas(&spring_state, 1, &mut spring_legacy, &mut |_, _| {}).unwrap();
    assert_eq!(spring_via_reg, spring_legacy);

    // (a) `set_ship_table_registry` rejects mismatched SlotMaps in both directions.
    let mut spring_ctrl = SavannaChainController::from_chain_state(spring_spec, spring_state)
        .expect("spring controller");
    let err_spring_set = spring_ctrl
        .set_ship_table_registry(Arc::clone(tv0_ship.tables()))
        .expect_err("Spring controller must reject test_v0 ShipTableRegistry");
    assert!(
        err_spring_set.to_string().contains("slot map"),
        "{err_spring_set}"
    );

    let mut tv0_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec,
        tv0_state,
        ExecutionTier::Wasmi,
        None,
        tv0_feature_reg,
    )
    .expect("test_v0 controller");
    tv0_ctrl
        .set_code_cache_binding(tv0_handle.default_code_cache_binding().unwrap())
        .expect("matching test_v0 code cache binding must install cleanly");
    tv0_ctrl
        .set_action_admission_registry(tv0_handle.action_admission_registry())
        .expect("matching test_v0 action admission registry must install cleanly");
    let err_tv0_set = tv0_ctrl
        .set_ship_table_registry(ShipTableRegistry::spring_shared())
        .expect_err("test_v0 controller must reject Spring ShipTableRegistry");
    assert!(
        err_tv0_set.to_string().contains("slot map"),
        "{err_tv0_set}"
    );

    // (b) Non-Spring controller with `emit_ship_deltas = true` fails closed if SHiP deltas are
    //     requested before installing its matching `ShipTableRegistry`.
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(prod_sk);
    let next_slot = BlockSlot(tv0_ctrl.head().slot.as_u32() + 1);
    let make_req = || ProduceBlockRequest {
        slot: next_slot,
        expected_producer: Some(EOSIO_ACCOUNT),
        qc: None,
        qc_proof: None,
        candidate_transactions: Vec::new(),
        additional_protocol_feature_activations: Vec::new(),
        max_block_cpu_budget_us: None,
        max_transaction_time_us: None,
        production_deadline: None,
    };
    let err_unconfigured = tv0_ctrl
        .produce_block(make_req(), &signer, None)
        .expect_err("non-Spring controller must fail closed without installed ShipTableRegistry");
    assert!(
        err_unconfigured
            .to_string()
            .contains("set_ship_table_registry"),
        "{err_unconfigured}"
    );

    // Once its matching `ShipTableRegistry` is installed, `set_ship_table_registry` succeeds and
    // block production emits valid SHiP deltas cleanly.
    tv0_ctrl
        .set_ship_table_registry(Arc::clone(tv0_ship.tables()))
        .expect("matching test_v0 ShipTableRegistry must install cleanly");
    let produced = tv0_ctrl
        .produce_block(make_req(), &signer, None)
        .expect("test_v0 block production succeeds with matching ShipTableRegistry");
    assert_eq!(produced.detailed.ship_deltas.block_num, 2);
}

#[test]
fn uncommitted_module_slot_diffs_from_snapshot_meta_emit_or_fail_closed() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();
    let tv0 = reg
        .resolve_spec(&load_spec_for_profile(TEST_V0_PROFILE_ID, CHAIN_A))
        .unwrap();
    let tv0_ship = tv0.ship_registry();

    // 1. Seed a finalized `test_v0_state` row via PR #153's `put_module_table_row`, then in a real
    //    BlockSession write a core Account row + a non-`mtbl:` SnapshotMeta key + create a new
    //    `test_v0_state` row (`put_module_table_row`) + delete the seeded row
    //    (`delete_module_table_row`). `uncommitted_module_slot_diffs_ordered` must emit ONLY the
    //    slot-64 module diffs, and `build_block_deltas` must append `test_v0_state` strictly after
    //    `account` (removed row with `present=false`, created row with `present=true`).
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .verify_or_stamp_identity_and_activate_slot_map(
            &tv0.persisted_identity(CHAIN_A),
            &tv0.slot_map(),
        )
        .unwrap();
    let row_key_del = 88u64.to_le_bytes();
    {
        let mut seed_blk = state.open_block_session().unwrap();
        seed_blk
            .put_module_table_row(
                TEST_V0_STATE_TABLE_NAME,
                &row_key_del,
                b"seeded-to-delete".to_vec(),
            )
            .unwrap();
        seed_blk.commit_block(1, sample_block_id(1, 0x11)).unwrap();
        state.commit_irreversible(1).unwrap();
    }

    let mut blk = state.open_block_session().unwrap();
    blk.put_account(&AccountRow {
        name: 0x0000_0000_5530_EA00,
        creation_date: 1234,
        abi: Vec::new(),
    })
    .unwrap();
    // Non-module SnapshotMeta key must be ignored by `uncommitted_module_slot_diffs_ordered`.
    blk.put_slot(
        StorageSlot::SnapshotMeta,
        b"ckpt:v1".to_vec(),
        b"meta-bytes".to_vec(),
    )
    .unwrap();
    let row_key_64 = 99u64.to_le_bytes();
    blk.put_module_table_row(
        TEST_V0_STATE_TABLE_NAME,
        &row_key_64,
        b"overlay-module-row".to_vec(),
    )
    .unwrap();
    assert!(
        blk.delete_module_table_row(TEST_V0_STATE_TABLE_NAME, &row_key_del)
            .unwrap()
    );

    let core_diffs = blk.uncommitted_table_diffs_ordered().unwrap();
    let mod_diffs = blk.uncommitted_module_slot_diffs_ordered().unwrap();
    assert_eq!(mod_diffs.len(), 2);
    let created = mod_diffs.iter().find(|d| d.key == row_key_64).unwrap();
    assert_eq!(created.slot_id, TEST_V0_STATE_SLOT_ID);
    assert_eq!(created.pre_value, None);
    assert_eq!(
        created.post_value.as_deref(),
        Some(b"overlay-module-row".as_slice())
    );
    let removed = mod_diffs.iter().find(|d| d.key == row_key_del).unwrap();
    assert_eq!(removed.slot_id, TEST_V0_STATE_SLOT_ID);
    assert_eq!(
        removed.pre_value.as_deref(),
        Some(b"seeded-to-delete".as_slice())
    );
    assert_eq!(removed.post_value, None);

    let built = tv0_ship
        .tables()
        .build_block_deltas(3, sample_block_id(3, 0x33), &core_diffs, &mod_diffs)
        .expect("block delta build with slot-64 mtbl rows must succeed");
    assert_eq!(built.tables.len(), 2);
    assert_eq!(built.tables[0].name, "account");
    assert_eq!(built.tables[1].name, TEST_V0_SHIP_TABLE_NAME);
    assert_eq!(built.tables[1].rows.len(), 2);
    // Spring phase ordering: removed rows precede created rows.
    assert!(!built.tables[1].rows[0].present);
    assert_eq!(
        decode_test_v0_state_ship_row(&built.tables[1].rows[0].data).unwrap(),
        (88, b"seeded-to-delete".to_vec())
    );
    assert!(built.tables[1].rows[1].present);
    assert_eq!(
        decode_test_v0_state_ship_row(&built.tables[1].rows[1].data).unwrap(),
        (99, b"overlay-module-row".to_vec())
    );
    drop(blk);

    // 2. Write a row to slot 65 (`test_v0_hot_lookup`, declared in SlotMap but unregistered in
    //    SHiP) via `put_module_table_row`: `uncommitted_module_slot_diffs_ordered` surfaces slot
    //    65 and `build_block_deltas` MUST fail closed with `ChainError::ValidationFailed` (never
    //    skip).
    let mut blk2 = state.open_block_session().unwrap();
    let row_key_65 = 100u64.to_le_bytes();
    blk2.put_module_table_row(
        TEST_V0_HOT_LOOKUP_TABLE_NAME,
        &row_key_65,
        b"unregistered-slot-row".to_vec(),
    )
    .unwrap();
    let core_diffs2 = blk2.uncommitted_table_diffs_ordered().unwrap();
    let mod_diffs2 = blk2.uncommitted_module_slot_diffs_ordered().unwrap();
    assert_eq!(mod_diffs2.len(), 1);
    assert_eq!(mod_diffs2[0].slot_id, TEST_V0_HOT_LOOKUP_SLOT_ID);

    let err = tv0_ship
        .tables()
        .build_block_deltas(4, sample_block_id(4, 0x44), &core_diffs2, &mod_diffs2)
        .expect_err("unregistered slot-65 mtbl row must fail closed in build_block_deltas");
    assert!(
        matches!(err, ChainError::ValidationFailed { block_num: 4, .. }),
        "unexpected error: {err:?}"
    );
    assert!(
        err.to_string().contains("no registered SHiP table encoder"),
        "{err}"
    );
}
