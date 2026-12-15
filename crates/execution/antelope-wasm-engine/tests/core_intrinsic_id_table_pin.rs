//! Step 0 pinned invariant fixture for all 200 core `IntrinsicId` entries captured from base
//! commit `409c10e68a3b02e634d27da02866e56ca8e000b4` before any Step 3 PR 3 code edits.
//!
//! Every core `IntrinsicId` (`0..=199`: 197 Spring + 3 PQ) MUST remain 100% identical in
//! numeric ID, import name, exact WebAssembly signature, and activation gate before and after
//! Step 3 PR 3.

use antelope_wasm_engine::{
    ALL_INTRINSIC_IDS, INTRINSIC_ID_COUNT, IntrinsicId, UNKNOWN_INTRINSIC_ID, lookup_intrinsic_id,
};
use antelope_wasm_frontend::{
    FEAT_ACTION_RETURN_VALUE, FEAT_BLOCKCHAIN_PARAMETERS, FEAT_BLS_PRIMITIVES,
    FEAT_CONFIGURABLE_WASM_LIMITS, FEAT_CRYPTO_PRIMITIVES, FEAT_GENESIS, FEAT_GET_BLOCK_NUM,
    FEAT_GET_CODE_HASH, FEAT_GET_SENDER, FEAT_PREACTIVATE, FEAT_SAVANNA,
    FEAT_WTMSIG_BLOCK_SIGNATURES, WasmValType, lookup_host_signature, lookup_pq_host_signature,
};

const CORE_TABLE_FIXTURE: &str = include_str!("fixtures/core_intrinsic_id_table_409c10e6.tsv");

fn parse_val_types(spec: &str) -> Vec<WasmValType> {
    if spec.is_empty() {
        return Vec::new();
    }
    spec.split(',')
        .map(|tok| match tok {
            "I32" => WasmValType::I32,
            "I64" => WasmValType::I64,
            "F32" => WasmValType::F32,
            "F64" => WasmValType::F64,
            other => panic!("unexpected WASM value type `{other}` in pinned fixture"),
        })
        .collect()
}

fn activation_label_from_bit(feature_bit: u32) -> &'static str {
    match feature_bit {
        FEAT_GENESIS => "FEAT_GENESIS",
        FEAT_PREACTIVATE => "FEAT_PREACTIVATE",
        FEAT_GET_SENDER => "FEAT_GET_SENDER",
        FEAT_WTMSIG_BLOCK_SIGNATURES => "FEAT_WTMSIG_BLOCK_SIGNATURES",
        FEAT_ACTION_RETURN_VALUE => "FEAT_ACTION_RETURN_VALUE",
        FEAT_CONFIGURABLE_WASM_LIMITS => "FEAT_CONFIGURABLE_WASM_LIMITS",
        FEAT_BLOCKCHAIN_PARAMETERS => "FEAT_BLOCKCHAIN_PARAMETERS",
        FEAT_GET_CODE_HASH => "FEAT_GET_CODE_HASH",
        FEAT_GET_BLOCK_NUM => "FEAT_GET_BLOCK_NUM",
        FEAT_CRYPTO_PRIMITIVES => "FEAT_CRYPTO_PRIMITIVES",
        FEAT_BLS_PRIMITIVES => "FEAT_BLS_PRIMITIVES",
        FEAT_SAVANNA => "FEAT_SAVANNA",
        other => panic!("unexpected Spring feature bit 0x{other:x}"),
    }
}

#[test]
fn core_200_intrinsic_ids_match_pinned_base_409c10e6_exactly() {
    assert_eq!(INTRINSIC_ID_COUNT, 200);
    assert_eq!(ALL_INTRINSIC_IDS.len(), 200);

    let rows: Vec<&str> = CORE_TABLE_FIXTURE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(
        rows.len(),
        200,
        "pinned fixture must contain all 200 core IntrinsicId rows"
    );

    for (expected_idx, row) in rows.iter().enumerate() {
        let cols: Vec<&str> = row.split('\t').collect();
        assert_eq!(cols.len(), 5, "malformed fixture row: {row}");

        let id_raw: u16 = cols[0].parse().expect("numeric u16 id");
        let name = cols[1];
        let expected_params = parse_val_types(cols[2]);
        let expected_results = parse_val_types(cols[3]);
        let expected_activation = cols[4];

        assert_eq!(usize::from(id_raw), expected_idx);

        let intrinsic = IntrinsicId::from_u16(id_raw)
            .unwrap_or_else(|| panic!("missing IntrinsicId for raw id {id_raw}"));
        assert_eq!(ALL_INTRINSIC_IDS[expected_idx], intrinsic);
        assert_eq!(intrinsic.as_u16(), id_raw);
        assert_eq!(intrinsic.name(), name);
        assert_eq!(lookup_intrinsic_id(name), Some(intrinsic));

        if expected_idx < 197 {
            let sig = lookup_host_signature("env", name)
                .unwrap_or_else(|| panic!("missing Spring signature for `{name}`"));
            assert_eq!(sig.module, "env");
            assert_eq!(sig.name, name);
            assert_eq!(sig.params, expected_params.as_slice(), "params for {name}");
            assert_eq!(
                sig.results,
                expected_results.as_slice(),
                "results for {name}"
            );
            assert_eq!(
                activation_label_from_bit(sig.feature_bit),
                expected_activation,
                "activation for {name}"
            );
        } else {
            let sig = lookup_pq_host_signature("env", name)
                .unwrap_or_else(|| panic!("missing PQ signature for `{name}`"));
            assert_eq!(sig.module, "env");
            assert_eq!(sig.name, name);
            assert_eq!(sig.params, expected_params.as_slice(), "params for {name}");
            assert_eq!(
                sig.results,
                expected_results.as_slice(),
                "results for {name}"
            );
            assert_eq!(expected_activation, "PQ_SIGNATURES");
        }
    }

    assert_eq!(IntrinsicId::from_u16(200), None);
    assert_eq!(IntrinsicId::from_u16(UNKNOWN_INTRINSIC_ID), None);
}

#[test]
fn host_function_registry_builtin_preserves_pinned_200_core_ids_and_sorts_extensions() {
    use antelope_wasm_engine::{
        BUILTIN_HOST_FUNCTION_COUNT, HostActivation, HostFunctionOwnership, HostFunctionRegistry,
    };

    let reg = HostFunctionRegistry::builtin();
    assert_eq!(reg.len(), BUILTIN_HOST_FUNCTION_COUNT);
    assert_eq!(reg.len(), 211);

    let rows: Vec<&str> = CORE_TABLE_FIXTURE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(rows.len(), 200);

    for (expected_idx, row) in rows.iter().enumerate() {
        let cols: Vec<&str> = row.split('\t').collect();
        let id_raw: u16 = cols[0].parse().expect("numeric u16 id");
        let name = cols[1];
        let expected_params = parse_val_types(cols[2]);
        let expected_results = parse_val_types(cols[3]);
        let expected_activation = cols[4];

        let entry = &reg.entries()[expected_idx];
        assert_eq!(entry.id.as_u16(), id_raw);
        assert_eq!(entry.name, name);
        assert_eq!(entry.params, expected_params);
        assert_eq!(entry.results, expected_results);
        assert_eq!(entry.ownership, HostFunctionOwnership::Core);
        assert_eq!(reg.lookup_id(name), Some(entry.id));

        let actual_act_label = match entry.activation {
            HostActivation::SpringGenesis => "FEAT_GENESIS",
            HostActivation::SpringPreactivateFeature => "FEAT_PREACTIVATE",
            HostActivation::SpringGetSender => "FEAT_GET_SENDER",
            HostActivation::SpringWtmsigBlockSignatures => "FEAT_WTMSIG_BLOCK_SIGNATURES",
            HostActivation::SpringActionReturnValue => "FEAT_ACTION_RETURN_VALUE",
            HostActivation::SpringConfigurableWasmLimits => "FEAT_CONFIGURABLE_WASM_LIMITS",
            HostActivation::SpringBlockchainParameters => "FEAT_BLOCKCHAIN_PARAMETERS",
            HostActivation::SpringGetCodeHash => "FEAT_GET_CODE_HASH",
            HostActivation::SpringGetBlockNum => "FEAT_GET_BLOCK_NUM",
            HostActivation::SpringCryptoPrimitives => "FEAT_CRYPTO_PRIMITIVES",
            HostActivation::SpringBlsPrimitives => "FEAT_BLS_PRIMITIVES",
            HostActivation::SpringSavanna => "FEAT_SAVANNA",
            HostActivation::PqSignatures => "PQ_SIGNATURES",
            other => panic!("unexpected core activation {other:?} for {name}"),
        };
        assert_eq!(
            actual_act_label, expected_activation,
            "activation for {name}"
        );
    }

    // All remaining built-in extension entries (200..211) are strictly sorted by name.
    for pair in reg.entries()[200..].windows(2) {
        assert!(pair[0].name < pair[1].name);
        assert_eq!(pair[0].id.as_u16() + 1, pair[1].id.as_u16());
        assert_eq!(pair[0].ownership, HostFunctionOwnership::BuiltinExtension);
    }
    assert_eq!(
        reg.entries()[210].ownership,
        HostFunctionOwnership::BuiltinExtension
    );
}
