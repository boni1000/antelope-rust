//! Step 3 PR 2 — Dual-Lane Spring Refactor Gate Verification WITH `test_v0` Compiled In
//! (Constraint #15).
//!
//! Constructs `ProfileRegistry::new(&[&TEST_V0_MODULE])`, resolves built-in Spring specs through
//! that registry, and verifies the EXACT same pinned PR 0 golden SHA-256 digests (state, SHiP
//! deltas/traces/finality, canonical root at Alcor LIB #85, and deterministic v8 snapshot exports)
//! hold byte-identically when `test_v0` is compiled into the binary alongside `spring`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use antelope_chain::{
    ChainController, ExecutionTier, SavannaChainController, ShipBlockDeltas,
    exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState, write_ship_full_state_deltas,
};
use antelope_crypto::sha256;
use antelope_node::block_log::{BlockLog, BlockLogConfig};
use antelope_node::disk_guard::{DiskGuardConfig, OsDiskSpaceProber};
use antelope_node::genesis::{resolve_legacy_spring_genesis, seed_legacy_genesis_chain_state};
use antelope_node::ship_store::{ShipDiskStore, ShipStreamMask};
use antelope_node::ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces};
use antelope_node::{ProfileRegistry, ShipBackfillOptions, backfill_ship_with_profile};
use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcSha256Writer, SignedBlock,
};
use antelope_snapshot::{CompareOptions, SnapshotSource, summarize_snapshot};
use antelope_state::{
    ChainState, FinalizedBackend, MemBackend, NUM_STORAGE_SLOTS, ReversibleLimits, SnapshotInput,
    StorageSlot,
};
use antelope_wasm_frontend::WasmConfig;

use antelope_profile_test_v0::{TEST_V0_MODULE, TEST_V0_PROFILE_ID};

// Exact PR 0 pinned golden SHA-256 digests (must match `spring_refactor_gate.rs` and
// `spring_refactor_ship_gate.rs` identically with zero drift when `test_v0` is compiled in).
const TELOS_ACTION_MROOT_129: &str =
    "5c1c73e022ae81458615738c9ea9b4a75d138cfa028b424c42431c78642dd3cf";
const TELOS_ACTION_MROOT_130: &str =
    "f0405fda8a2d15a562b4b1405f548afa406215440d171c87e0f08f0eb07f94da";
const TELOS_STATE_SHA256: &str = "e1cdd637aa410b7cc6a3650118fa555b57d2204ed461bc95d6b8dee3cd7a59f0";
const TELOS_SHIP_DELTAS_SHA256: &str =
    "c0a01136807ce6ae28f148b6b5fb3d18bb095219c4be87df6a014d24e6a28655";
const TELOS_SHIP_TRACES_SHA256: &str =
    "4968aa524f45c43e92813d5207180c492ce378fd41d3ec528d52f3b98670cd51";
const TELOS_SHIP_FINALITY_SHA256: &str =
    "9c0efff7eb1944eff652bc89f5111d30fd4d2a188ef174f70086a188f0d36e0c";
const TELOS_SHIP_FULL_STATE_DELTAS_SHA256: &str =
    "22fb6afa25702ad6a6665ff322cc83c1e589814ed39638b924315156f866c82c";
const TELOS_V8_EXPORT_SHA256: &str =
    "eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d";

const ALCOR_1_100_SHIP_DELTAS_SHA256: &str =
    "2bcde824bfa731e6b5e52ceae37d4a6c56b899a6662766a7f56325ad6ca22a9f";
const ALCOR_1_100_SHIP_TRACES_SHA256: &str =
    "c78d26575b642a0e451b75ff4686dca6826bfe5274b1a2bc673853baaf0efd97";
const ALCOR_85_100_SHIP_FINALITY_SHA256: &str =
    "0bb2ccec744eb81500c4d77cca7f7604da6d2293e15fee24a67d69ee84ad4733";
const ALCOR_85_SPRING_CANONICAL_ROOT: &str =
    "d94594e7b57e82f8c6590ce739a0128e2bdac6ed1ee98cc653844976f7de21c5";
const ALCOR_100_V8_EXPORT_SHA256: &str =
    "675918eaeb66a6acc41bec2fa9252c865d8a107d5444d6ebc31ee2881ac46303";

const ALCOR_LEGACY_GENESIS_JSON: &str = r#"{
  "initial_timestamp": "2026-11-23T22:23:51.000",
  "initial_key": "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54",
  "initial_configuration": {
    "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
    "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
    "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
    "context_free_discount_net_usage_den": 100,
    "max_block_cpu_usage": 140000, "target_block_cpu_usage_pct": 1000,
    "max_transaction_cpu_usage": 105000, "min_transaction_cpu_usage": 100,
    "max_transaction_lifetime": 3600, "deferred_trx_expiration_window": 600,
    "max_transaction_delay": 3888000, "max_inline_action_size": 524288,
    "max_inline_action_depth": 4, "max_authority_depth": 6
  }
}"#;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .to_path_buf()
}

fn registry_with_test_v0() -> ProfileRegistry<'static> {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("register test_v0");
    assert!(
        registry
            .descriptors()
            .iter()
            .any(|d| d.profile_id == TEST_V0_PROFILE_ID),
        "test_v0 must be compiled in and registered in dual-lane Spring gate"
    );
    registry
}

fn hash_canonical_state_all_slots<B: FinalizedBackend>(state: &ChainState<B>) -> Checksum256 {
    assert_eq!(StorageSlot::ALL.len(), NUM_STORAGE_SLOTS);
    let mut h = FcSha256Writer::new();
    h.write_raw(b"ANTELOPE-SPRING-STATE-V1");
    h.write_u32(NUM_STORAGE_SLOTS as u32);
    for (slot_idx, &slot) in StorageSlot::ALL.iter().enumerate() {
        h.write_raw(b"SLOT");
        h.write_u32(slot_idx as u32);
        let mut count = 0u64;
        state
            .for_each_merged_in_slot(slot, |k, v| {
                h.write_raw(b"ROW");
                h.write_u64(k.len() as u64);
                h.write_raw(k);
                h.write_u64(v.len() as u64);
                h.write_raw(v);
                count += 1;
                Ok(())
            })
            .expect("iterate merged state slot");
        h.write_raw(b"END_SLOT");
        h.write_u64(count);
    }
    h.finalize()
}

fn hash_stream_entry(h: &mut FcSha256Writer, block_num: u32, block_id: Checksum256, bytes: &[u8]) {
    h.write_u32(block_num);
    h.write_checksum(&block_id);
    h.write_u64(bytes.len() as u64);
    h.write_raw(bytes);
}

#[test]
fn spring_gate_telos_savanna_v8_byte_identical_with_test_v0_compiled_in() {
    let registry = registry_with_test_v0();
    let (spec, resolved) = registry
        .load_and_resolve_spec(&workspace_root().join("specs/telos-testnet.toml"))
        .expect("resolve telos-testnet through test_v0-enabled registry");
    assert!(resolved.is_spring());
    assert_eq!(resolved.profile_index(), 0);

    let chain_fixtures = workspace_root().join("crates/core/antelope-chain/tests/fixtures");
    let snap_gz = chain_fixtures.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = chain_fixtures.join("telos_testnet_blocks_458494129_458494130.json");

    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).unwrap()).unwrap();
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(blocks_v["block_458494130_hex"].as_str().unwrap()).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .expect("load telos minimal v8 snapshot");
    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state).unwrap();
    ctrl.set_emit_ship_deltas(true);

    let mut deltas_h = FcSha256Writer::new();
    deltas_h.write_raw(b"ANTELOPE-SHIP-TELOS-DELTAS-V1");
    let mut traces_h = FcSha256Writer::new();
    traces_h.write_raw(b"ANTELOPE-SHIP-TELOS-TRACES-V1");
    let mut finality_h = FcSha256Writer::new();
    finality_h.write_raw(b"ANTELOPE-SHIP-TELOS-FINALITY-V1");

    let mut mroots = Vec::new();
    for raw in [&raw_129, &raw_130] {
        let block = SignedBlock::from_fc_bytes_exact(raw, "telos block").unwrap();
        let out = ctrl.apply_block_detailed(raw).expect("apply telos block");
        let bn = out.outcome.block_num;
        let bid = out.outcome.block_id;
        let header = &block.signed_header.header;
        mroots.push(out.outcome.action_mroot.to_string());
        let block_time_us = spec.timing.slot_to_timestamp_us(header.timestamp).unwrap();

        let delta_bytes = out.ship_deltas.to_ship_bytes().unwrap();
        hash_stream_entry(&mut deltas_h, bn, bid, &delta_bytes);

        let trace_bytes = pack_block_ship_traces(
            &ShipBlockTraceInputs {
                block: &block,
                block_time_us,
                prev_block_id: &header.previous,
                no_dup_deferred_id_active: ctrl.features().no_duplicate_deferred_id_enabled(),
                onblock: out.onblock_trace.as_ref(),
                onblock_extras: out.onblock_trace_extras.as_ref(),
                traces: &out.transaction_traces,
                extras: Some(&out.ship_trace_extras),
                deltas: Some(&out.ship_deltas),
            },
            false,
        )
        .expect("pack telos SHiP traces");
        hash_stream_entry(&mut traces_h, bn, bid, &trace_bytes);

        let fin_bytes = out.finality_data.to_ship_finality_data_bytes().unwrap();
        hash_stream_entry(&mut finality_h, bn, bid, &fin_bytes);
    }

    assert_eq!(mroots[0], TELOS_ACTION_MROOT_129);
    assert_eq!(mroots[1], TELOS_ACTION_MROOT_130);
    assert_eq!(
        hash_canonical_state_all_slots(ctrl.state()).to_string(),
        TELOS_STATE_SHA256
    );

    let mut snap_buf = Vec::new();
    let exp = ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut snap_buf)
        .unwrap();
    assert_eq!(exp.head_block_num, Some(458_494_130));
    assert_eq!(exp.uncompressed_sha256.to_string(), TELOS_V8_EXPORT_SHA256);

    let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    reloaded
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_buf))
        .unwrap();
    let mut full_ship_bytes = Vec::new();
    write_ship_full_state_deltas(&reloaded, 458_494_130, &mut full_ship_bytes, &mut |_, _| {})
        .expect("write full-state SHiP deltas");

    assert_eq!(deltas_h.finalize().to_string(), TELOS_SHIP_DELTAS_SHA256);
    assert_eq!(traces_h.finalize().to_string(), TELOS_SHIP_TRACES_SHA256);
    assert_eq!(
        finality_h.finalize().to_string(),
        TELOS_SHIP_FINALITY_SHA256
    );
    assert_eq!(
        sha256(&full_ship_bytes).to_string(),
        TELOS_SHIP_FULL_STATE_DELTAS_SHA256
    );
}

#[test]
fn spring_gate_alcor_handoff_ship_byte_identical_with_test_v0_compiled_in() {
    let registry = registry_with_test_v0();
    let (spec, resolved) = registry
        .load_and_resolve_spec(&workspace_root().join("specs/alcor-testnet.toml"))
        .expect("resolve alcor-testnet through test_v0-enabled registry");
    assert!(resolved.is_spring());
    assert_eq!(resolved.profile_index(), 0);

    let genesis =
        resolve_legacy_spring_genesis(ALCOR_LEGACY_GENESIS_JSON, &spec, None).expect("genesis");
    let expected_identity = resolved.persisted_identity(genesis.chain_id);

    let chain_fixtures = workspace_root().join("crates/core/antelope-chain/tests/fixtures");
    let node_fixtures = workspace_root().join("crates/node/antelope-node/tests/fixtures");
    let decode_stream = |path: PathBuf| -> Vec<SignedBlock> {
        let bytes =
            std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        let mut r = FcReader::new(&bytes);
        let mut out = Vec::new();
        while r.remaining() > 0 {
            out.push(SignedBlock::fc_decode(&mut r).expect("decode signed block"));
        }
        out
    };
    let mut blocks = decode_stream(chain_fixtures.join("alcor_legacy_blocks_1_to_33.fc"));
    blocks.extend(decode_stream(
        chain_fixtures.join("alcor_transition_blocks_34_to_86.fc"),
    ));
    blocks.extend(decode_stream(
        node_fixtures.join("alcor_genesis_blocks_87_to_100.fc"),
    ));
    assert_eq!(blocks.len(), 100);

    let tmp = tempfile::tempdir().expect("tempdir");
    let blocks_dir = tmp.path().join("blocks");
    {
        let mut log = BlockLog::open_with_config(
            &blocks_dir,
            BlockLogConfig::native_v2()
                .with_stride(100)
                .with_expected_identity(expected_identity.clone()),
        )
        .expect("open stamped BlockLog");
        for block in &blocks {
            let bn = block.block_num();
            let bid = block.block_id().expect("block_id");
            let raw = block.to_fc_bytes().expect("encode block");
            log.append_raw(bn, bid, &raw).expect("append block");
        }
    }

    let ship_dir = tmp.path().join("ship-alcor-1-100");
    backfill_ship_with_profile(
        ShipBackfillOptions {
            spec: spec.clone(),
            genesis: genesis.clone(),
            blocks_dir,
            blocks_retained_dir: None,
            ship_dir: ship_dir.clone(),
            stop_block: 100,
            engine: ExecutionTier::Wasmi,
            streams: ShipStreamMask::ALL,
            trace_debug_mode: false,
            disk_guard: DiskGuardConfig::disabled(),
        },
        Arc::new(OsDiskSpaceProber),
        resolved,
    )
    .expect("backfill Alcor #1..=#100 with test_v0 compiled in");

    let store = ShipDiskStore::open(&ship_dir).expect("reopen sealed SHiP archive");
    assert_eq!(
        ShipDiskStore::read_persisted_identity(&ship_dir).expect("read ship identity"),
        Some(expected_identity)
    );
    let mut deltas_h = FcSha256Writer::new();
    deltas_h.write_raw(b"ANTELOPE-SHIP-ALCOR-1-100-DELTAS-V1");
    let mut traces_h = FcSha256Writer::new();
    traces_h.write_raw(b"ANTELOPE-SHIP-ALCOR-1-100-TRACES-V1");
    let mut finality_h = FcSha256Writer::new();
    finality_h.write_raw(b"ANTELOPE-SHIP-ALCOR-85-100-FINALITY-V1");
    for bn in 1..=100u32 {
        let rec = store.get_block(bn).unwrap().unwrap();
        let deltas = rec.deltas.as_deref().unwrap();
        let _decoded = ShipBlockDeltas::from_ship_bytes(deltas).unwrap();
        hash_stream_entry(&mut deltas_h, bn, rec.block_id, deltas);
        hash_stream_entry(
            &mut traces_h,
            bn,
            rec.block_id,
            rec.traces.as_ref().unwrap(),
        );
        if let Some(fin) = rec.finality_data.as_ref() {
            hash_stream_entry(&mut finality_h, bn, rec.block_id, fin);
        }
    }
    assert_eq!(
        deltas_h.finalize().to_string(),
        ALCOR_1_100_SHIP_DELTAS_SHA256
    );
    assert_eq!(
        traces_h.finalize().to_string(),
        ALCOR_1_100_SHIP_TRACES_SHA256
    );
    assert_eq!(
        finality_h.finalize().to_string(),
        ALCOR_85_100_SHIP_FINALITY_SHA256
    );

    // Confirm canonical root at LIB #85 and v8 snapshot export at #100 stay identical.
    let mut db = ChainState::with_backend(Arc::new(MemBackend::new()), ReversibleLimits::default());
    seed_legacy_genesis_chain_state(&mut db, &spec, &genesis).expect("seed genesis");
    let mut legacy = LegacyReplayState::from_genesis(
        spec.clone(),
        genesis.header.timestamp,
        genesis.spring_genesis.initial_key.clone(),
    )
    .expect("legacy replay state");
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)
            .expect("legacy executor");

    let mut handoff_height = None;
    for blk in &blocks[1..] {
        let (next, _, _) = legacy
            .apply_block_with_history(&mut db, &mut executor, blk, false)
            .expect("apply legacy block");
        db.commit_irreversible_with_sync(next.last_irreversible_block_num(), false)
            .expect("commit LIB");
        legacy = next;
        if legacy.is_ready_for_savanna() {
            handoff_height = Some(blk.block_num());
            break;
        }
    }
    let handoff = handoff_height.expect("Alcor handoff");
    assert_eq!(handoff, 84);

    let mut ctrl = SavannaChainController::from_legacy_transition(
        db,
        legacy.into_savanna().expect("into savanna"),
        ExecutionTier::Wasmi,
    )
    .expect("savanna controller");
    ctrl.set_emit_ship_deltas(true);

    let mut verified_lib_85_root = false;
    for blk in &blocks[handoff as usize..] {
        let raw = blk.to_fc_bytes().unwrap();
        let out = ctrl
            .apply_block_detailed(&raw)
            .expect("apply Savanna block");
        let height = out.outcome.block_num;
        let stored = store.get_block(height).unwrap().unwrap();
        assert_eq!(
            out.ship_deltas.to_ship_bytes().unwrap(),
            stored.deltas.unwrap()
        );
        assert_eq!(
            out.finality_data.to_ship_finality_data_bytes().unwrap(),
            stored.finality_data.unwrap()
        );
        if !verified_lib_85_root && ctrl.committed_lib_block_num() == 85 {
            let finalized = ChainState::with_backend(
                Arc::clone(ctrl.state().backend()),
                ReversibleLimits::default(),
            );
            let mut img85 = Vec::new();
            let sum85 = finalized.export_to_v8_snapshot_writer(&mut img85).unwrap();
            assert_eq!(sum85.head_block_num, Some(85));
            let canonical = summarize_snapshot(
                SnapshotSource::Bytes(&img85),
                CompareOptions {
                    require_all_25_sections: true,
                    strict_code_meta: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                canonical.canonical_root_hash.to_string(),
                ALCOR_85_SPRING_CANONICAL_ROOT,
                "Alcor LIB #85 canonical state root drifted with test_v0 compiled in"
            );
            verified_lib_85_root = true;
        }
    }
    assert!(verified_lib_85_root);
    assert_eq!(ctrl.head().block_num, 100);

    let mut snap_100 = Vec::new();
    let exp_100 = ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut snap_100)
        .unwrap();
    assert_eq!(exp_100.head_block_num, Some(100));
    assert_eq!(
        exp_100.uncompressed_sha256.to_string(),
        ALCOR_100_V8_EXPORT_SHA256
    );

    // Also verify all other shipped Spring specs (`vaulta`, `jungle4`, `wax`, `wax-testnet`,
    // `telos`, `pq-devnet`) resolve cleanly to built-in Spring with `test_v0` compiled in.
    for rel in [
        "specs/vaulta.toml",
        "specs/telos.toml",
        "specs/jungle4.toml",
        "specs/wax.toml",
        "specs/wax-testnet.toml",
        "specs/pq-devnet.toml",
    ] {
        let (s, h): (ChainSpec, _) = registry
            .load_and_resolve_spec(&workspace_root().join(rel))
            .unwrap_or_else(|e| panic!("resolve {rel}: {e}"));
        assert!(h.is_spring(), "{rel}");
        assert!(s.extensions.profile_extensions.is_empty(), "{rel}");
    }
}
