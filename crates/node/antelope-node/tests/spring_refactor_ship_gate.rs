//! Step 3 PR 0 — Pinned Byte-Identical Spring Refactor SHiP Gate Suite (Node Layer).
//!
//! Captures and enforces exact SHA-256 golden digests across unmodified Spring `main`
//! (`5ceedf05f3352ced617e1056741343989ef17089`) for node-layer SHiP deltas, traces,
//! finality data, and deterministic Spring v8 snapshot exports across:
//! 1. **Telos Testnet Savanna v8 (`#458,494,129..=#458,494,130`):** real minimal v8 snapshot +
//!    real BLS12-381 finalized blocks -> SHiP `pack_deltas()`, `pack_block_ship_traces()`
//!    (non-debug deterministic mode), `finality_data_t`, full-state SHiP snapshot deltas,
//!    and byte-identical v8 snapshot export parity with `antelope-chain`.
//! 2. **Alcor Legacy-to-Savanna Handoff (`#1..=#100`):** real `alcor_legacy_blocks_1_to_33.fc` +
//!    `alcor_transition_blocks_34_to_86.fc` + `alcor_genesis_blocks_87_to_100.fc` replayed
//!    through `antelope_node::backfill_ship` into a sealed native-v2 `ShipDiskStore` ->
//!    exact SHA-256 of SHiP deltas (`#1..=#100`), SHiP traces (`#1..=#100`), Savanna
//!    finality data (`#85..=#100`), live Spring `v1.2.2-alcor-testnet.5` canonical state root
//!    at LIB `#85`, and deterministic v8 snapshot export at `#100`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use antelope_chain::{
    ChainController, ExecutionTier, SavannaChainController, ShipBlockDeltas,
    exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState, write_ship_full_state_deltas,
};
use antelope_crypto::sha256;
use antelope_node::{
    ShipBackfillOptions, backfill_ship,
    block_log::{BlockLog, BlockLogConfig},
    disk_guard::DiskGuardConfig,
    genesis::{resolve_legacy_spring_genesis, seed_legacy_genesis_chain_state},
    ship_store::{ShipDiskStore, ShipStreamMask},
    ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces},
};
use antelope_primitives::{
    ChainSpec, Checksum256, FcDecode, FcEncode, FcReader, FcSha256Writer, SignedBlock,
};
use antelope_snapshot::{CompareOptions, SnapshotSource, summarize_snapshot};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SnapshotInput};
use antelope_wasm_frontend::WasmConfig;

// =============================================================================
// Pinned Golden SHA-256 Digests (captured from unmodified main 5ceedf05f335)
// =============================================================================

// 1. Telos Testnet Savanna v8 SHiP streams (#458,494,129..=#458,494,130)
const TELOS_SHIP_DELTAS_SHA256: &str =
    "c0a01136807ce6ae28f148b6b5fb3d18bb095219c4be87df6a014d24e6a28655";
const TELOS_SHIP_TRACES_SHA256: &str =
    "4968aa524f45c43e92813d5207180c492ce378fd41d3ec528d52f3b98670cd51";
const TELOS_SHIP_FINALITY_SHA256: &str =
    "9c0efff7eb1944eff652bc89f5111d30fd4d2a188ef174f70086a188f0d36e0c";
const TELOS_SHIP_FULL_STATE_DELTAS_SHA256: &str =
    "22fb6afa25702ad6a6665ff322cc83c1e589814ed39638b924315156f866c82c";
// Must stay byte-identical to `TELOS_V8_EXPORT_SHA256` in `antelope-chain`'s gate!
const TELOS_V8_EXPORT_SHA256: &str =
    "eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d";

// 2. Alcor Legacy-to-Savanna Handoff SHiP streams (#1..=#100)
const ALCOR_1_100_SHIP_DELTAS_SHA256: &str =
    "2bcde824bfa731e6b5e52ceae37d4a6c56b899a6662766a7f56325ad6ca22a9f";
const ALCOR_1_100_SHIP_TRACES_SHA256: &str =
    "c78d26575b642a0e451b75ff4686dca6826bfe5274b1a2bc673853baaf0efd97";
const ALCOR_85_100_SHIP_FINALITY_SHA256: &str =
    "0bb2ccec744eb81500c4d77cca7f7604da6d2293e15fee24a67d69ee84ad4733";
// Independently verified against live Spring `v1.2.2-alcor-testnet.5` at LIB #85.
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

fn load_spec(rel: &str) -> ChainSpec {
    ChainSpec::from_toml_file(workspace_root().join(rel)).expect("load chain spec")
}

fn hash_stream_entry(h: &mut FcSha256Writer, block_num: u32, block_id: Checksum256, bytes: &[u8]) {
    h.write_u32(block_num);
    h.write_checksum(&block_id);
    h.write_u64(bytes.len() as u64);
    h.write_raw(bytes);
}

#[test]
fn ship_gate_telos_testnet_savanna_v8() {
    let spec = load_spec("specs/telos-testnet.toml");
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

    for raw in [&raw_129, &raw_130] {
        let block = SignedBlock::from_fc_bytes_exact(raw, "telos block").unwrap();
        let out = ctrl.apply_block_detailed(raw).expect("apply telos block");
        let bn = out.outcome.block_num;
        let bid = out.outcome.block_id;
        let header = &block.signed_header.header;
        let block_time_us = spec.timing.slot_to_timestamp_us(header.timestamp).unwrap();

        let delta_bytes = out.ship_deltas.to_ship_bytes().unwrap();
        let decoded = ShipBlockDeltas::from_ship_bytes(&delta_bytes).unwrap();
        assert_eq!(decoded.tables, out.ship_deltas.tables);
        assert!(!decoded.tables.is_empty());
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

    // Export v8 snapshot at #458,494,130, reload into finalized state, and stream full-state SHiP deltas!
    let mut snap_buf = Vec::new();
    let exp = ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut snap_buf)
        .unwrap();
    assert_eq!(exp.head_block_num, Some(458_494_130));
    assert_eq!(sha256(&snap_buf), exp.uncompressed_sha256);

    let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    reloaded
        .load_from_v8_snapshot(SnapshotInput::Bytes(&snap_buf))
        .unwrap();
    let mut reexp_buf = Vec::new();
    let reexp = reloaded
        .export_to_v8_snapshot_writer(&mut reexp_buf)
        .unwrap();
    assert_eq!(reexp.uncompressed_sha256, exp.uncompressed_sha256);
    assert_eq!(reexp_buf, snap_buf);

    let mut full_ship_bytes = Vec::new();
    let full_sum =
        write_ship_full_state_deltas(&reloaded, 458_494_130, &mut full_ship_bytes, &mut |_, _| {})
            .expect("write full-state SHiP deltas");
    assert_eq!(full_sum.uncompressed_bytes, full_ship_bytes.len() as u64);
    let decoded_full = ShipBlockDeltas::from_ship_bytes(&full_ship_bytes).unwrap();
    assert!(!decoded_full.tables.is_empty());

    let deltas_sha = deltas_h.finalize();
    let traces_sha = traces_h.finalize();
    let finality_sha = finality_h.finalize();
    let full_state_sha = sha256(&full_ship_bytes);

    assert_eq!(deltas_sha.to_string(), TELOS_SHIP_DELTAS_SHA256);
    assert_eq!(traces_sha.to_string(), TELOS_SHIP_TRACES_SHA256);
    assert_eq!(finality_sha.to_string(), TELOS_SHIP_FINALITY_SHA256);
    assert_eq!(
        full_state_sha.to_string(),
        TELOS_SHIP_FULL_STATE_DELTAS_SHA256
    );
    assert_eq!(exp.uncompressed_sha256.to_string(), TELOS_V8_EXPORT_SHA256);
}

fn load_alcor_1_to_100_blocks() -> Vec<SignedBlock> {
    let mut blocks = Vec::new();
    for bytes in [
        include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        )
        .as_slice(),
        include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        )
        .as_slice(),
        include_bytes!("fixtures/alcor_genesis_blocks_87_to_100.fc").as_slice(),
    ] {
        let mut reader = FcReader::new(bytes);
        while reader.remaining() != 0 {
            blocks.push(SignedBlock::fc_decode(&mut reader).expect("decode alcor block"));
        }
    }
    assert_eq!(blocks.len(), 100);
    blocks
}

#[test]
fn ship_gate_alcor_legacy_to_savanna_1_to_100() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spec = load_spec("specs/alcor-testnet.toml");
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_LEGACY_GENESIS_JSON, &spec, None).expect("genesis");
    let blocks = load_alcor_1_to_100_blocks();

    // 1. Write finalized native-v2 BlockLog (#1..=#100) and run real node-layer `backfill_ship`.
    let blocks_dir = tmp.path().join("blocks");
    {
        let mut log =
            BlockLog::open_with_config(&blocks_dir, BlockLogConfig::native_v2().with_stride(100))
                .expect("open BlockLog");
        for blk in &blocks {
            let raw = blk.to_fc_bytes().unwrap();
            log.append_raw_with_sync(blk.block_num(), blk.block_id().unwrap(), &raw, false)
                .unwrap();
        }
        log.sync_all().unwrap();
    }

    let ship_dir = tmp.path().join("ship");
    backfill_ship(ShipBackfillOptions {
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
    })
    .expect("backfill_ship Alcor #1..=#100");

    // 2. Read back every block from sealed ShipDiskStore and pin exact SHA-256 digests!
    let store = ShipDiskStore::open(&ship_dir).expect("open sealed ShipDiskStore");
    let mut deltas_h = FcSha256Writer::new();
    deltas_h.write_raw(b"ANTELOPE-SHIP-ALCOR-1-100-DELTAS-V1");
    let mut traces_h = FcSha256Writer::new();
    traces_h.write_raw(b"ANTELOPE-SHIP-ALCOR-1-100-TRACES-V1");
    let mut finality_h = FcSha256Writer::new();
    finality_h.write_raw(b"ANTELOPE-SHIP-ALCOR-85-100-FINALITY-V1");

    for height in 1u32..=100 {
        let rec = store
            .get_block(height)
            .unwrap()
            .unwrap_or_else(|| panic!("missing SHiP block #{height}"));
        assert_eq!(rec.block_num, height);
        assert_eq!(
            rec.block_id,
            blocks[height as usize - 1].block_id().unwrap()
        );
        assert!(rec.raw_block.is_some());

        let deltas = rec.deltas.as_deref().expect("SHiP deltas present");
        let _decoded = ShipBlockDeltas::from_ship_bytes(deltas)
            .unwrap_or_else(|e| panic!("SHiP delta round-trip failed at #{height}: {e}"));
        hash_stream_entry(&mut deltas_h, height, rec.block_id, deltas);

        let traces = rec.traces.as_deref().expect("SHiP traces present");
        hash_stream_entry(&mut traces_h, height, rec.block_id, traces);

        if height < 85 {
            assert!(
                rec.finality_data.is_none(),
                "pre-Savanna block #{height} must not carry finality_data"
            );
        } else {
            let fin = rec
                .finality_data
                .as_deref()
                .unwrap_or_else(|| panic!("proper Savanna block #{height} missing finality_data"));
            hash_stream_entry(&mut finality_h, height, rec.block_id, fin);
        }
    }

    // 3. Replay Alcor #1..=#100 in-memory to verify live Spring canonical root at LIB #85,
    //    exact SHiP stream parity on #85..=#100 against sealed ShipDiskStore, and deterministic
    //    v8 snapshot export + round-trip parity at #100!
    let mut db = ChainState::with_backend(Arc::new(MemBackend::new()), ReversibleLimits::default());
    seed_legacy_genesis_chain_state(&mut db, &spec, &genesis).unwrap();
    let mut legacy = LegacyReplayState::from_genesis(
        spec.clone(),
        genesis.header.timestamp,
        genesis.spring_genesis.initial_key.clone(),
    )
    .unwrap();
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();

    let mut handoff_height = None;
    for blk in &blocks[1..] {
        let (next, _, _) = legacy
            .apply_block_with_history(&mut db, &mut executor, blk, false)
            .unwrap();
        db.commit_irreversible_with_sync(next.last_irreversible_block_num(), false)
            .unwrap();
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
        legacy.into_savanna().unwrap(),
        ExecutionTier::Wasmi,
    )
    .unwrap();
    ctrl.set_emit_ship_deltas(true);

    let mut verified_lib_85_root = false;
    for blk in &blocks[handoff as usize..] {
        let raw = blk.to_fc_bytes().unwrap();
        let out = ctrl.apply_block_detailed(&raw).unwrap();
        let height = out.outcome.block_num;

        // Cross-check live Savanna SHiP bytes against sealed `ShipDiskStore`!
        let stored = store.get_block(height).unwrap().unwrap();
        assert_eq!(
            out.ship_deltas.to_ship_bytes().unwrap(),
            stored.deltas.unwrap(),
            "live vs backfill SHiP deltas mismatch at #{height}"
        );
        assert_eq!(
            out.finality_data.to_ship_finality_data_bytes().unwrap(),
            stored.finality_data.unwrap(),
            "live vs backfill SHiP finality_data mismatch at #{height}"
        );

        // At block #87, committed LIB reaches #85: verify exact live Spring v1.2.2 canonical root!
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
                "Alcor LIB #85 canonical snapshot root diverged from Spring v1.2.2"
            );
            verified_lib_85_root = true;
        }
    }
    assert!(verified_lib_85_root);
    assert_eq!(ctrl.head().block_num, 100);

    // Export deterministic v8 snapshot at head #100 and verify byte-identical reload -> re-export!
    let mut img100 = Vec::new();
    let exp100 = ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut img100)
        .unwrap();
    assert_eq!(exp100.head_block_num, Some(100));
    assert_eq!(sha256(&img100), exp100.uncompressed_sha256);

    let mut reloaded100 = ChainState::new_in_memory(ReversibleLimits::default());
    reloaded100
        .load_from_v8_snapshot(SnapshotInput::Bytes(&img100))
        .unwrap();
    let mut reimg100 = Vec::new();
    let reexp100 = reloaded100
        .export_to_v8_snapshot_writer(&mut reimg100)
        .unwrap();
    assert_eq!(reexp100.uncompressed_sha256, exp100.uncompressed_sha256);
    assert_eq!(reimg100, img100);

    let deltas_sha = deltas_h.finalize();
    let traces_sha = traces_h.finalize();
    let finality_sha = finality_h.finalize();

    assert_eq!(deltas_sha.to_string(), ALCOR_1_100_SHIP_DELTAS_SHA256);
    assert_eq!(traces_sha.to_string(), ALCOR_1_100_SHIP_TRACES_SHA256);
    assert_eq!(finality_sha.to_string(), ALCOR_85_100_SHIP_FINALITY_SHA256);
    assert_eq!(
        exp100.uncompressed_sha256.to_string(),
        ALCOR_100_V8_EXPORT_SHA256
    );
}
