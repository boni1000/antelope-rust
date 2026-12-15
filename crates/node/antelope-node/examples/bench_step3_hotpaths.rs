//! Step 3 PR 0 — Hot-Path Benchmark Harness & Noise-Band Baseline Recorder.
//!
//! Benchmarks the exact six hot paths targeted by the Step 3 profile-module refactor
//! using fixed deterministic workload seeds (zero randomness across runs):
//!
//! 1. `host_call_by_id`          — built-in `IntrinsicId` dispatch (`HostRuntime::dispatch_id`)
//! 2. `extension_intrinsic_call` — extension dispatch via `lookup_crypto_extension` (`HostRuntime::dispatch("ed25519_verify", ...)`)
//! 3. `per_tx_apply`             — full Spring transaction apply & receipt construction (`SavannaChainController::apply_block_detailed`)
//! 4. `state_point_lookup`       — `ChainState::kv_get` / `FinalizedBackend::get` point lookups on populated state
//! 5. `ship_delta_build`         — SHiP 19-table delta encoding across `SHIP_TABLE_ORDER` + wire packing
//! 6. `snapshot_export`          — deterministic 25-section Spring v8 snapshot export (`export_to_v8_snapshot_writer`)
//!
//! Usage:
//! ```text
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 15 --json-out baseline.json
//!
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 15 --compare baseline.json
//! ```

use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier,
    ProduceBlockRequest, ProtocolFeature, SHIP_TABLE_ORDER, SavannaChainController,
    build_ship_block_deltas_ordered, eos_percent, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_host::{HostBackend, HostRuntime, InMemoryHostBackend, IntrinsicId};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedBlock, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
};
use antelope_state::{
    ChainState, Float64Key, Float128Key, Key256, MemBackend, OrderedTableDiff, ReversibleLimits,
    SnapshotInput,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GeneratedTransactionRow,
        GlobalPropertyRow, PermissionLinkRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow,
        ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_ALL, whitelisted_intrinsics_for_mask};
use anyhow::{Context, Result, bail};
use clap::Parser;
use serde::{Deserialize, Serialize};

// =============================================================================
// CLI & Serializable Report Schema
// =============================================================================

#[derive(Debug, Parser)]
#[command(
    name = "bench_step3_hotpaths",
    about = "Step 3 PR 0 deterministic hot-path benchmark harness with noise-band comparison"
)]
struct Cli {
    /// Number of untimed warmup trials executed before measurement.
    #[arg(long, default_value_t = 5)]
    warmup: usize,
    /// Number of independent measured trials per benchmark.
    #[arg(long, default_value_t = 15)]
    trials: usize,
    /// Optional path to write the JSON benchmark report.
    #[arg(long)]
    json_out: Option<PathBuf>,
    /// Optional baseline JSON report to compare against (exits non-zero on regression > noise_band_pct).
    #[arg(long)]
    compare: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchReport {
    schema_version: u32,
    build_profile: String,
    os: String,
    arch: String,
    warmup: usize,
    trials: usize,
    benchmarks: Vec<BenchStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchStats {
    name: String,
    description: String,
    ops_per_trial: u64,
    median_ns_per_op: f64,
    min_ns_per_op: f64,
    p25_ns_per_op: f64,
    p75_ns_per_op: f64,
    p95_ns_per_op: f64,
    max_ns_per_op: f64,
    mean_ns_per_op: f64,
    stddev_ns_per_op: f64,
    iqr_pct: f64,
    cv_pct: f64,
    noise_band_pct: f64,
}

fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    assert!(!sorted.is_empty());
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = q.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let frac = pos - lo as f64;
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

fn compute_stats(
    name: &str,
    description: &str,
    ops_per_trial: u64,
    samples_ns_per_op: &[f64],
) -> BenchStats {
    assert!(!samples_ns_per_op.is_empty());
    let mut sorted = samples_ns_per_op.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));

    let n = sorted.len() as f64;
    let mean = sorted.iter().sum::<f64>() / n;
    let variance = if sorted.len() > 1 {
        sorted.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0)
    } else {
        0.0
    };
    let stddev = variance.sqrt();
    let min_v = sorted[0];
    let max_v = sorted[sorted.len() - 1];
    let p25 = percentile_sorted(&sorted, 0.25);
    let median = percentile_sorted(&sorted, 0.50);
    let p75 = percentile_sorted(&sorted, 0.75);
    let p95 = percentile_sorted(&sorted, 0.95);
    let iqr_pct = if median > 0.0 {
        ((p75 - p25) / median) * 100.0
    } else {
        0.0
    };
    let cv_pct = if mean > 0.0 {
        (stddev / mean) * 100.0
    } else {
        0.0
    };
    let noise_band_pct = (2.0 * iqr_pct).max(3.0);

    BenchStats {
        name: name.to_owned(),
        description: description.to_owned(),
        ops_per_trial,
        median_ns_per_op: median,
        min_ns_per_op: min_v,
        p25_ns_per_op: p25,
        p75_ns_per_op: p75,
        p95_ns_per_op: p95,
        max_ns_per_op: max_v,
        mean_ns_per_op: mean,
        stddev_ns_per_op: stddev,
        iqr_pct,
        cv_pct,
        noise_band_pct,
    }
}

fn run_trials<F>(
    name: &str,
    description: &str,
    ops_per_trial: u64,
    warmup: usize,
    trials: usize,
    mut trial_fn: F,
) -> BenchStats
where
    F: FnMut() -> u64,
{
    for _ in 0..warmup {
        black_box(trial_fn());
    }
    let mut samples = Vec::with_capacity(trials);
    for _ in 0..trials {
        let elapsed_ns = trial_fn();
        samples.push(elapsed_ns as f64 / ops_per_trial as f64);
    }
    compute_stats(name, description, ops_per_trial, &samples)
}

// =============================================================================
// Deterministic SplitMix64 PRNG (Fixed Seeds, Zero External Entropy)
// =============================================================================

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_words(&mut self, buf: &mut [u8]) {
        for idx in 0..(buf.len() / 8) {
            let start = idx * 8;
            buf[start..start + 8].copy_from_slice(&self.next_u64().to_le_bytes());
        }
    }
}

// =============================================================================
// Minimal Hand-Encoded WebAssembly 1.0 MVP Contract (Zero `wat` Dev-Dep)
// =============================================================================

const WASM_HEADER: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
const TY_I32: u8 = 0x7F;
const TY_I64: u8 = 0x7E;

fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_leb_u32(wasm, body.len() as u32);
    wasm.extend_from_slice(body);
}

fn push_func_type(sec: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    sec.push(0x60);
    push_leb_u32(sec, params.len() as u32);
    sec.extend_from_slice(params);
    push_leb_u32(sec, results.len() as u32);
    sec.extend_from_slice(results);
}

fn push_import_func(sec: &mut Vec<u8>, module: &str, name: &str, type_idx: u32) {
    push_str(sec, module);
    push_str(sec, name);
    sec.push(0x00); // func import
    push_leb_u32(sec, type_idx);
}

/// Builds a valid MVP WASM contract for `per_tx_apply`:
/// - Reads 32-byte action data into memory offset 64 (`pk` = u64 at offset 64).
/// - Looks up `db_find_i64(recv, recv, act, pk)`.
/// - Inserts (`db_store_i64`) if missing, otherwise updates (`db_update_i64`).
/// - Sets 8-byte `set_action_return_value(64, 8)`.
fn build_kv_upsert_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    // Section 1: Types
    let mut types = Vec::new();
    push_leb_u32(&mut types, 6);
    push_func_type(&mut types, &[TY_I32, TY_I32], &[TY_I32]); // 0: read_action_data
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]); // 1: db_find_i64
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    ); // 2: db_store_i64
    push_func_type(&mut types, &[TY_I32, TY_I64, TY_I32, TY_I32], &[]); // 3: db_update_i64
    push_func_type(&mut types, &[TY_I32, TY_I32], &[]); // 4: set_action_return_value
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]); // 5: apply
    push_section(&mut wasm, 1, &types);

    // Section 2: Imports (indices 0..=4)
    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 5);
    push_import_func(&mut imports, "env", "read_action_data", 0);
    push_import_func(&mut imports, "env", "db_find_i64", 1);
    push_import_func(&mut imports, "env", "db_store_i64", 2);
    push_import_func(&mut imports, "env", "db_update_i64", 3);
    push_import_func(&mut imports, "env", "set_action_return_value", 4);
    push_section(&mut wasm, 2, &imports);

    // Section 3: Functions (func 5 = apply -> type 5)
    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 5);
    push_section(&mut wasm, 3, &funcs);

    // Section 5: Memory (min=1, max=1 page)
    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x01); // flags: has max
    push_leb_u32(&mut mem, 1);
    push_leb_u32(&mut mem, 1);
    push_section(&mut wasm, 5, &mem);

    // Section 7: Exports ("memory" = mem 0, "apply" = func 5)
    let mut exports = Vec::new();
    push_leb_u32(&mut exports, 2);
    push_str(&mut exports, "memory");
    exports.push(0x02);
    push_leb_u32(&mut exports, 0);
    push_str(&mut exports, "apply");
    exports.push(0x00);
    push_leb_u32(&mut exports, 5);
    push_section(&mut wasm, 7, &exports);

    // Section 10: Code (func 5 body)
    // Params: 0=recv(i64), 1=code(i64), 2=act(i64)
    // Locals: 3=itr(i32), 4=pk(i64)
    let mut body = Vec::new();
    push_leb_u32(&mut body, 2); // 2 local groups
    push_leb_u32(&mut body, 1);
    body.push(TY_I32);
    push_leb_u32(&mut body, 1);
    body.push(TY_I64);

    // drop(read_action_data(32, 32))
    body.extend_from_slice(&[0x41, 0x20, 0x41, 0x20, 0x10, 0x00, 0x1A]);
    // local.set 4 (i64.load align=3 offset=0 (i32.const 32))
    body.extend_from_slice(&[0x41, 0x20, 0x29, 0x03, 0x00, 0x21, 0x04]);
    // local.set 3 (db_find_i64(recv, recv, act, pk))
    body.extend_from_slice(&[
        0x20, 0x00, 0x20, 0x00, 0x20, 0x02, 0x20, 0x04, 0x10, 0x01, 0x21, 0x03,
    ]);
    // if (i32.lt_s(itr, 0))
    body.extend_from_slice(&[0x20, 0x03, 0x41, 0x00, 0x48, 0x04, 0x40]);
    //   drop(db_store_i64(recv, act, recv, pk, 32, 32))
    body.extend_from_slice(&[
        0x20, 0x00, 0x20, 0x02, 0x20, 0x00, 0x20, 0x04, 0x41, 0x20, 0x41, 0x20, 0x10, 0x02, 0x1A,
    ]);
    // else
    body.push(0x05);
    //   db_update_i64(itr, recv, 32, 32)
    body.extend_from_slice(&[0x20, 0x03, 0x20, 0x00, 0x41, 0x20, 0x41, 0x20, 0x10, 0x03]);
    // end
    body.push(0x0B);
    // set_action_return_value(32, 8)
    body.extend_from_slice(&[0x41, 0x20, 0x41, 0x08, 0x10, 0x04]);
    // end func
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

// =============================================================================
// Benchmark 1: `host_call_by_id` (dispatch.rs:164)
// =============================================================================

fn bench_host_call_by_id(warmup: usize, trials: usize) -> BenchStats {
    let contract = n("benchhost");
    let scope = n("benchhost");
    let table = n("items");
    let mut backend = InMemoryHostBackend::new(contract);
    for pk in 0u64..64 {
        let val = [pk as u8; 32];
        backend
            .db_store_i64(scope, table, contract, pk, &val)
            .expect("seed host kv row");
    }
    let mut rt = HostRuntime::new(backend);
    let mut mem = vec![0u8; 65_536];
    for (i, b) in mem[64..128].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }

    // 4 built-in IntrinsicId calls per loop step: CurrentTime, DbFindI64, DbGetI64, Sha256(64B).
    const ITERS: u64 = 250_000;
    const OPS_PER_TRIAL: u64 = ITERS * 4;

    run_trials(
        "host_call_by_id",
        "Built-in IntrinsicId host dispatch (CurrentTime + DbFindI64 + DbGetI64 + Sha256(64B))",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            let t0 = Instant::now();
            let mut acc = 0u64;
            for i in 0..ITERS {
                let pk = i & 63;
                let t = rt
                    .dispatch_id(IntrinsicId::CurrentTime, &[], None)
                    .unwrap()
                    .unwrap();
                let itr = rt
                    .dispatch_id(
                        IntrinsicId::DbFindI64,
                        &[contract.as_u64(), scope.as_u64(), table.as_u64(), pk],
                        None,
                    )
                    .unwrap()
                    .unwrap();
                let sz = rt
                    .dispatch_id(IntrinsicId::DbGetI64, &[itr, 256, 32], Some(&mut mem))
                    .unwrap()
                    .unwrap();
                let _ = rt
                    .dispatch_id(IntrinsicId::Sha256, &[64, 64, 512], Some(&mut mem))
                    .unwrap();
                acc = acc
                    .wrapping_add(t)
                    .wrapping_add(itr)
                    .wrapping_add(sz)
                    .wrapping_add(u64::from(mem[512]));
            }
            black_box(acc);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Benchmark 2: `extension_intrinsic_call` (dispatch.rs:79 -> lookup_crypto_extension)
// =============================================================================

fn bench_extension_intrinsic_call(warmup: usize, trials: usize) -> BenchStats {
    // Public RFC 8032 section 7.1 TEST 2 vector (zero private key material).
    let msg = hex::decode("72").unwrap();
    let sig = hex::decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .unwrap();
    let pubkey =
        hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap();

    let mut mem = vec![0u8; 65_536];
    let msg_ptr = 64u64;
    let sig_ptr = 128u64;
    let pub_ptr = 256u64;
    mem[msg_ptr as usize..msg_ptr as usize + msg.len()].copy_from_slice(&msg);
    mem[sig_ptr as usize..sig_ptr as usize + sig.len()].copy_from_slice(&sig);
    mem[pub_ptr as usize..pub_ptr as usize + pubkey.len()].copy_from_slice(&pubkey);
    let args = [
        msg_ptr,
        msg.len() as u64,
        sig_ptr,
        sig.len() as u64,
        pub_ptr,
        pubkey.len() as u64,
    ];

    let backend = InMemoryHostBackend::new(n("benchext"));
    let mut rt = HostRuntime::new(backend).with_modern_crypto_v1(true);
    // Sanity check before timing.
    assert_eq!(
        rt.dispatch("ed25519_verify", &args, Some(&mut mem))
            .unwrap(),
        Some(0)
    );

    const OPS_PER_TRIAL: u64 = 1_500;

    run_trials(
        "extension_intrinsic_call",
        "Extension intrinsic via HostRuntime::dispatch -> lookup_crypto_extension (ed25519_verify)",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            let t0 = Instant::now();
            let mut acc = 0u64;
            for _ in 0..OPS_PER_TRIAL {
                let rc = rt
                    .dispatch(
                        black_box("ed25519_verify"),
                        black_box(&args),
                        Some(&mut mem),
                    )
                    .unwrap()
                    .unwrap();
                acc = acc.wrapping_add(rc);
            }
            black_box(acc);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Shared Savanna Fixture Builder for Benchmarks 3, 5, and 6
// =============================================================================

fn bench_spec() -> ChainSpec {
    ChainSpec {
        network: antelope_primitives::NetworkSpec {
            name: "step3-bench".to_owned(),
            chain_id: sha256(b"antelope-step3-pr0-hotpath-bench-chain-id"),
        },
        timing: TimingSpec::ANTELOPE_500MS,
        identity: antelope_primitives::IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: Default::default(),
    }
}

fn bench_producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x53u8; 32]).unwrap()
}

fn build_savanna_bench_state(spec: &ChainSpec, wasm_code: &[u8]) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let key = bench_producer_key();
    let genesis_slot = BlockSlot(2_000_000);
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: genesis_slot,
        producer: EOSIO_ACCOUNT,
        schedule_version: 1 << 31,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 1,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
        ..Default::default()
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "bench-fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x61; 32]).unwrap())
                .unwrap(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: genesis_slot,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let all_digests: Vec<Checksum256> = ProtocolFeature::ALL
        .into_iter()
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                genesis_slot,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut w).unwrap();
    genesis_header.fc_encode(&mut w).unwrap();
    Some(all_digests.clone()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, genesis_slot)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    genesis_slot.fc_encode(&mut w).unwrap();
    Some(valid).fc_encode(&mut w).unwrap();
    state.set_block_state_raw(w.into_bytes()).unwrap();

    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: genesis_id.0,
            },
        )
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: all_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
                target_block_net_usage_pct: 1_000,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                net_usage_leeway: 500,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                target_block_cpu_usage_pct: 1_000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3_600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .unwrap();

    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: 172_800,
        account_net_usage_average_window: 172_800,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
            ..Default::default()
        })
        .unwrap();

    let code_hash = sha256(wasm_code).0;
    state
        .put_code(&CodeRow {
            code_hash,
            code: wasm_code.to_vec(),
            code_ref_count: 1,
            first_block_used: 1,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();

    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: key.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    for (acct, ch, privileged) in [
        (EOSIO_ACCOUNT, [0u8; 32], true),
        (n("eosio.prods"), [0u8; 32], false),
        (n("benchacct"), code_hash, false),
    ] {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: genesis_slot.as_u32(),
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: u64::from(ch != [0u8; 32]),
                abi_sequence: 0,
                code_hash: ch,
                last_code_update: 0,
                flags: if privileged {
                    ACCOUNT_FLAG_PRIVILEGED
                } else {
                    0
                },
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                cpu_usage: UsageAccumulator::default(),
                net_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();
    }

    state.flush_uncommitted_to_finalized().unwrap();
    state
}

// =============================================================================
// Benchmark 3: `per_tx_apply` (full Spring transaction apply & receipt construction)
// =============================================================================

fn bench_per_tx_apply(warmup: usize, trials: usize) -> BenchStats {
    let spec = bench_spec();
    let wasm = build_kv_upsert_wasm();
    let init_state = build_savanna_bench_state(&spec, &wasm);

    let mut base_snap = Vec::new();
    init_state
        .export_to_v8_snapshot_writer(&mut base_snap)
        .unwrap();

    // Pre-generate 1 prime block (to seed KV keys & warm WASM cache) + 25 timed blocks * 20 txs = 500 txs.
    const TIMED_BLOCKS: usize = 25;
    const TXS_PER_BLOCK: usize = 20;
    const OPS_PER_TRIAL: u64 = (TIMED_BLOCKS * TXS_PER_BLOCK) as u64;

    let key = bench_producer_key();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(key.clone());

    let mut sync_ctrl = SavannaChainController::from_chain_state(spec.clone(), init_state).unwrap();
    let mut all_raw_blocks: Vec<Vec<u8>> = Vec::with_capacity(TIMED_BLOCKS + 1);

    for (slot, blk_idx) in (2_000_001u32..).zip(0..=TIMED_BLOCKS) {
        let parent = sync_ctrl.header_state();
        let parent_us = spec
            .timing
            .slot_to_timestamp_us(parent.timestamp())
            .unwrap();
        let expiration = (parent_us / 1_000_000) as u32 + 300;
        let ref_id = parent.block_id();

        let mut candidates = Vec::with_capacity(TXS_PER_BLOCK);
        for tx_i in 0..TXS_PER_BLOCK {
            let mut payload = [0u8; 32];
            let pk = tx_i as u64;
            payload[0..8].copy_from_slice(&pk.to_le_bytes());
            payload[8..16].copy_from_slice(&(blk_idx as u64).to_le_bytes());
            payload[16..24].copy_from_slice(&(tx_i as u64 * 131 + blk_idx as u64).to_le_bytes());

            let mut trx = Transaction {
                header: TransactionHeader {
                    expiration,
                    ..Default::default()
                },
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: n("benchacct"),
                    name: n("upsert"),
                    authorization: vec![PermissionLevel {
                        actor: n("benchacct"),
                        permission: n("active"),
                    }],
                    data: payload.to_vec(),
                }],
                transaction_extensions: Vec::new(),
            };
            trx.header.set_reference_block(&ref_id);
            let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
            let sig = key.sign_digest(&digest).unwrap();
            candidates.push(
                PackedTransaction::from_signed_transaction(
                    &SignedTransaction {
                        transaction: trx,
                        signatures: vec![sig],
                        context_free_data: Vec::new(),
                    },
                    CompressionType::None,
                )
                .unwrap(),
            );
        }

        let mut scratch_snap = Vec::new();
        sync_ctrl
            .state()
            .export_to_v8_snapshot_writer(&mut scratch_snap)
            .unwrap();
        let mut scratch_state = ChainState::new_in_memory(ReversibleLimits::default());
        scratch_state
            .load_from_v8_snapshot(SnapshotInput::Bytes(&scratch_snap))
            .unwrap();
        let mut scratch_ctrl =
            SavannaChainController::from_chain_state(spec.clone(), scratch_state).unwrap();

        let produced = scratch_ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(slot),
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: candidates,
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: Some(150_000),
                    production_deadline: None,
                },
                &signer,
                None,
            )
            .unwrap();
        assert!(
            produced.rejected_transactions.is_empty(),
            "rejected transactions: {:?}",
            produced.rejected_transactions
        );
        assert_eq!(produced.included_trx_ids.len(), TXS_PER_BLOCK);
        // Normalize cpu_usage_us so replay is 100% deterministic.
        let mut sb = SignedBlock::from_fc_bytes(&produced.raw_signed_block).unwrap();
        for r in &mut sb.transactions {
            r.header.cpu_usage_us = 200;
        }
        sb.signed_header.header.transaction_mroot = sb.compute_transaction_mroot().unwrap();
        let bid = sb.block_id().unwrap();
        sb.signed_header.producer_signature = key.sign_digest(&bid).unwrap();
        let raw = sb.to_fc_bytes().unwrap();

        sync_ctrl.apply_block_detailed(&raw).unwrap();
        all_raw_blocks.push(raw);
    }

    let prime_block = &all_raw_blocks[0];
    let timed_blocks = &all_raw_blocks[1..];

    run_trials(
        "per_tx_apply",
        "Full Spring tx apply + K1 recovery + Wasmi KV upsert + receipt/mroot (500 txs/trial)",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            // Untimed clean reset + prime block so PreparedCache is 100% warm and state is identical.
            let mut st = ChainState::new_in_memory(ReversibleLimits::default());
            st.load_from_v8_snapshot(SnapshotInput::Bytes(&base_snap))
                .unwrap();
            let mut ctrl = SavannaChainController::from_chain_state_with_tier(
                spec.clone(),
                st,
                ExecutionTier::Wasmi,
            )
            .unwrap();
            ctrl.apply_block_detailed(prime_block).unwrap();

            let t0 = Instant::now();
            let mut applied = 0u64;
            for raw in timed_blocks {
                let out = ctrl.apply_block_detailed(raw).unwrap();
                applied += u64::from(out.outcome.transactions_applied);
            }
            black_box(applied);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Benchmark 4: `state_point_lookup` (ChainState / FinalizedBackend::get)
// =============================================================================

fn bench_state_point_lookup(warmup: usize, trials: usize) -> BenchStats {
    const NUM_ROWS: usize = 4_096;
    const OPS_PER_TRIAL: u64 = 400_000;

    let code = n("benchdb").as_u64();
    let scope = n("benchdb").as_u64();
    let table = n("records").as_u64();
    let payer = n("benchdb").as_u64();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut rng = SplitMix64::new(0x5733_0000_0000_0004);
    let mut keys = Vec::with_capacity(NUM_ROWS);
    for i in 0..NUM_ROWS {
        let pk = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xA5A5_5A5A;
        let mut payload = [0u8; 64];
        rng.fill_words(&mut payload);
        state
            .kv_store(code, scope, table, payer, pk, &payload)
            .unwrap();
        keys.push(pk);
    }
    state.flush_uncommitted_to_finalized().unwrap();

    // Deterministic Fisher-Yates lookup permutation.
    let mut lookup_order = keys;
    for i in (1..lookup_order.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        lookup_order.swap(i, j);
    }

    run_trials(
        "state_point_lookup",
        "ChainState::kv_get -> FinalizedBackend::get across 4,096 populated KV rows",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            let t0 = Instant::now();
            let mut acc = 0u64;
            let mask = NUM_ROWS - 1;
            for i in 0..OPS_PER_TRIAL as usize {
                let pk = lookup_order[i & mask];
                let row = state
                    .kv_get(code, scope, table, pk)
                    .unwrap()
                    .expect("seeded row exists");
                acc = acc.wrapping_add(u64::from(row.value[0]));
            }
            black_box(acc);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Benchmark 5: `ship_delta_build` (all 19 tables in SHIP_TABLE_ORDER)
// =============================================================================

fn build_all_19_ship_table_diffs() -> (u32, Checksum256, Vec<OrderedTableDiff>) {
    let spec = bench_spec();
    let wasm = build_kv_upsert_wasm();
    let mut state = build_savanna_bench_state(&spec, &wasm);
    let code = n("benchacct").as_u64();
    let scope = n("benchacct").as_u64();
    let table = n("items").as_u64();

    // Seed baseline rows so the timed diff batch contains created, modified, and removed entries
    // across all 19 SHiP tables.
    for i in 0u64..8 {
        state
            .kv_store(code, scope, table, code, i, &[i as u8; 48])
            .unwrap();
        state
            .idx64_store(code, scope, table, code, i, i * 10)
            .unwrap();
        state
            .idx128_store(code, scope, table, code, i, u128::from(i) * 100)
            .unwrap();
        state
            .idx256_store(
                code,
                scope,
                table,
                code,
                i,
                Key256::from_le_bytes([i as u8; 32]),
            )
            .unwrap();
        state
            .idx_double_store(
                code,
                scope,
                table,
                code,
                i,
                Float64Key::new(i as f64 + 0.5).unwrap(),
            )
            .unwrap();
        state
            .idx_long_double_store(
                code,
                scope,
                table,
                code,
                i,
                Float128Key::from_bytes((0x3fff_0000_0000_0000u128 + u128::from(i)).to_le_bytes())
                    .unwrap(),
            )
            .unwrap();
    }
    state.flush_uncommitted_to_finalized().unwrap();

    // Open one BlockSession and mutate ALL 19 tables in SHIP_TABLE_ORDER!
    let mut blk = state.open_block_session().unwrap();
    let key = bench_producer_key();
    let new_acct = n("shipuser1").as_u64();
    blk.put_account(&AccountRow {
        name: new_acct,
        creation_date: 2_000_002,
        abi: b"abi".to_vec(),
    })
    .unwrap();
    blk.put_account_metadata(&AccountMetadataRow {
        name: new_acct,
        recv_sequence: 1,
        auth_sequence: 1,
        code_sequence: 1,
        abi_sequence: 1,
        code_hash: [0x11; 32],
        last_code_update: 2_000_002,
        flags: 0,
        vm_type: 0,
        vm_version: 0,
    })
    .unwrap();
    blk.put_code(&CodeRow {
        code_hash: [0x22; 32],
        code: wasm,
        code_ref_count: 1,
        first_block_used: 2,
        vm_type: 0,
        vm_version: 0,
    })
    .unwrap();
    // Contract tables (TableId + KeyValue + all 5 secondary indexes) on a new scope so TableId is created too!
    let scope2 = n("shipscope").as_u64();
    for i in 0u64..16 {
        blk.kv_store(code, scope2, table, code, i, &[0xAB; 64])
            .unwrap();
        blk.idx64_store(code, scope2, table, code, i, i + 1000)
            .unwrap();
        blk.idx128_store(code, scope2, table, code, i, u128::from(i) + 10_000)
            .unwrap();
        blk.idx256_store(
            code,
            scope2,
            table,
            code,
            i,
            Key256::from_le_bytes([(i as u8).wrapping_add(1); 32]),
        )
        .unwrap();
        blk.idx_double_store(
            code,
            scope2,
            table,
            code,
            i,
            Float64Key::new((i as f64) * 1.25 + 1.0).unwrap(),
        )
        .unwrap();
        blk.idx_long_double_store(
            code,
            scope2,
            table,
            code,
            i,
            Float128Key::from_bytes((0x4000_0000_0000_0000u128 + u128::from(i)).to_le_bytes())
                .unwrap(),
        )
        .unwrap();
    }
    // GlobalProperty, GeneratedTransaction, ProtocolState, Permission, PermissionLink, Resource*
    let mut gp = blk.get_global_property().unwrap().unwrap();
    gp.configuration.max_transaction_cpu_usage = 155_000;
    blk.put_global_property(&gp).unwrap();
    blk.put_generated_transaction(&GeneratedTransactionRow {
        trx_id: [0x44; 32],
        sender: code,
        sender_id: 99,
        payer: code,
        delay_until: 1_700_000_010_000_000,
        expiration: 1_700_000_610_000_000,
        published: 1_700_000_000_000_000,
        packed_trx: vec![0x01, 0x02, 0x03, 0x04],
    })
    .unwrap();
    let mut ps = blk.get_protocol_state().unwrap().unwrap();
    ps.activated_protocol_features
        .push(ActivatedProtocolFeature {
            feature_digest: [0x55; 32],
            activation_block_num: 2,
        });
    blk.put_protocol_state(&ps).unwrap();
    put_chain_permission(
        &mut blk,
        &ChainPermissionRow {
            owner: new_acct,
            name: n("active").as_u64(),
            parent: n("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: Authority {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: key.public_key(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        },
    )
    .unwrap();
    blk.put_permission_link(&PermissionLinkRow {
        account: new_acct,
        code,
        message_type: n("upsert").as_u64(),
        required_permission: n("active").as_u64(),
    })
    .unwrap();
    blk.put_resource_limits(&ResourceLimitsRow {
        owner: new_acct,
        net_weight: 1_000,
        cpu_weight: 1_000,
        ram_bytes: 65_536,
    })
    .unwrap();
    blk.put_resource_usage(&ResourceUsageRow {
        owner: new_acct,
        net_usage: UsageAccumulator::default(),
        cpu_usage: UsageAccumulator::default(),
        ram_usage: 512,
    })
    .unwrap();
    let mut rls = blk.get_resource_limits_state().unwrap().unwrap();
    rls.total_ram_bytes = 65_536;
    blk.put_resource_limits_state(&rls).unwrap();
    let mut rlc = blk.get_resource_limits_config().unwrap().unwrap();
    rlc.account_cpu_usage_average_window = 172_801;
    blk.put_resource_limits_config(&rlc).unwrap();

    let diffs = blk.uncommitted_table_diffs_ordered().unwrap();
    let block_num = 2u32;
    let block_id = sha256(b"step3-ship-delta-bench-block-2");

    // Verify all 19 SHIP_TABLE_ORDER tables are emitted!
    let built = build_ship_block_deltas_ordered(block_num, block_id, &diffs).unwrap();
    assert_eq!(
        built.tables.len(),
        SHIP_TABLE_ORDER.len(),
        "expected all 19 SHIP_TABLE_ORDER tables in bench workload, got {}",
        built.tables.len()
    );
    (block_num, block_id, diffs)
}

fn bench_ship_delta_build(warmup: usize, trials: usize) -> BenchStats {
    let (block_num, block_id, diffs) = build_all_19_ship_table_diffs();
    const OPS_PER_TRIAL: u64 = 1_500;

    run_trials(
        "ship_delta_build",
        "build_ship_block_deltas_ordered + to_ship_bytes across all 19 SHIP_TABLE_ORDER tables",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            let t0 = Instant::now();
            let mut total_bytes = 0u64;
            for _ in 0..OPS_PER_TRIAL {
                let deltas =
                    build_ship_block_deltas_ordered(block_num, block_id, black_box(&diffs))
                        .unwrap();
                let wire = deltas.to_ship_bytes().unwrap();
                total_bytes = total_bytes.wrapping_add(wire.len() as u64);
            }
            black_box(total_bytes);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Benchmark 6: `snapshot_export` (deterministic v8 snapshot export)
// =============================================================================

fn bench_snapshot_export(warmup: usize, trials: usize) -> BenchStats {
    let spec = bench_spec();
    let wasm = build_kv_upsert_wasm();
    let mut state = build_savanna_bench_state(&spec, &wasm);
    let key = bench_producer_key();
    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: key.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };

    // Populate multi-table state: 64 accounts/permissions/links, 2,048 KV rows, 512 idx64,
    // 256 idx128, 256 idx256, 256 idx_double, 256 idx_long_double.
    let mut rng = SplitMix64::new(0x5733_0000_0000_0006);
    for i in 0u64..64 {
        let acct = Name::from_raw(n("useraaaaaaaa").as_u64().wrapping_add(i + 1));
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: 2_000_000,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
                recv_sequence: i,
                auth_sequence: i,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: [0u8; 32],
                last_code_update: 0,
                flags: 0,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        state
            .put_permission_link(&PermissionLinkRow {
                account: acct.as_u64(),
                code: n("benchacct").as_u64(),
                message_type: n("upsert").as_u64(),
                required_permission: n("active").as_u64(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: 100,
                cpu_weight: 100,
                ram_bytes: 16_384,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                cpu_usage: UsageAccumulator::default(),
                net_usage: UsageAccumulator::default(),
                ram_usage: 256,
            })
            .unwrap();
    }

    let code = n("benchacct").as_u64();
    let scope = n("benchacct").as_u64();
    let table = n("items").as_u64();
    for pk in 0u64..2_048 {
        let mut payload = [0u8; 64];
        rng.fill_words(&mut payload);
        state
            .kv_store(code, scope, table, code, pk, &payload)
            .unwrap();
    }
    for pk in 0u64..512 {
        state
            .idx64_store(code, scope, table, code, pk, rng.next_u64())
            .unwrap();
    }
    for pk in 0u64..256 {
        let lo = u128::from(rng.next_u64());
        let hi = u128::from(rng.next_u64());
        state
            .idx128_store(code, scope, table, code, pk, (hi << 64) | lo)
            .unwrap();
        let mut k256 = [0u8; 32];
        rng.fill_words(&mut k256);
        state
            .idx256_store(code, scope, table, code, pk, Key256::from_le_bytes(k256))
            .unwrap();
        state
            .idx_double_store(
                code,
                scope,
                table,
                code,
                pk,
                Float64Key::new((pk as f64) * 0.375 + 1.0).unwrap(),
            )
            .unwrap();
        state
            .idx_long_double_store(
                code,
                scope,
                table,
                code,
                pk,
                Float128Key::from_bytes((0x3fff_0000_0000_0000u128 + u128::from(pk)).to_le_bytes())
                    .unwrap(),
            )
            .unwrap();
    }
    state.flush_uncommitted_to_finalized().unwrap();

    const OPS_PER_TRIAL: u64 = 25;
    let mut buf = Vec::with_capacity(512 * 1024);

    run_trials(
        "snapshot_export",
        "ChainState::export_to_v8_snapshot_writer across populated multi-table state (25 sections)",
        OPS_PER_TRIAL,
        warmup,
        trials,
        || {
            let t0 = Instant::now();
            let mut total_bytes = 0u64;
            for _ in 0..OPS_PER_TRIAL {
                buf.clear();
                let summary = state.export_to_v8_snapshot_writer(&mut buf).unwrap();
                total_bytes = total_bytes.wrapping_add(summary.uncompressed_bytes);
            }
            black_box(total_bytes);
            t0.elapsed().as_nanos() as u64
        },
    )
}

// =============================================================================
// Printing & Baseline Noise-Band Comparison
// =============================================================================

fn print_results_table(report: &BenchReport) {
    println!(
        "\nStep 3 Hot-Path Benchmark Results (profile={}, os={}, arch={}, warmup={}, trials={})",
        report.build_profile, report.os, report.arch, report.warmup, report.trials
    );
    println!(
        "{:<26} {:>10} {:>12} {:>12} {:>12} {:>12} {:>8} {:>8} {:>10}",
        "benchmark",
        "ops/trial",
        "median(ns)",
        "min(ns)",
        "p95(ns)",
        "max(ns)",
        "iqr(%)",
        "cv(%)",
        "band(%)"
    );
    println!("{}", "-".repeat(116));
    for b in &report.benchmarks {
        println!(
            "{:<26} {:>10} {:>12.2} {:>12.2} {:>12.2} {:>12.2} {:>8.2} {:>8.2} {:>10.2}",
            b.name,
            b.ops_per_trial,
            b.median_ns_per_op,
            b.min_ns_per_op,
            b.p95_ns_per_op,
            b.max_ns_per_op,
            b.iqr_pct,
            b.cv_pct,
            b.noise_band_pct
        );
    }
}

fn compare_against_baseline(current: &BenchReport, baseline_path: &PathBuf) -> Result<bool> {
    let raw = fs::read_to_string(baseline_path)
        .with_context(|| format!("reading baseline JSON {}", baseline_path.display()))?;
    let baseline: BenchReport = serde_json::from_str(&raw)
        .with_context(|| format!("parsing baseline JSON {}", baseline_path.display()))?;

    println!("\nComparison vs. Baseline (gate: delta_pct <= +baseline.noise_band_pct)");
    println!(
        "{:<26} {:>12} {:>12} {:>10} {:>10} {:>10}",
        "benchmark", "base(ns)", "curr(ns)", "delta(%)", "band(%)", "status"
    );
    println!("{}", "-".repeat(86));

    let mut all_pass = true;
    for curr in &current.benchmarks {
        let Some(base) = baseline.benchmarks.iter().find(|b| b.name == curr.name) else {
            bail!("baseline JSON is missing benchmark '{}'", curr.name);
        };
        let delta_pct = if base.median_ns_per_op > 0.0 {
            ((curr.median_ns_per_op - base.median_ns_per_op) / base.median_ns_per_op) * 100.0
        } else {
            0.0
        };
        let regressed = delta_pct > base.noise_band_pct;
        if regressed {
            all_pass = false;
        }
        let status = if regressed {
            "REGRESSION"
        } else if delta_pct < -base.noise_band_pct {
            "FASTER"
        } else {
            "PASS"
        };
        println!(
            "{:<26} {:>12.2} {:>12.2} {:>+10.2} {:>10.2} {:>10}",
            curr.name,
            base.median_ns_per_op,
            curr.median_ns_per_op,
            delta_pct,
            base.noise_band_pct,
            status
        );
    }
    Ok(all_pass)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!(
                "ERROR: One or more Step 3 hot paths regressed beyond baseline noise_band_pct."
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("ERROR: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<bool> {
    let cli = Cli::parse();
    if cli.trials == 0 {
        bail!("--trials must be >= 1");
    }

    let benchmarks = vec![
        bench_host_call_by_id(cli.warmup, cli.trials),
        bench_extension_intrinsic_call(cli.warmup, cli.trials),
        bench_per_tx_apply(cli.warmup, cli.trials),
        bench_state_point_lookup(cli.warmup, cli.trials),
        bench_ship_delta_build(cli.warmup, cli.trials),
        bench_snapshot_export(cli.warmup, cli.trials),
    ];

    let report = BenchReport {
        schema_version: 1,
        build_profile: if cfg!(debug_assertions) {
            "debug".to_owned()
        } else {
            "release".to_owned()
        },
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        warmup: cli.warmup,
        trials: cli.trials,
        benchmarks,
    };

    print_results_table(&report);

    if let Some(out_path) = &cli.json_out {
        let json = serde_json::to_string_pretty(&report)?;
        fs::write(out_path, json)
            .with_context(|| format!("writing JSON report to {}", out_path.display()))?;
    }

    if let Some(baseline_path) = &cli.compare {
        return compare_against_baseline(&report, baseline_path);
    }

    Ok(true)
}
