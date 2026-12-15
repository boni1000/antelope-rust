//! Step 3 PR 0 — Hot-Path Benchmark Harness, Interleaved A/B Runner & Strict Regression Gates.
//!
//! Benchmarks the exact Step 3 profile-module hot paths using fixed deterministic workload seeds
//! (zero randomness across runs):
//!
//! - Per-function built-in `IntrinsicId` dispatch (`dispatch.rs:164`, **3% median gate**):
//!   1. `host_call_current_time` — `IntrinsicId::CurrentTime`
//!   2. `host_call_db_find_i64`  — `IntrinsicId::DbFindI64` (64-row table)
//!   3. `host_call_db_get_i64`   — `IntrinsicId::DbGetI64` (32-byte row read into linear memory)
//!   4. `host_call_sha256_64b`   — `IntrinsicId::Sha256` (64-byte linear-memory digest)
//!   5. `host_call_is_feature_activated_known` — `IntrinsicId::IsFeatureActivated` via
//!      `ApplyHostBackend` for an active registered Spring digest
//!   6. `host_call_is_feature_activated_unknown` — `IntrinsicId::IsFeatureActivated` via
//!      `ApplyHostBackend` for an unknown digest (single registry lookup, zero scan/hashing)
//! - Extension intrinsic dispatch (`dispatch.rs:79` -> `lookup_crypto_extension`):
//!   - `extension_intrinsic_dispatch` — `HostRuntime::dispatch("ed25519_verify", ...)` with
//!     `sig_len = 63` (returns `-1` inside `try_dispatch_modern_crypto` before curve math,
//!     isolating extension lookup + precondition/span checks; **3% median gate**)
//!   - `extension_intrinsic_call` — `HostRuntime::dispatch("ed25519_verify", ...)` full valid
//!     RFC 8032 TEST 2 signature verification (**5% median gate**)
//! - Core consensus / state / SHiP / snapshot hot paths:
//!   7. `per_tx_apply`       — full `SavannaChainController::apply_block_detailed` (**3% median gate**)
//!   8. `state_point_lookup` — `ChainState::kv_get` -> `FinalizedBackend::get` (**5% median gate**)
//!   9. `ship_delta_build`   — 19-table `SHIP_TABLE_ORDER` delta build + wire pack (**5% median gate**)
//!  10. `snapshot_export`    — 25-section Spring v8 snapshot export (**5% median gate**)
//!
//! Usage:
//! ```text
//! # Primary gate: interleaved trial-by-trial A/B on the same host (default --warmup 5 --trials 30)
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --interleave-base /path/to/base_bench_step3_hotpaths
//!
//! # Quick check: capture JSON baseline and compare on the same host
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --json-out baseline.json
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --compare baseline.json
//! ```

use std::collections::BTreeSet;
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::time::Instant;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ApplyActionParams, ApplyHostBackend, Authority, ChainPermissionRow,
    EOSIO_ACCOUNT, ExecutionTier, FeatureSet, ProduceBlockRequest, ProtocolFeature, RuleFlags,
    SHIP_TABLE_ORDER, SavannaChainController, build_ship_block_deltas_ordered, eos_percent,
    put_chain_permission, well_known_name as n,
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
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};

// =============================================================================
// Benchmark Registry & Strict Regression Thresholds
// =============================================================================

const GATE_STRICT_PCT: f64 = 3.0;
const GATE_STANDARD_PCT: f64 = 5.0;

#[derive(Debug, Clone, Copy)]
struct BenchMeta {
    name: &'static str,
    description: &'static str,
    ops_per_trial: u64,
    max_regression_pct: f64,
}

const BENCH_CATALOG: &[BenchMeta] = &[
    BenchMeta {
        name: "host_call_current_time",
        description: "Built-in IntrinsicId::CurrentTime host dispatch (dispatch_id)",
        ops_per_trial: 15_000_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "host_call_db_find_i64",
        description: "Built-in IntrinsicId::DbFindI64 host dispatch over 64-row table",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "host_call_db_get_i64",
        description: "Built-in IntrinsicId::DbGetI64 host dispatch reading 32B row into memory",
        ops_per_trial: 1_500_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "host_call_sha256_64b",
        description: "Built-in IntrinsicId::Sha256 host dispatch over 64B linear-memory slice",
        ops_per_trial: 800_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "host_call_is_feature_activated_known",
        description: "ApplyHostBackend::is_feature_activated for an active registered digest (RuleFlags lookup)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "host_call_is_feature_activated_unknown",
        description: "ApplyHostBackend::is_feature_activated for an unknown digest (single lookup, zero scan/hash)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "extension_intrinsic_dispatch",
        description: "HostRuntime::dispatch(\"ed25519_verify\") early return before curve math (sig_len=63)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "extension_intrinsic_call",
        description: "HostRuntime::dispatch(\"ed25519_verify\") full RFC 8032 TEST 2 verification",
        ops_per_trial: 1_500,
        max_regression_pct: GATE_STANDARD_PCT,
    },
    BenchMeta {
        name: "per_tx_apply",
        description: "Full Spring tx apply + K1 recovery + Wasmi KV upsert + receipt/mroot (800 txs/trial)",
        ops_per_trial: 800,
        max_regression_pct: GATE_STRICT_PCT,
    },
    BenchMeta {
        name: "state_point_lookup",
        description: "ChainState::kv_get -> FinalizedBackend::get across 4,096 populated KV rows",
        ops_per_trial: 400_000,
        max_regression_pct: GATE_STANDARD_PCT,
    },
    BenchMeta {
        name: "ship_delta_build",
        description: "build_ship_block_deltas_ordered + to_ship_bytes across all 19 SHIP_TABLE_ORDER tables",
        ops_per_trial: 1_600,
        max_regression_pct: GATE_STANDARD_PCT,
    },
    BenchMeta {
        name: "snapshot_export",
        description: "ChainState::export_to_v8_snapshot_writer across populated multi-table state (25 sections)",
        ops_per_trial: 25,
        max_regression_pct: GATE_STANDARD_PCT,
    },
];

// =============================================================================
// CLI & Serializable Report Schema
// =============================================================================

#[derive(Debug, Parser)]
#[command(
    name = "bench_step3_hotpaths",
    about = "Step 3 PR 0 deterministic hot-path benchmark harness (standalone + interleaved A/B)"
)]
struct Cli {
    /// Number of untimed warmup trials executed before measurement.
    #[arg(long, default_value_t = 5)]
    warmup: usize,
    /// Number of independent measured trials per benchmark (must be >= 1; default 30).
    #[arg(long, default_value_t = 30)]
    trials: usize,
    /// Optional path to write the JSON benchmark report.
    #[arg(long)]
    json_out: Option<PathBuf>,
    /// Quick check: compare standalone run against a previously saved JSON baseline using fixed 3%/5% gates.
    #[arg(long)]
    compare: Option<PathBuf>,
    /// Primary gate: interleaved trial-by-trial A/B comparison against a base binary on the same host.
    #[arg(long)]
    interleave_base: Option<PathBuf>,
    /// Internal persistent worker mode used by `--interleave-base`.
    #[arg(long, hide = true)]
    ab_worker: bool,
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
    max_regression_pct: f64,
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

fn compute_stats(meta: BenchMeta, samples_ns_per_op: &[f64]) -> BenchStats {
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

    BenchStats {
        name: meta.name.to_owned(),
        description: meta.description.to_owned(),
        ops_per_trial: meta.ops_per_trial,
        max_regression_pct: meta.max_regression_pct,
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
    }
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
    sec.push(0x00);
    push_leb_u32(sec, type_idx);
}

/// Builds a valid MVP WASM contract for `per_tx_apply`:
/// - Reads 32-byte action data into memory offset 32 (`pk` = u64 at offset 32).
/// - Looks up `db_find_i64(recv, recv, act, pk)`.
/// - Inserts (`db_store_i64`) if missing, otherwise updates (`db_update_i64`).
/// - Sets 8-byte `set_action_return_value(32, 8)`.
fn build_kv_upsert_wasm() -> Vec<u8> {
    let mut wasm = WASM_HEADER.to_vec();

    let mut types = Vec::new();
    push_leb_u32(&mut types, 6);
    push_func_type(&mut types, &[TY_I32, TY_I32], &[TY_I32]);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64, TY_I64], &[TY_I32]);
    push_func_type(
        &mut types,
        &[TY_I64, TY_I64, TY_I64, TY_I64, TY_I32, TY_I32],
        &[TY_I32],
    );
    push_func_type(&mut types, &[TY_I32, TY_I64, TY_I32, TY_I32], &[]);
    push_func_type(&mut types, &[TY_I32, TY_I32], &[]);
    push_func_type(&mut types, &[TY_I64, TY_I64, TY_I64], &[]);
    push_section(&mut wasm, 1, &types);

    let mut imports = Vec::new();
    push_leb_u32(&mut imports, 5);
    push_import_func(&mut imports, "env", "read_action_data", 0);
    push_import_func(&mut imports, "env", "db_find_i64", 1);
    push_import_func(&mut imports, "env", "db_store_i64", 2);
    push_import_func(&mut imports, "env", "db_update_i64", 3);
    push_import_func(&mut imports, "env", "set_action_return_value", 4);
    push_section(&mut wasm, 2, &imports);

    let mut funcs = Vec::new();
    push_leb_u32(&mut funcs, 1);
    push_leb_u32(&mut funcs, 5);
    push_section(&mut wasm, 3, &funcs);

    let mut mem = Vec::new();
    push_leb_u32(&mut mem, 1);
    mem.push(0x01);
    push_leb_u32(&mut mem, 1);
    push_leb_u32(&mut mem, 1);
    push_section(&mut wasm, 5, &mem);

    let mut exports = Vec::new();
    push_leb_u32(&mut exports, 2);
    push_str(&mut exports, "memory");
    exports.push(0x02);
    push_leb_u32(&mut exports, 0);
    push_str(&mut exports, "apply");
    exports.push(0x00);
    push_leb_u32(&mut exports, 5);
    push_section(&mut wasm, 7, &exports);

    let mut body = Vec::new();
    push_leb_u32(&mut body, 2);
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
    body.push(0x0B);

    let mut code_sec = Vec::new();
    push_leb_u32(&mut code_sec, 1);
    push_leb_u32(&mut code_sec, body.len() as u32);
    code_sec.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

// =============================================================================
// Shared Workload Trait (Used by Standalone & Persistent Interleaved A/B Worker)
// =============================================================================

trait BenchWorkload {
    fn meta(&self) -> BenchMeta;
    /// Executes one full trial and returns exact elapsed nanoseconds.
    fn run_trial_ns(&mut self) -> u64;
}

fn find_meta(name: &str) -> Result<BenchMeta> {
    BENCH_CATALOG
        .iter()
        .copied()
        .find(|m| m.name == name)
        .with_context(|| format!("unknown benchmark '{name}'"))
}

fn build_workload(name: &str) -> Result<Box<dyn BenchWorkload>> {
    let meta = find_meta(name)?;
    let w: Box<dyn BenchWorkload> = match name {
        "host_call_current_time" => Box::new(HostCurrentTimeWorkload::new(meta)),
        "host_call_db_find_i64" => Box::new(HostDbFindWorkload::new(meta)),
        "host_call_db_get_i64" => Box::new(HostDbGetWorkload::new(meta)),
        "host_call_sha256_64b" => Box::new(HostSha256Workload::new(meta)),
        "host_call_is_feature_activated_known" => {
            Box::new(HostIsFeatureActivatedWorkload::new(meta, true))
        }
        "host_call_is_feature_activated_unknown" => {
            Box::new(HostIsFeatureActivatedWorkload::new(meta, false))
        }
        "extension_intrinsic_dispatch" => Box::new(ExtensionDispatchWorkload::new(meta)),
        "extension_intrinsic_call" => Box::new(ExtensionCallWorkload::new(meta)),
        "per_tx_apply" => Box::new(PerTxApplyWorkload::new(meta)),
        "state_point_lookup" => Box::new(StatePointLookupWorkload::new(meta)),
        "ship_delta_build" => Box::new(ShipDeltaBuildWorkload::new(meta)),
        "snapshot_export" => Box::new(SnapshotExportWorkload::new(meta)),
        _ => bail!("unhandled benchmark '{name}'"),
    };
    Ok(w)
}

// =============================================================================
// Workloads 1–4: Per-Function `host_call_*` (dispatch.rs:164)
// =============================================================================

fn seeded_host_runtime() -> (Name, Name, Name, HostRuntime<InMemoryHostBackend>) {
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
    (contract, scope, table, HostRuntime::new(backend))
}

struct HostCurrentTimeWorkload {
    meta: BenchMeta,
    rt: HostRuntime<InMemoryHostBackend>,
}

impl HostCurrentTimeWorkload {
    fn new(meta: BenchMeta) -> Self {
        let (_, _, _, rt) = seeded_host_runtime();
        Self { meta, rt }
    }
}

impl BenchWorkload for HostCurrentTimeWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        // Brief untimed pre-touch so pipe wakeup in --ab-worker enters t0 with active P-state & hot I-cache.
        let mut wake = 0u64;
        for _ in 0..200_000u64 {
            wake = wake.wrapping_add(
                self.rt
                    .dispatch_id(black_box(IntrinsicId::CurrentTime), &[], None)
                    .unwrap()
                    .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..ops {
            let v = self
                .rt
                .dispatch_id(black_box(IntrinsicId::CurrentTime), &[], None)
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(v);
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

struct HostDbFindWorkload {
    meta: BenchMeta,
    contract: u64,
    scope: u64,
    table: u64,
    rt: HostRuntime<InMemoryHostBackend>,
}

impl HostDbFindWorkload {
    fn new(meta: BenchMeta) -> Self {
        let (contract, scope, table, rt) = seeded_host_runtime();
        Self {
            meta,
            contract: contract.as_u64(),
            scope: scope.as_u64(),
            table: table.as_u64(),
            rt,
        }
    }
}

impl BenchWorkload for HostDbFindWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for i in 0..32_000u64 {
            wake = wake.wrapping_add(
                self.rt
                    .dispatch_id(
                        black_box(IntrinsicId::DbFindI64),
                        &[self.contract, self.scope, self.table, i & 63],
                        None,
                    )
                    .unwrap()
                    .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for i in 0..ops {
            let pk = i & 63;
            let itr = self
                .rt
                .dispatch_id(
                    black_box(IntrinsicId::DbFindI64),
                    &[self.contract, self.scope, self.table, pk],
                    None,
                )
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(itr);
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

struct HostDbGetWorkload {
    meta: BenchMeta,
    rt: HostRuntime<InMemoryHostBackend>,
    itrs: [u64; 64],
    mem: Vec<u8>,
}

impl HostDbGetWorkload {
    fn new(meta: BenchMeta) -> Self {
        let (contract, scope, table, mut rt) = seeded_host_runtime();
        let mut itrs = [0u64; 64];
        for (pk, slot) in itrs.iter_mut().enumerate() {
            *slot = rt
                .dispatch_id(
                    IntrinsicId::DbFindI64,
                    &[contract.as_u64(), scope.as_u64(), table.as_u64(), pk as u64],
                    None,
                )
                .unwrap()
                .unwrap();
        }
        Self {
            meta,
            rt,
            itrs,
            mem: vec![0u8; 65_536],
        }
    }
}

impl BenchWorkload for HostDbGetWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for i in 0..32_000u64 {
            let itr = self.itrs[(i & 63) as usize];
            wake = wake.wrapping_add(
                self.rt
                    .dispatch_id(
                        black_box(IntrinsicId::DbGetI64),
                        &[itr, 256, 32],
                        Some(&mut self.mem),
                    )
                    .unwrap()
                    .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for i in 0..ops {
            let itr = self.itrs[(i & 63) as usize];
            let sz = self
                .rt
                .dispatch_id(
                    black_box(IntrinsicId::DbGetI64),
                    &[itr, 256, 32],
                    Some(&mut self.mem),
                )
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(sz).wrapping_add(u64::from(self.mem[256]));
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

struct HostSha256Workload {
    meta: BenchMeta,
    rt: HostRuntime<InMemoryHostBackend>,
    mem: Vec<u8>,
}

impl HostSha256Workload {
    fn new(meta: BenchMeta) -> Self {
        let (_, _, _, rt) = seeded_host_runtime();
        let mut mem = vec![0u8; 65_536];
        for (i, b) in mem[64..128].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        Self { meta, rt, mem }
    }
}

impl BenchWorkload for HostSha256Workload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for _ in 0..16_000u64 {
            let _ = self
                .rt
                .dispatch_id(
                    black_box(IntrinsicId::Sha256),
                    &[64, 64, 512],
                    Some(&mut self.mem),
                )
                .unwrap();
            wake = wake.wrapping_add(u64::from(self.mem[512]));
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..ops {
            let _ = self
                .rt
                .dispatch_id(
                    black_box(IntrinsicId::Sha256),
                    &[64, 64, 512],
                    Some(&mut self.mem),
                )
                .unwrap();
            acc = acc.wrapping_add(u64::from(self.mem[512]));
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

struct HostIsFeatureActivatedWorkload {
    meta: BenchMeta,
    state: ChainState<MemBackend>,
    features: FeatureSet,
    rule_flags: RuleFlags,
    act: Action,
    trx: Transaction,
    mem: Vec<u8>,
    expected: u64,
}

impl HostIsFeatureActivatedWorkload {
    fn new(meta: BenchMeta, known: bool) -> Self {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: ProtocolFeature::ALL
                    .into_iter()
                    .map(|f| ActivatedProtocolFeature {
                        feature_digest: *f.default_digest().as_bytes(),
                        activation_block_num: 1,
                    })
                    .collect(),
                preactivated_protocol_features: Vec::new(),
                whitelisted_intrinsics: whitelisted_intrinsics_for_mask(FEAT_ALL)
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                num_supported_key_types: 3,
            })
            .expect("seed protocol_state_object");
        state.flush_uncommitted_to_finalized().unwrap();

        let features = FeatureSet::all_savanna_active(1);
        let rule_flags = features.rule_flags();
        let digest = if known {
            ProtocolFeature::ActionReturnValue.default_digest()
        } else {
            Checksum256::from_bytes([0xA5; 32])
        };
        let mut mem = vec![0u8; 65_536];
        mem[64..96].copy_from_slice(digest.as_bytes());

        let act = Action {
            account: n("benchhost"),
            name: n("noop"),
            authorization: Vec::new(),
            data: Vec::new(),
        };
        let trx = Transaction {
            header: TransactionHeader {
                expiration: 1_800_000_000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: Default::default(),
                max_cpu_usage_ms: 0,
                delay_sec: Default::default(),
            },
            context_free_actions: Vec::new(),
            actions: Vec::new(),
            transaction_extensions: Vec::new(),
        };

        let mut workload = Self {
            meta,
            state,
            features,
            rule_flags,
            act,
            trx,
            mem,
            expected: u64::from(known),
        };
        let check = workload.run_one_call();
        assert_eq!(check, workload.expected);
        workload
    }

    fn run_one_call(&mut self) -> u64 {
        let backend = ApplyHostBackend::new(
            &mut self.state,
            ApplyActionParams {
                features: &self.features,
                timing: TimingSpec {
                    block_interval_ms: 500,
                    epoch_ms: 946_684_800_000,
                    blocks_per_round: 12,
                },
                active_producers: &[],
                last_proposed_producers: &[],
                next_proposer_version: 1,
                receiver: n("benchhost"),
                act: &self.act,
                sender: Name::EMPTY,
                context_free: false,
                privileged: false,
                read_only: true,
                block_num: 1,
                pending_block_time_us: 1_000_000,
                publication_time_us: 1_000_000,
                trx: &self.trx,
                context_free_data: &[],
                max_action_return_value_size: 256,
                max_inline_action_size: 524_288,
                max_authority_depth: 6,
                max_transaction_delay_sec: 3_888_000,
                contracts_console: false,
                is_speculative_block: false,
                already_notified: BTreeSet::new(),
            },
        )
        .with_rule_flags(self.rule_flags);
        let mut rt = HostRuntime::new(backend);
        rt.dispatch_id(IntrinsicId::IsFeatureActivated, &[64], Some(&mut self.mem))
            .unwrap()
            .unwrap()
    }
}

impl BenchWorkload for HostIsFeatureActivatedWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let expected = self.expected;
        let backend = ApplyHostBackend::new(
            &mut self.state,
            ApplyActionParams {
                features: &self.features,
                timing: TimingSpec {
                    block_interval_ms: 500,
                    epoch_ms: 946_684_800_000,
                    blocks_per_round: 12,
                },
                active_producers: &[],
                last_proposed_producers: &[],
                next_proposer_version: 1,
                receiver: n("benchhost"),
                act: &self.act,
                sender: Name::EMPTY,
                context_free: false,
                privileged: false,
                read_only: true,
                block_num: 1,
                pending_block_time_us: 1_000_000,
                publication_time_us: 1_000_000,
                trx: &self.trx,
                context_free_data: &[],
                max_action_return_value_size: 256,
                max_inline_action_size: 524_288,
                max_authority_depth: 6,
                max_transaction_delay_sec: 3_888_000,
                contracts_console: false,
                is_speculative_block: false,
                already_notified: BTreeSet::new(),
            },
        )
        .with_rule_flags(self.rule_flags);
        let mut rt = HostRuntime::new(backend);

        let mut wake = 0u64;
        for _ in 0..32_000u64 {
            wake = wake.wrapping_add(
                rt.dispatch_id(
                    black_box(IntrinsicId::IsFeatureActivated),
                    &[64],
                    Some(&mut self.mem),
                )
                .unwrap()
                .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..ops {
            let v = rt
                .dispatch_id(
                    black_box(IntrinsicId::IsFeatureActivated),
                    &[64],
                    Some(&mut self.mem),
                )
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(v);
        }
        assert_eq!(acc, expected * ops);
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Workloads 5 & 6: `extension_intrinsic_dispatch` & `extension_intrinsic_call`
// =============================================================================

/// Early-return extension dispatch benchmark (`dispatch.rs:79` -> `lookup_crypto_extension` ->
/// `dispatch_crypto_extension` -> `try_dispatch_modern_crypto`).
///
/// Inspecting `antelope-crypto::verify_ed25519` shows `EdVerifyingKey::from_bytes(&pk)` performs
/// Edwards point decompression *before* `verify_strict` checks canonical `S`. Passing a 63-byte
/// signature (`sig_len = 63`) exercises the entire `HostRuntime::dispatch`,
/// `lookup_crypto_extension`, activation-gate, `GuardPageSemantics::validate_span`, and
/// `check_no_aliasing` path and returns `-1` (`0xffff_ffff`) strictly before any elliptic-curve
/// math, isolating extension dispatch cost.
struct ExtensionDispatchWorkload {
    meta: BenchMeta,
    rt: HostRuntime<InMemoryHostBackend>,
    args: [u64; 6],
    mem: Vec<u8>,
}

impl ExtensionDispatchWorkload {
    fn new(meta: BenchMeta) -> Self {
        let mut mem = vec![0u8; 65_536];
        mem[64] = 0x72;
        // 63-byte signature (upper bytes 0xFF) triggers early length rejection inside
        // `try_dispatch_modern_crypto` after all dispatch, gate, guard-page, and aliasing checks.
        mem[128..191].fill(0xFF);
        let pubkey =
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        mem[256..288].copy_from_slice(&pubkey);
        let args = [64, 1, 128, 63, 256, 32];

        let backend = InMemoryHostBackend::new(n("benchext"));
        let mut rt = HostRuntime::new(backend).with_modern_crypto_v1(true);
        let rc = rt
            .dispatch("ed25519_verify", &args, Some(&mut mem))
            .expect("ed25519_verify early return must succeed cleanly");
        assert_eq!(rc, Some(u64::from((-1i32) as u32)));
        Self {
            meta,
            rt,
            args,
            mem,
        }
    }
}

impl BenchWorkload for ExtensionDispatchWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for _ in 0..40_000u64 {
            wake = wake.wrapping_add(
                self.rt
                    .dispatch(
                        black_box("ed25519_verify"),
                        black_box(&self.args),
                        Some(&mut self.mem),
                    )
                    .unwrap()
                    .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..ops {
            let rc = self
                .rt
                .dispatch(
                    black_box("ed25519_verify"),
                    black_box(&self.args),
                    Some(&mut self.mem),
                )
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(rc);
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

struct ExtensionCallWorkload {
    meta: BenchMeta,
    rt: HostRuntime<InMemoryHostBackend>,
    args: [u64; 6],
    mem: Vec<u8>,
}

impl ExtensionCallWorkload {
    fn new(meta: BenchMeta) -> Self {
        // Public RFC 8032 section 7.1 TEST 2 vector (zero private key material).
        let msg = hex::decode("72").unwrap();
        let sig = hex::decode(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        let pubkey =
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();

        let mut mem = vec![0u8; 65_536];
        mem[64..64 + msg.len()].copy_from_slice(&msg);
        mem[128..128 + sig.len()].copy_from_slice(&sig);
        mem[256..256 + pubkey.len()].copy_from_slice(&pubkey);
        let args = [
            64,
            msg.len() as u64,
            128,
            sig.len() as u64,
            256,
            pubkey.len() as u64,
        ];

        let backend = InMemoryHostBackend::new(n("benchext"));
        let mut rt = HostRuntime::new(backend).with_modern_crypto_v1(true);
        assert_eq!(
            rt.dispatch("ed25519_verify", &args, Some(&mut mem))
                .unwrap(),
            Some(0)
        );
        Self {
            meta,
            rt,
            args,
            mem,
        }
    }
}

impl BenchWorkload for ExtensionCallWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for _ in 0..40u64 {
            wake = wake.wrapping_add(
                self.rt
                    .dispatch(
                        black_box("ed25519_verify"),
                        black_box(&self.args),
                        Some(&mut self.mem),
                    )
                    .unwrap()
                    .unwrap(),
            );
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for _ in 0..ops {
            let rc = self
                .rt
                .dispatch(
                    black_box("ed25519_verify"),
                    black_box(&self.args),
                    Some(&mut self.mem),
                )
                .unwrap()
                .unwrap();
            acc = acc.wrapping_add(rc);
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Shared Savanna Fixture Builder for Workloads 7, 9, and 10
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
// Workload 7: `per_tx_apply`
// =============================================================================

struct PerTxApplyWorkload {
    meta: BenchMeta,
    spec: ChainSpec,
    base_snap: Vec<u8>,
    prime_block: Vec<u8>,
    timed_blocks: Vec<Vec<u8>>,
}

impl PerTxApplyWorkload {
    fn new(meta: BenchMeta) -> Self {
        let spec = bench_spec();
        let wasm = build_kv_upsert_wasm();
        let init_state = build_savanna_bench_state(&spec, &wasm);

        let mut base_snap = Vec::new();
        init_state
            .export_to_v8_snapshot_writer(&mut base_snap)
            .unwrap();

        const TIMED_BLOCKS: usize = 40;
        const TXS_PER_BLOCK: usize = 20;
        assert_eq!(meta.ops_per_trial, (TIMED_BLOCKS * TXS_PER_BLOCK) as u64);

        let key = bench_producer_key();
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(key.clone());

        let mut sync_ctrl =
            SavannaChainController::from_chain_state(spec.clone(), init_state).unwrap();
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
                payload[16..24]
                    .copy_from_slice(&(tx_i as u64 * 131 + blk_idx as u64).to_le_bytes());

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

        let prime_block = all_raw_blocks.remove(0);
        Self {
            meta,
            spec,
            base_snap,
            prime_block,
            timed_blocks: all_raw_blocks,
        }
    }
}

impl BenchWorkload for PerTxApplyWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        st.load_from_v8_snapshot(SnapshotInput::Bytes(&self.base_snap))
            .unwrap();
        let mut ctrl = SavannaChainController::from_chain_state_with_tier(
            self.spec.clone(),
            st,
            ExecutionTier::Wasmi,
        )
        .unwrap();
        ctrl.apply_block_detailed(&self.prime_block).unwrap();

        let t0 = Instant::now();
        let mut applied = 0u64;
        for raw in &self.timed_blocks {
            let out = ctrl.apply_block_detailed(raw).unwrap();
            applied += u64::from(out.outcome.transactions_applied);
        }
        black_box(applied);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Workload 8: `state_point_lookup`
// =============================================================================

struct StatePointLookupWorkload {
    meta: BenchMeta,
    state: ChainState<MemBackend>,
    code: u64,
    scope: u64,
    table: u64,
    lookup_order: Vec<u64>,
}

impl StatePointLookupWorkload {
    fn new(meta: BenchMeta) -> Self {
        const NUM_ROWS: usize = 4_096;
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

        for i in (1..keys.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            keys.swap(i, j);
        }

        Self {
            meta,
            state,
            code,
            scope,
            table,
            lookup_order: keys,
        }
    }
}

impl BenchWorkload for StatePointLookupWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial as usize;
        let mask = self.lookup_order.len() - 1;
        let mut wake = 0u64;
        for i in 0..8_192usize {
            let pk = self.lookup_order[i & mask];
            let row = self
                .state
                .kv_get(self.code, self.scope, self.table, pk)
                .unwrap()
                .expect("seeded row exists");
            wake = wake.wrapping_add(u64::from(row.value[0]));
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut acc = 0u64;
        for i in 0..ops {
            let pk = self.lookup_order[i & mask];
            let row = self
                .state
                .kv_get(self.code, self.scope, self.table, pk)
                .unwrap()
                .expect("seeded row exists");
            acc = acc.wrapping_add(u64::from(row.value[0]));
        }
        black_box(acc);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Workload 9: `ship_delta_build` (all 19 tables in SHIP_TABLE_ORDER)
// =============================================================================

struct ShipDeltaBuildWorkload {
    meta: BenchMeta,
    block_num: u32,
    block_id: Checksum256,
    diffs: Vec<OrderedTableDiff>,
}

impl ShipDeltaBuildWorkload {
    fn new(meta: BenchMeta) -> Self {
        let spec = bench_spec();
        let wasm = build_kv_upsert_wasm();
        let mut state = build_savanna_bench_state(&spec, &wasm);
        let code = n("benchacct").as_u64();
        let scope = n("benchacct").as_u64();
        let table = n("items").as_u64();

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
                    Float128Key::from_bytes(
                        (0x3fff_0000_0000_0000u128 + u128::from(i)).to_le_bytes(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        state.flush_uncommitted_to_finalized().unwrap();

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

        let built = build_ship_block_deltas_ordered(block_num, block_id, &diffs).unwrap();
        assert_eq!(built.tables.len(), SHIP_TABLE_ORDER.len());
        Self {
            meta,
            block_num,
            block_id,
            diffs,
        }
    }
}

impl BenchWorkload for ShipDeltaBuildWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        let mut wake = 0u64;
        for _ in 0..40u64 {
            let d = build_ship_block_deltas_ordered(
                self.block_num,
                self.block_id,
                black_box(&self.diffs),
            )
            .unwrap();
            wake = wake.wrapping_add(d.to_ship_bytes().unwrap().len() as u64);
        }
        black_box(wake);

        let t0 = Instant::now();
        let mut total_bytes = 0u64;
        for _ in 0..ops {
            let deltas = build_ship_block_deltas_ordered(
                self.block_num,
                self.block_id,
                black_box(&self.diffs),
            )
            .unwrap();
            let wire = deltas.to_ship_bytes().unwrap();
            total_bytes = total_bytes.wrapping_add(wire.len() as u64);
        }
        black_box(total_bytes);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Workload 10: `snapshot_export`
// =============================================================================

struct SnapshotExportWorkload {
    meta: BenchMeta,
    state: ChainState<MemBackend>,
    buf: Vec<u8>,
}

impl SnapshotExportWorkload {
    fn new(meta: BenchMeta) -> Self {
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
                    Float128Key::from_bytes(
                        (0x3fff_0000_0000_0000u128 + u128::from(pk)).to_le_bytes(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        state.flush_uncommitted_to_finalized().unwrap();

        Self {
            meta,
            state,
            buf: Vec::with_capacity(512 * 1024),
        }
    }
}

impl BenchWorkload for SnapshotExportWorkload {
    fn meta(&self) -> BenchMeta {
        self.meta
    }

    fn run_trial_ns(&mut self) -> u64 {
        let ops = self.meta.ops_per_trial;
        self.buf.clear();
        let w = self
            .state
            .export_to_v8_snapshot_writer(&mut self.buf)
            .unwrap();
        black_box(w.uncompressed_bytes);

        let t0 = Instant::now();
        let mut total_bytes = 0u64;
        for _ in 0..ops {
            self.buf.clear();
            let summary = self
                .state
                .export_to_v8_snapshot_writer(&mut self.buf)
                .unwrap();
            total_bytes = total_bytes.wrapping_add(summary.uncompressed_bytes);
        }
        black_box(total_bytes);
        t0.elapsed().as_nanos() as u64
    }
}

// =============================================================================
// Persistent Interleaved A/B Worker Protocol (`--ab-worker`)
// =============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct WorkerPrepReply {
    ops_per_trial: u64,
    max_regression_pct: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerRunReply {
    elapsed_ns: u64,
}

fn run_ab_worker() -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut active: Option<Box<dyn BenchWorkload>> = None;

    for line_res in stdin.lock().lines() {
        let line = line_res.context("reading worker command")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "QUIT" {
            break;
        } else if let Some(name) = trimmed.strip_prefix("PREP ") {
            let w = build_workload(name.trim())?;
            let meta = w.meta();
            active = Some(w);
            let reply = WorkerPrepReply {
                ops_per_trial: meta.ops_per_trial,
                max_regression_pct: meta.max_regression_pct,
            };
            serde_json::to_writer(&mut stdout, &reply)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        } else if trimmed == "RUN" {
            let w = active
                .as_mut()
                .context("RUN received before PREP in --ab-worker")?;
            let elapsed_ns = w.run_trial_ns();
            let reply = WorkerRunReply { elapsed_ns };
            serde_json::to_writer(&mut stdout, &reply)?;
            stdout.write_all(b"\n")?;
            stdout.flush()?;
        } else {
            bail!("unknown --ab-worker command: {trimmed}");
        }
    }
    Ok(())
}

struct WorkerHandle {
    label: &'static str,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl WorkerHandle {
    fn spawn(label: &'static str, binary: &Path) -> Result<Self> {
        let mut child = Command::new(binary)
            .arg("--ab-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {label} worker {}", binary.display()))?;
        let stdin = child
            .stdin
            .take()
            .with_context(|| format!("missing stdin on {label} worker"))?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .with_context(|| format!("missing stdout on {label} worker"))?,
        );
        Ok(Self {
            label,
            child,
            stdin,
            stdout,
        })
    }

    fn prep(&mut self, bench_name: &str) -> Result<WorkerPrepReply> {
        writeln!(self.stdin, "PREP {bench_name}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        ensure!(
            n > 0,
            "{} worker exited unexpectedly during PREP {bench_name}",
            self.label
        );
        serde_json::from_str(&line)
            .with_context(|| format!("decoding PREP reply from {} worker", self.label))
    }

    fn run_trial(&mut self) -> Result<u64> {
        writeln!(self.stdin, "RUN")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        ensure!(
            n > 0,
            "{} worker exited unexpectedly during RUN",
            self.label
        );
        let reply: WorkerRunReply = serde_json::from_str(&line)
            .with_context(|| format!("decoding RUN reply from {} worker", self.label))?;
        Ok(reply.elapsed_ns)
    }

    fn shutdown(mut self) -> Result<()> {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let status = self.child.wait()?;
        ensure!(
            status.success(),
            "{} worker exited with status {status}",
            self.label
        );
        Ok(())
    }
}

struct InterleavedRow {
    base: BenchStats,
    pr: BenchStats,
    median_delta_pct: f64,
    paired_median_delta_pct: f64,
    regressed: bool,
}

fn run_interleaved_ab(
    base_binary: &Path,
    warmup: usize,
    trials: usize,
    json_out: Option<&Path>,
) -> Result<bool> {
    let self_binary = std::env::current_exe().context("locating current benchmark binary")?;
    let mut base_worker = WorkerHandle::spawn("base", base_binary)?;
    let mut pr_worker = WorkerHandle::spawn("pr", &self_binary)?;

    let mut rows = Vec::with_capacity(BENCH_CATALOG.len());
    let mut pr_stats_all = Vec::with_capacity(BENCH_CATALOG.len());

    for &meta in BENCH_CATALOG {
        let base_prep = base_worker.prep(meta.name)?;
        let pr_prep = pr_worker.prep(meta.name)?;
        ensure!(
            base_prep.ops_per_trial == pr_prep.ops_per_trial,
            "ops_per_trial mismatch for '{}': base={} vs pr={}",
            meta.name,
            base_prep.ops_per_trial,
            pr_prep.ops_per_trial
        );

        let mut base_samples = Vec::with_capacity(trials);
        let mut pr_samples = Vec::with_capacity(trials);
        let mut paired_deltas = Vec::with_capacity(trials);

        for round in 0..(warmup + trials) {
            let (base_ns, pr_ns) = if round.is_multiple_of(2) {
                let b = base_worker.run_trial()?;
                let p = pr_worker.run_trial()?;
                (b, p)
            } else {
                let p = pr_worker.run_trial()?;
                let b = base_worker.run_trial()?;
                (b, p)
            };

            if round >= warmup {
                let b_per_op = base_ns as f64 / meta.ops_per_trial as f64;
                let p_per_op = pr_ns as f64 / meta.ops_per_trial as f64;
                base_samples.push(b_per_op);
                pr_samples.push(p_per_op);
                if b_per_op > 0.0 {
                    paired_deltas.push(((p_per_op - b_per_op) / b_per_op) * 100.0);
                }
            }
        }

        let base_stats = compute_stats(meta, &base_samples);
        let pr_stats = compute_stats(meta, &pr_samples);
        let median_delta_pct = if base_stats.median_ns_per_op > 0.0 {
            ((pr_stats.median_ns_per_op - base_stats.median_ns_per_op)
                / base_stats.median_ns_per_op)
                * 100.0
        } else {
            0.0
        };
        paired_deltas.sort_by(|a, b| a.total_cmp(b));
        let paired_median_delta_pct = if paired_deltas.is_empty() {
            0.0
        } else {
            percentile_sorted(&paired_deltas, 0.50)
        };
        let regressed = median_delta_pct > meta.max_regression_pct;
        pr_stats_all.push(pr_stats.clone());
        rows.push(InterleavedRow {
            base: base_stats,
            pr: pr_stats,
            median_delta_pct,
            paired_median_delta_pct,
            regressed,
        });
    }

    base_worker.shutdown()?;
    pr_worker.shutdown()?;

    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!(
        "\nStep 3 Interleaved A/B Results (profile={build_profile}, os={}, arch={}, warmup={warmup}, trials={trials})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "{:<40} {:>11} {:>11} {:>9} {:>10} {:>8} {:>8} {:>8} {:>10}",
        "benchmark",
        "base(ns)",
        "pr(ns)",
        "delta(%)",
        "paired(%)",
        "b_iqr%",
        "p_iqr%",
        "gate(%)",
        "status"
    );
    println!("{}", "-".repeat(123));

    let mut all_pass = true;
    for r in &rows {
        if r.regressed {
            all_pass = false;
        }
        let status = if r.regressed {
            "REGRESSION"
        } else if r.median_delta_pct < -r.pr.max_regression_pct {
            "FASTER"
        } else {
            "PASS"
        };
        println!(
            "{:<40} {:>11.2} {:>11.2} {:>+9.2} {:>+10.2} {:>8.2} {:>8.2} {:>8.2} {:>10}",
            r.pr.name,
            r.base.median_ns_per_op,
            r.pr.median_ns_per_op,
            r.median_delta_pct,
            r.paired_median_delta_pct,
            r.base.iqr_pct,
            r.pr.iqr_pct,
            r.pr.max_regression_pct,
            status
        );
    }

    if let Some(out_path) = json_out {
        let report = BenchReport {
            schema_version: 2,
            build_profile: build_profile.to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            warmup,
            trials,
            benchmarks: pr_stats_all,
        };
        fs::write(out_path, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("writing JSON report to {}", out_path.display()))?;
    }

    Ok(all_pass)
}

// =============================================================================
// Standalone Runner & `--compare` Quick Check
// =============================================================================

fn print_results_table(report: &BenchReport) {
    println!(
        "\nStep 3 Hot-Path Benchmark Results (profile={}, os={}, arch={}, warmup={}, trials={})",
        report.build_profile, report.os, report.arch, report.warmup, report.trials
    );
    println!(
        "{:<40} {:>10} {:>11} {:>11} {:>11} {:>11} {:>7} {:>7} {:>8}",
        "benchmark",
        "ops/trial",
        "median(ns)",
        "min(ns)",
        "p95(ns)",
        "max(ns)",
        "iqr(%)",
        "cv(%)",
        "gate(%)"
    );
    println!("{}", "-".repeat(124));
    for b in &report.benchmarks {
        println!(
            "{:<40} {:>10} {:>11.2} {:>11.2} {:>11.2} {:>11.2} {:>7.2} {:>7.2} {:>8.2}",
            b.name,
            b.ops_per_trial,
            b.median_ns_per_op,
            b.min_ns_per_op,
            b.p95_ns_per_op,
            b.max_ns_per_op,
            b.iqr_pct,
            b.cv_pct,
            b.max_regression_pct
        );
    }
}

fn compare_against_baseline(current: &BenchReport, baseline_path: &Path) -> Result<bool> {
    let raw = fs::read_to_string(baseline_path)
        .with_context(|| format!("reading baseline JSON {}", baseline_path.display()))?;
    let baseline: BenchReport = serde_json::from_str(&raw)
        .with_context(|| format!("parsing baseline JSON {}", baseline_path.display()))?;

    println!("\nQuick Comparison vs. Baseline JSON (gate: delta_pct <= +max_regression_pct)");
    println!(
        "{:<40} {:>11} {:>11} {:>10} {:>9} {:>10}",
        "benchmark", "base(ns)", "curr(ns)", "delta(%)", "gate(%)", "status"
    );
    println!("{}", "-".repeat(96));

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
        let limit = curr.max_regression_pct;
        let regressed = delta_pct > limit;
        if regressed {
            all_pass = false;
        }
        let status = if regressed {
            "REGRESSION"
        } else if delta_pct < -limit {
            "FASTER"
        } else {
            "PASS"
        };
        println!(
            "{:<40} {:>11.2} {:>11.2} {:>+10.2} {:>9.2} {:>10}",
            curr.name, base.median_ns_per_op, curr.median_ns_per_op, delta_pct, limit, status
        );
    }
    Ok(all_pass)
}

fn run_standalone(
    warmup: usize,
    trials: usize,
    json_out: Option<&Path>,
    compare: Option<&Path>,
) -> Result<bool> {
    let mut benchmarks = Vec::with_capacity(BENCH_CATALOG.len());
    for &meta in BENCH_CATALOG {
        let mut w = build_workload(meta.name)?;
        for _ in 0..warmup {
            black_box(w.run_trial_ns());
        }
        let mut samples = Vec::with_capacity(trials);
        for _ in 0..trials {
            let ns = w.run_trial_ns();
            samples.push(ns as f64 / meta.ops_per_trial as f64);
        }
        benchmarks.push(compute_stats(meta, &samples));
    }

    let report = BenchReport {
        schema_version: 2,
        build_profile: if cfg!(debug_assertions) {
            "debug".to_owned()
        } else {
            "release".to_owned()
        },
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        warmup,
        trials,
        benchmarks,
    };

    print_results_table(&report);

    if let Some(out_path) = json_out {
        fs::write(out_path, serde_json::to_string_pretty(&report)?)
            .with_context(|| format!("writing JSON report to {}", out_path.display()))?;
    }

    if let Some(baseline_path) = compare {
        return compare_against_baseline(&report, baseline_path);
    }

    Ok(true)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!(
                "ERROR: One or more Step 3 hot paths regressed beyond fixed max_regression_pct gate."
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
    if cli.ab_worker {
        run_ab_worker()?;
        return Ok(true);
    }
    if cli.trials == 0 {
        bail!("--trials must be >= 1");
    }
    if cli.interleave_base.is_some() && cli.compare.is_some() {
        bail!("--interleave-base and --compare are mutually exclusive");
    }

    if let Some(base_binary) = &cli.interleave_base {
        return run_interleaved_ab(base_binary, cli.warmup, cli.trials, cli.json_out.as_deref());
    }

    run_standalone(
        cli.warmup,
        cli.trials,
        cli.json_out.as_deref(),
        cli.compare.as_deref(),
    )
}
