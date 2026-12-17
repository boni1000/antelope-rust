//! Step 3 PR 0 — Hot-Path Benchmark Harness, Interleaved A/B Runner & Strict Regression Gates.
//!
//! Benchmarks the exact Step 3 profile-module hot paths using fixed deterministic workload seeds
//! (zero randomness across runs):
//!
//! - Per-function built-in `IntrinsicId` dispatch (`dispatch.rs:164`, **3% median gate**):
//!   1. `host_call_current_time` — `IntrinsicId::CurrentTime`
//!   2. `host_call_db_find_i64`  — `IntrinsicId::DbFindI64` (64-row table)
//!   3. `host_call_db_get_i64`   — legacy `InMemoryHostBackend` `IntrinsicId::DbGetI64`
//!      (allocating test-double `v.clone()`; **`REPORT_ONLY`**, non-gating)
//!   4. `host_call_db_get_i64_zero_copy` — `IntrinsicId::DbGetI64` zero-copy `db_get_i64_into`
//!      (32-byte row read directly into linear memory; **`REPORT_ONLY`**, non-gating while
//!      ~6 ns per-process additive stall is investigated; `per_tx_apply` covers production reads)
//!   5. `host_call_sha256_64b`   — `IntrinsicId::Sha256` (64-byte linear-memory digest)
//!   6. `host_call_is_feature_activated_known` — `IntrinsicId::IsFeatureActivated` via
//!      `ApplyHostBackend` for an active registered Spring digest
//!   7. `host_call_is_feature_activated_unknown` — `IntrinsicId::IsFeatureActivated` via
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
//! # Required Step 3 gate: single-core-pinned interleaved per-PR A/B + cumulative PR 0 A/B
//! # (`--cumulative-base` against pinned PR 0 `3b8de6d6172dc5516b4e18a0f3b32470b2439ed6` is REQUIRED
//! # whenever the per-PR gate is required)
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --worker-respawn-every 3 \
//!     --interleave-base /path/to/base_bench_step3_hotpaths \
//!     --cumulative-base /path/to/pr0_bench_step3_hotpaths
//!
//! # Legacy single-worker mode (`--worker-respawn-every 0`) for before/after A/A comparisons:
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --worker-respawn-every 0 \
//!     --interleave-base /path/to/base_bench_step3_hotpaths
//!
//! # Quick check / report-only (non-gating — use single-core-pinned --interleave-base for gating):
//! # capture JSON baseline and compare on the same host
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --json-out baseline.json
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --compare baseline.json
//! # Report-only diagnostic against a saved PR 0 JSON (non-gating; use --cumulative-base for gating)
//! cargo run --release -p antelope-node --example bench_step3_hotpaths -- \
//!     --warmup 5 --trials 30 --cumulative-compare pr0-baseline.json
//! ```

use std::collections::BTreeSet;
use std::fs;
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::Instant;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ActionAdmissionContext, ActionAdmissionError, ActionAdmissionRegistry,
    ActionReceiptExtensionContext, ActionReceiptExtensionError, ApplyActionParams,
    ApplyHostBackend, Authority, ChainPermissionRow, CodeCacheBinding, EOSIO_ACCOUNT,
    ExecutionTier, FeatureSet, NativeActionRegistry, ProduceBlockRequest, ProfileActionHooks,
    ProfileNativeActionOverrides, ProfileShipTables, ProtocolFeature, ProtocolFeatureRegistry,
    RuleFlags, SHIP_TABLE_ORDER, SavannaChainController, ShipTableRegistry,
    build_ship_block_deltas_ordered, eos_percent, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_host::{
    CodeHashInfo, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError, HostRuntime,
    InMemoryHostBackend, IntrinsicId,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedBlock, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
};
use antelope_state::{
    ChainState, Float64Key, Float128Key, Key256, MemBackend, OrderedTableDiff, ReversibleLimits,
    SlotMap, SnapshotInput,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GeneratedTransactionRow,
        GlobalPropertyRow, PermissionLinkRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow,
        ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
        WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_engine::TrapKind;
use antelope_wasm_frontend::{FEAT_ALL, HostFunctionRegistry, whitelisted_intrinsics_for_mask};
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// =============================================================================
// Benchmark Registry & Strict Regression Thresholds
// =============================================================================

const GATE_STRICT_PCT: f64 = 3.0;
const GATE_STANDARD_PCT: f64 = 5.0;

/// Strict cutoff below which the compile-time sub-ns absolute floor applies.
/// Every benchmark with `base_median_ns >= 10.0` keeps its pure percentage gate
/// (zero loosening at or above `10.0 ns`).
const SUB_NS_FLOOR_CUTOFF_NS: f64 = 10.0;

/// Compile-time absolute median slowdown floor (ns) for benchmarks strictly below
/// `SUB_NS_FLOOR_CUTOFF_NS` (`10.0 ns`, covering sub-10 ns host calls such as
/// `host_call_current_time`).
///
/// Calibration & operational basis (`warmup = 5`, `trials = 30`, release):
/// - Single-core-pinned 5x A/A on `48924745`: max `|paired(ns)| = 0.041 ns`, max `|delta(ns)| = 0.03 ns`
///   (IQR `2.29%-7.93%`). Because single-core-pinned same-binary A/A is only `0.041 ns`, the
///   `0.20 ns` floor's real operational basis is absorbing cross-binary zero-instruction-diff
///   64-byte cache-line alignment shifts (`+0.12 ns` on PR #151, `+0.09 ns` on PR #147) alongside
///   unpinned quiet-host A/A variance (`max |paired(ns)| = 0.176 ns`, `max |delta(ns)| = 0.17 ns`
///   across 5 runs on `48924745`, rounding cleanly up to `0.20 ns`).
/// - Revisit `FIXED_NS_FLOOR` if single-core-pinned runs repeatedly land near `0.20 ns`.
/// - MUST remain a compile-time constant — never derived dynamically from the run being judged.
const FIXED_NS_FLOOR: f64 = 0.20;

/// Pinned Step 3 PR 0 cumulative baseline commit (`Merge pull request #134 from
/// eosrio/feat/step3-pr0-spring-gates`; see `docs/research/step3-baseline-gates.md`).
const PINNED_PR0_BASELINE_COMMIT: &str = "3b8de6d6172dc5516b4e18a0f3b32470b2439ed6";

/// Cumulative percentage budget multiplier against the pinned PR 0 baseline
/// (`6.0%` for 3% strict benchmarks, `10.0%` for 5% standard benchmarks).
const CUMULATIVE_GATE_PCT_MULTIPLIER: f64 = 2.0;

/// Compile-time cumulative absolute slowdown cap (ns) for benchmarks strictly below
/// `SUB_NS_FLOOR_CUTOFF_NS` (`10.0 ns`) against the pinned PR 0 baseline.
/// Prevents repeated per-PR `+0.20 ns` steps from silently accumulating (e.g., 3x `+0.20 ns`
/// = `+0.60 ns` or 10x `+0.20 ns` = `+2.00 ns` both fail loudly).
const CUMULATIVE_SUB_NS_MAX_DELTA_NS: f64 = 0.50;

/// Default cadence (in measured trials) for respawning both `--ab-worker` child processes
/// during interleaved A/B runs (`3` -> 10 independent OS processes per binary over 30 trials).
/// Passing `--worker-respawn-every 0` disables mid-benchmark respawning and preserves legacy
/// single-worker behavior.
const DEFAULT_WORKER_RESPAWN_EVERY: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GateMode {
    PerPr,
    Cumulative,
}

impl GateMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::PerPr => "per_pr",
            Self::Cumulative => "cumulative",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComparisonSource {
    /// Interleaved A/B against a compiled binary (`--interleave-base` / `--cumulative-base`).
    InterleavedBinary,
    /// Cross-session comparison against a saved JSON report (`--compare` / `--cumulative-compare`).
    JsonReport,
}

impl ComparisonSource {
    const fn is_gating(self) -> bool {
        match self {
            Self::InterleavedBinary => true,
            Self::JsonReport => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GateRule {
    Pct,
    Floor,
    CumPct,
    CumFloor,
    None,
}

impl GateRule {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pct => "pct",
            Self::Floor => "floor",
            Self::CumPct => "cum_pct",
            Self::CumFloor => "cum_floor",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum GateStatus {
    Pass,
    Faster,
    Regression,
    NoBaseline,
    ReportOnly,
}

impl GateStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Faster => "FASTER",
            Self::Regression => "REGRESSION",
            Self::NoBaseline => "NO_BASELINE",
            Self::ReportOnly => "REPORT_ONLY",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GateEvaluation {
    mode: GateMode,
    rule: GateRule,
    status: GateStatus,
    delta_ns: f64,
    delta_pct: f64,
    pct_gate_pct: f64,
    pct_gate_ns: f64,
    floor_ns: Option<f64>,
    effective_limit_ns: f64,
    regressed: bool,
}

impl GateEvaluation {
    fn format_gate_limit(&self) -> String {
        if self.floor_ns.is_some() {
            format!("{:.2}ns", self.effective_limit_ns)
        } else {
            format!("{:.2}%", self.pct_gate_pct)
        }
    }
}

fn evaluate_gate(
    base_median_ns: f64,
    pr_median_ns: f64,
    max_regression_pct: f64,
    mode: GateMode,
) -> GateEvaluation {
    let delta_ns = pr_median_ns - base_median_ns;
    let delta_pct = if base_median_ns > 0.0 {
        (delta_ns / base_median_ns) * 100.0
    } else {
        0.0
    };

    let (pct_gate_pct, floor_candidate_ns, pct_rule, floor_rule) = match mode {
        GateMode::PerPr => (
            max_regression_pct,
            FIXED_NS_FLOOR,
            GateRule::Pct,
            GateRule::Floor,
        ),
        GateMode::Cumulative => (
            max_regression_pct * CUMULATIVE_GATE_PCT_MULTIPLIER,
            CUMULATIVE_SUB_NS_MAX_DELTA_NS,
            GateRule::CumPct,
            GateRule::CumFloor,
        ),
    };

    let pct_gate_ns = if base_median_ns > 0.0 {
        base_median_ns * (pct_gate_pct / 100.0)
    } else {
        0.0
    };

    // Sub-ns absolute floor applies ONLY strictly below SUB_NS_FLOOR_CUTOFF_NS (10.0 ns).
    // Every benchmark >= 10.0 ns keeps its pure percentage gate with zero loosening.
    let floor_eligible = base_median_ns > 0.0 && base_median_ns < SUB_NS_FLOOR_CUTOFF_NS;
    let floor_active = floor_eligible && floor_candidate_ns > pct_gate_ns;

    let (floor_ns, effective_limit_ns, regressed, rule) = if floor_active {
        let regressed = delta_ns > floor_candidate_ns;
        let rule = if delta_ns > pct_gate_ns {
            floor_rule
        } else {
            pct_rule
        };
        (
            Some(floor_candidate_ns),
            floor_candidate_ns,
            regressed,
            rule,
        )
    } else {
        let regressed = delta_pct > pct_gate_pct;
        (None, pct_gate_ns, regressed, pct_rule)
    };

    let status = if regressed {
        GateStatus::Regression
    } else if floor_active {
        if delta_ns < -effective_limit_ns {
            GateStatus::Faster
        } else {
            GateStatus::Pass
        }
    } else if delta_pct < -pct_gate_pct {
        GateStatus::Faster
    } else {
        GateStatus::Pass
    };

    GateEvaluation {
        mode,
        rule,
        status,
        delta_ns,
        delta_pct,
        pct_gate_pct,
        pct_gate_ns,
        floor_ns,
        effective_limit_ns,
        regressed,
    }
}

#[derive(Debug, Clone, Copy)]
struct BenchMeta {
    name: &'static str,
    description: &'static str,
    ops_per_trial: u64,
    max_regression_pct: f64,
    report_only: bool,
}

const BENCH_CATALOG: &[BenchMeta] = &[
    BenchMeta {
        name: "host_call_current_time",
        description: "Built-in IntrinsicId::CurrentTime host dispatch (dispatch_id)",
        ops_per_trial: 15_000_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "host_call_db_find_i64",
        description: "Built-in IntrinsicId::DbFindI64 host dispatch over 64-row table",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "host_call_db_get_i64",
        description: "Legacy InMemoryHostBackend DbGetI64 (allocating test-double v.clone(); report-only)",
        ops_per_trial: 1_500_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: true,
    },
    BenchMeta {
        name: "host_call_db_get_i64_zero_copy",
        description: "IntrinsicId::DbGetI64 zero-copy db_get_i64_into reading 32B row into memory (report-only)",
        ops_per_trial: 1_500_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: true,
    },
    BenchMeta {
        name: "host_call_sha256_64b",
        description: "Built-in IntrinsicId::Sha256 host dispatch over 64B linear-memory slice",
        ops_per_trial: 800_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "host_call_is_feature_activated_known",
        description: "ApplyHostBackend::is_feature_activated for an active registered digest (RuleFlags lookup)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "host_call_is_feature_activated_unknown",
        description: "ApplyHostBackend::is_feature_activated for an unknown digest (single lookup, zero scan/hash)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "extension_intrinsic_dispatch",
        description: "HostRuntime::dispatch(\"ed25519_verify\") early return before curve math (sig_len=63)",
        ops_per_trial: 2_000_000,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "extension_intrinsic_call",
        description: "HostRuntime::dispatch(\"ed25519_verify\") full RFC 8032 TEST 2 verification",
        ops_per_trial: 1_500,
        max_regression_pct: GATE_STANDARD_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "per_tx_apply",
        description: "Full Spring tx apply + K1 recovery + Wasmi KV upsert + receipt/mroot (800 txs/trial)",
        ops_per_trial: 800,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "state_point_lookup",
        description: "ChainState::kv_get -> FinalizedBackend::get across 4,096 populated KV rows",
        ops_per_trial: 400_000,
        max_regression_pct: GATE_STANDARD_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "ship_delta_build",
        description: "build_ship_block_deltas_ordered + to_ship_bytes across all 19 SHIP_TABLE_ORDER tables",
        ops_per_trial: 1_600,
        max_regression_pct: GATE_STANDARD_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "snapshot_export",
        description: "ChainState::export_to_v8_snapshot_writer across populated multi-table state (25 sections)",
        ops_per_trial: 25,
        max_regression_pct: GATE_STANDARD_PCT,
        report_only: false,
    },
    BenchMeta {
        name: "per_tx_apply_noop_admission_hook",
        description: "Full test_v0 tx apply with no-op pre-dispatch admission + receipt extension hooks registered (800 txs/trial)",
        ops_per_trial: 800,
        max_regression_pct: GATE_STRICT_PCT,
        report_only: false,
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
    /// Respawn both `--ab-worker` child processes every N measured trials during interleaved A/B
    /// runs so per-process state (ASLR heap layout, `HashMap` `RandomState`, allocator buckets)
    /// averages across independent OS processes (default 3 -> 10 processes over 30 trials; 0
    /// disables mid-benchmark respawning and preserves legacy single-worker behavior).
    #[arg(long, default_value_t = DEFAULT_WORKER_RESPAWN_EVERY)]
    worker_respawn_every: usize,
    /// Optional path to write the JSON benchmark report.
    #[arg(long)]
    json_out: Option<PathBuf>,
    /// QUICK CHECK / REPORT ONLY (non-gating — use single-core-pinned --interleave-base for gating): compare standalone run against a previously saved JSON baseline.
    #[arg(long)]
    compare: Option<PathBuf>,
    /// Primary per-PR gate: interleaved trial-by-trial A/B comparison against a base binary on the same host.
    #[arg(long)]
    interleave_base: Option<PathBuf>,
    /// Required cumulative drift gate: interleaved A/B against the pinned PR 0 baseline binary (3b8de6d6172d).
    #[arg(long)]
    cumulative_base: Option<PathBuf>,
    /// Report-only diagnostic (non-gating): compare against a saved PR 0 baseline JSON (use --cumulative-base for gating).
    #[arg(long)]
    cumulative_compare: Option<PathBuf>,
    /// Internal persistent worker mode used by `--interleave-base` / `--cumulative-base`.
    #[arg(long, hide = true)]
    ab_worker: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchComparison {
    name: String,
    mode: GateMode,
    #[serde(default = "default_true")]
    gating: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_median_ns: Option<f64>,
    pr_median_ns: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta_ns: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paired_delta_ns: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paired_delta_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_iqr_pct: Option<f64>,
    pr_iqr_pct: f64,
    gate_pct: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_limit_ns: Option<f64>,
    rule: GateRule,
    status: GateStatus,
    regressed: bool,
}

impl BenchComparison {
    fn no_baseline(pr: &BenchStats, mode: GateMode, gating: bool) -> Self {
        let gate_pct = match mode {
            GateMode::PerPr => pr.max_regression_pct,
            GateMode::Cumulative => pr.max_regression_pct * CUMULATIVE_GATE_PCT_MULTIPLIER,
        };
        Self {
            name: pr.name.clone(),
            mode,
            gating,
            base_median_ns: None,
            pr_median_ns: pr.median_ns_per_op,
            delta_ns: None,
            delta_pct: None,
            paired_delta_ns: None,
            paired_delta_pct: None,
            base_iqr_pct: None,
            pr_iqr_pct: pr.iqr_pct,
            gate_pct,
            effective_limit_ns: None,
            rule: GateRule::None,
            status: GateStatus::NoBaseline,
            regressed: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct BinaryDigests {
    pr_bin_sha256: Option<String>,
    base_bin_sha256: Option<String>,
    cumulative_base_bin_sha256: Option<String>,
}

fn hash_file_sha256(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("opening binary {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading binary {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchReport {
    schema_version: u32,
    build_profile: String,
    os: String,
    arch: String,
    warmup: usize,
    trials: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker_respawn_every: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pr_bin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_bin_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cumulative_base_bin_sha256: Option<String>,
    benchmarks: Vec<BenchStats>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    comparisons: Vec<BenchComparison>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchStats {
    name: String,
    description: String,
    ops_per_trial: u64,
    max_regression_pct: f64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    report_only: bool,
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
        report_only: meta.report_only,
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
        "host_call_db_get_i64_zero_copy" => Box::new(HostDbGetZeroCopyWorkload::new(meta)),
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
        "per_tx_apply_noop_admission_hook" => {
            Box::new(PerTxApplyWorkload::new_with_noop_hooks(meta))
        }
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

/// Zero-copy [`HostBackend`] wrapper around [`InMemoryHostBackend`] strictly for benchmarking
/// `IntrinsicId::DbGetI64` without per-call `Vec<u8>` heap allocation (`v.clone()`), mirroring
/// production `ApplyHostBackend::db_get_i64_into` without modifying `crates/execution/`.
struct ZeroCopyDbGetBackend {
    inner: InMemoryHostBackend,
    itr_slots: Vec<Option<(u64, u64, u64, u64)>>,
}

impl ZeroCopyDbGetBackend {
    fn new(inner: InMemoryHostBackend) -> Self {
        Self {
            inner,
            itr_slots: Vec::new(),
        }
    }

    fn record_itr(&mut self, itr: i32, key: (u64, u64, u64, u64)) {
        if let Ok(idx) = usize::try_from(itr) {
            if idx >= self.itr_slots.len() {
                self.itr_slots.resize(idx + 1, None);
            }
            self.itr_slots[idx] = Some(key);
        }
    }
}

impl HostBackend for ZeroCopyDbGetBackend {
    fn receiver(&self) -> Name {
        self.inner.receiver()
    }

    fn action_data(&self) -> &[u8] {
        self.inner.action_data()
    }

    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
        self.inner.set_action_return_value(data)
    }

    fn current_time_us(&self) -> u64 {
        self.inner.current_time_us()
    }

    fn publication_time_us(&self) -> u64 {
        self.inner.publication_time_us()
    }

    fn block_num(&self) -> u32 {
        self.inner.block_num()
    }

    fn sender(&self) -> Name {
        self.inner.sender()
    }

    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
        self.inner.is_feature_activated(feature_digest)
    }

    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError> {
        self.inner.get_code_hash(account)
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }

    fn is_context_free(&self) -> bool {
        self.inner.is_context_free()
    }

    fn is_speculative_block(&self) -> bool {
        self.inner.is_speculative_block()
    }

    fn is_privileged_receiver(&self) -> bool {
        self.inner.is_privileged_receiver()
    }

    fn is_modern_crypto_v1_active(&self) -> bool {
        self.inner.is_modern_crypto_v1_active()
    }

    fn is_rsa_sha256_verify_active(&self) -> bool {
        self.inner.is_rsa_sha256_verify_active()
    }

    fn is_modern_crypto_v2_active(&self, name: &str) -> bool {
        self.inner.is_modern_crypto_v2_active(name)
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        self.inner.check_deadline()
    }

    fn contracts_console(&self) -> bool {
        self.inner.contracts_console()
    }

    fn console_append(&mut self, text: &str) {
        self.inner.console_append(text);
    }

    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        self.inner.require_auth(account)
    }

    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
        self.inner.require_auth2(account, permission)
    }

    fn has_auth(&self, account: Name) -> bool {
        self.inner.has_auth(account)
    }

    fn require_recipient(&mut self, recipient: Name) -> Result<(), HostError> {
        self.inner.require_recipient(recipient)
    }

    fn is_account(&self, account: Name) -> bool {
        self.inner.is_account(account)
    }

    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.inner.send_inline(serialized_action)
    }

    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.inner.send_context_free_inline(serialized_action)
    }

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError> {
        let itr = self.inner.db_store_i64(scope, table, payer, id, data)?;
        self.record_itr(
            itr,
            (
                self.inner.receiver.as_u64(),
                scope.as_u64(),
                table.as_u64(),
                id,
            ),
        );
        Ok(itr)
    }

    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError> {
        self.inner.db_update_i64(iterator, payer, data)
    }

    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
        self.inner.db_remove_i64(iterator)?;
        if let Ok(idx) = usize::try_from(iterator)
            && let Some(slot) = self.itr_slots.get_mut(idx)
        {
            *slot = None;
        }
        Ok(())
    }

    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
        self.inner.db_get_i64(iterator)
    }

    fn db_get_i64_into(&self, iterator: i32, dst: &mut [u8]) -> Result<usize, HostError> {
        let (code, scope, table, pk) = usize::try_from(iterator)
            .ok()
            .and_then(|idx| self.itr_slots.get(idx).copied().flatten())
            .ok_or_else(|| HostError::Database {
                reason: format!("invalid or removed iterator {iterator}"),
            })?;
        let (_, payload) = self
            .inner
            .kv_tables
            .get(&(code, scope, table))
            .and_then(|rows| rows.get(&pk))
            .ok_or_else(|| HostError::Database {
                reason: "row missing".to_owned(),
            })?;
        if dst.is_empty() {
            return Ok(payload.len());
        }
        let copy_len = dst.len().min(payload.len());
        dst[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok(copy_len)
    }

    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        let prev = usize::try_from(iterator)
            .ok()
            .and_then(|idx| self.itr_slots.get(idx).copied().flatten());
        let (next_itr, next_pk) = self.inner.db_next_i64(iterator)?;
        if let (Some((code, scope, table, _)), Some(pk)) = (prev, next_pk) {
            self.record_itr(next_itr, (code, scope, table, pk));
        }
        Ok((next_itr, next_pk))
    }

    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        let prev = usize::try_from(iterator)
            .ok()
            .and_then(|idx| self.itr_slots.get(idx).copied().flatten());
        let (prev_itr, prev_pk) = self.inner.db_previous_i64(iterator)?;
        if let (Some((code, scope, table, _)), Some(pk)) = (prev, prev_pk) {
            self.record_itr(prev_itr, (code, scope, table, pk));
        }
        Ok((prev_itr, prev_pk))
    }

    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let itr = self.inner.db_find_i64(code, scope, table, id)?;
        if itr >= 0 {
            self.record_itr(itr, (code.as_u64(), scope.as_u64(), table.as_u64(), id));
        }
        Ok(itr)
    }

    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let itr = self.inner.db_lowerbound_i64(code, scope, table, id)?;
        if itr >= 0 {
            let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
            if let Some(pk) = self
                .inner
                .kv_tables
                .get(&tkey)
                .and_then(|rows| rows.range(id..).next())
                .map(|(&pk, _)| pk)
            {
                self.record_itr(itr, (tkey.0, tkey.1, tkey.2, pk));
            }
        }
        Ok(itr)
    }

    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        let itr = self.inner.db_upperbound_i64(code, scope, table, id)?;
        if itr >= 0 {
            let tkey = (code.as_u64(), scope.as_u64(), table.as_u64());
            if let Some(pk) = self
                .inner
                .kv_tables
                .get(&tkey)
                .and_then(|rows| {
                    rows.range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                        .next()
                })
                .map(|(&pk, _)| pk)
            {
                self.record_itr(itr, (tkey.0, tkey.1, tkey.2, pk));
            }
        }
        Ok(itr)
    }

    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
        self.inner.db_end_i64(code, scope, table)
    }

    fn db_sec_store(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        self.inner.db_sec_store(scope, table, payer, id, secondary)
    }

    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        self.inner.db_sec_update(kind, iterator, payer, secondary)
    }

    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
        self.inner.db_sec_remove(kind, iterator)
    }

    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        self.inner
            .db_sec_find_primary(kind, code, scope, table, primary)
    }

    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.inner
            .db_sec_find_secondary(code, scope, table, secondary)
    }

    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.inner.db_sec_lowerbound(code, scope, table, secondary)
    }

    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.inner.db_sec_upperbound(code, scope, table, secondary)
    }

    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError> {
        self.inner.db_sec_end(kind, code, scope, table)
    }

    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.inner.db_sec_next(kind, iterator)
    }

    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.inner.db_sec_previous(kind, iterator)
    }
}

fn seeded_zero_copy_host_runtime() -> (Name, Name, Name, HostRuntime<ZeroCopyDbGetBackend>) {
    let contract = n("benchhost");
    let scope = n("benchhost");
    let table = n("items");
    let mut backend = ZeroCopyDbGetBackend::new(InMemoryHostBackend::new(contract));
    for pk in 0u64..64 {
        let val = [pk as u8; 32];
        backend
            .db_store_i64(scope, table, contract, pk, &val)
            .expect("seed zero-copy host kv row");
    }
    (contract, scope, table, HostRuntime::new(backend))
}

struct HostDbGetZeroCopyWorkload {
    meta: BenchMeta,
    rt: HostRuntime<ZeroCopyDbGetBackend>,
    itrs: [u64; 64],
    mem: Vec<u8>,
}

impl HostDbGetZeroCopyWorkload {
    fn new(meta: BenchMeta) -> Self {
        let (contract, scope, table, mut rt) = seeded_zero_copy_host_runtime();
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

impl BenchWorkload for HostDbGetZeroCopyWorkload {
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

fn noop_admission_hook(_ctx: &ActionAdmissionContext<'_>) -> Result<(), ActionAdmissionError> {
    Ok(())
}

fn noop_receipt_extension_hook(
    _ctx: &ActionReceiptExtensionContext<'_>,
) -> Result<Option<Vec<u8>>, ActionReceiptExtensionError> {
    Ok(None)
}

struct PerTxApplyHookConfig {
    feature_registry: Arc<ProtocolFeatureRegistry>,
    native_action_registry: Arc<NativeActionRegistry>,
    action_admission_registry: Arc<ActionAdmissionRegistry>,
    ship_table_registry: Arc<ShipTableRegistry>,
    code_cache_binding: CodeCacheBinding,
}

struct PerTxApplyWorkload {
    meta: BenchMeta,
    spec: ChainSpec,
    base_snap: Vec<u8>,
    prime_block: Vec<u8>,
    timed_blocks: Vec<Vec<u8>>,
    hook_cfg: Option<PerTxApplyHookConfig>,
}

impl PerTxApplyWorkload {
    fn new(meta: BenchMeta) -> Self {
        Self::build(meta, false)
    }

    fn new_with_noop_hooks(meta: BenchMeta) -> Self {
        Self::build(meta, true)
    }

    fn build(meta: BenchMeta, with_noop_hooks: bool) -> Self {
        let mut spec = bench_spec();
        let hook_cfg = if with_noop_hooks {
            spec.extensions.profile = "test_v0".parse().expect("valid test_v0 profile id");
            let feature_registry = ProtocolFeatureRegistry::spring_shared();
            let native_action_registry = Arc::new(
                NativeActionRegistry::from_profile_overrides(
                    "test_v0",
                    "0.1.0",
                    ProfileNativeActionOverrides::NONE,
                )
                .expect("test_v0 native registry"),
            );
            let action_admission_registry = Arc::new(
                ActionAdmissionRegistry::from_profile_hooks(
                    "test_v0",
                    "0.1.0",
                    SlotMap::spring(),
                    ProfileActionHooks {
                        admission: Some(noop_admission_hook),
                        receipt_extension: Some(noop_receipt_extension_hook),
                    },
                )
                .expect("test_v0 action admission registry"),
            );
            let ship_table_registry = Arc::new(
                ShipTableRegistry::build(&SlotMap::spring(), ProfileShipTables::NONE)
                    .expect("test_v0 ship table registry"),
            );
            let code_cache_binding = CodeCacheBinding::new(
                "test_v0",
                "antelope-profile-test-v0",
                "0.1.0",
                HostFunctionRegistry::builtin().fingerprint(),
            )
            .expect("test_v0 code cache binding");
            Some(PerTxApplyHookConfig {
                feature_registry,
                native_action_registry,
                action_admission_registry,
                ship_table_registry,
                code_cache_binding,
            })
        } else {
            None
        };
        let make_ctrl = |state: ChainState<MemBackend>| -> SavannaChainController<MemBackend> {
            if let Some(cfg) = &hook_cfg {
                let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
                    spec.clone(),
                    state,
                    ExecutionTier::Wasmi,
                    None,
                    Arc::clone(&cfg.feature_registry),
                )
                .unwrap();
                ctrl.set_native_action_registry(Arc::clone(&cfg.native_action_registry))
                    .unwrap();
                ctrl.set_action_admission_registry(Arc::clone(&cfg.action_admission_registry))
                    .unwrap();
                ctrl.set_ship_table_registry(Arc::clone(&cfg.ship_table_registry))
                    .unwrap();
                ctrl.set_code_cache_binding(cfg.code_cache_binding.clone())
                    .unwrap();
                ctrl
            } else {
                SavannaChainController::from_chain_state_with_tier(
                    spec.clone(),
                    state,
                    ExecutionTier::Wasmi,
                )
                .unwrap()
            }
        };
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

        let mut sync_ctrl = make_ctrl(init_state);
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
            let mut scratch_ctrl = make_ctrl(scratch_state);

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
            hook_cfg,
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
        let mut ctrl = if let Some(cfg) = &self.hook_cfg {
            let mut c = SavannaChainController::from_chain_state_with_feature_registry(
                self.spec.clone(),
                st,
                ExecutionTier::Wasmi,
                None,
                Arc::clone(&cfg.feature_registry),
            )
            .unwrap();
            c.set_native_action_registry(Arc::clone(&cfg.native_action_registry))
                .unwrap();
            c.set_action_admission_registry(Arc::clone(&cfg.action_admission_registry))
                .unwrap();
            c.set_ship_table_registry(Arc::clone(&cfg.ship_table_registry))
                .unwrap();
            c.set_code_cache_binding(cfg.code_cache_binding.clone())
                .unwrap();
            c
        } else {
            SavannaChainController::from_chain_state_with_tier(
                self.spec.clone(),
                st,
                ExecutionTier::Wasmi,
            )
            .unwrap()
        };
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
#[serde(untagged)]
enum WorkerPrepResponse {
    Ready(WorkerPrepReply),
    Unknown { unknown: bool },
}

#[derive(Debug, PartialEq)]
enum PrepOutcome {
    Ready {
        ops_per_trial: u64,
        max_regression_pct: f64,
    },
    MissingInBase,
}

fn parse_worker_prep_response(line: &str, label: &str) -> Result<PrepOutcome> {
    let resp: WorkerPrepResponse = serde_json::from_str(line)
        .with_context(|| format!("decoding PREP reply from {label} worker"))?;
    match resp {
        WorkerPrepResponse::Ready(reply) => Ok(PrepOutcome::Ready {
            ops_per_trial: reply.ops_per_trial,
            max_regression_pct: reply.max_regression_pct,
        }),
        WorkerPrepResponse::Unknown { unknown: true } => Ok(PrepOutcome::MissingInBase),
        WorkerPrepResponse::Unknown { unknown: false } => {
            bail!("invalid PREP reply from {label} worker: unknown=false")
        }
    }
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
            let bench_name = name.trim();
            if find_meta(bench_name).is_err() {
                active = None;
                let reply = WorkerPrepResponse::Unknown { unknown: true };
                serde_json::to_writer(&mut stdout, &reply)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
                continue;
            }
            let w = build_workload(bench_name)?;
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
    binary: PathBuf,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr: Option<ChildStderr>,
}

impl WorkerHandle {
    fn spawn(label: &'static str, binary: &Path) -> Result<Self> {
        let mut child = Command::new(binary)
            .arg("--ab-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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
        let stderr = child.stderr.take();
        Ok(Self {
            label,
            binary: binary.to_path_buf(),
            child,
            stdin,
            stdout,
            stderr,
        })
    }

    fn drain_stderr(&mut self) -> String {
        let mut buf = String::new();
        if let Some(mut err) = self.stderr.take() {
            let _ = err.read_to_string(&mut buf);
        }
        buf
    }

    fn prep_or_missing(&mut self, bench_name: &str) -> Result<PrepOutcome> {
        writeln!(self.stdin, "PREP {bench_name}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        if n == 0 {
            let _ = self.child.wait();
            let stderr_text = self.drain_stderr();
            // Older PR 0 binaries exit with `ERROR: unknown benchmark '<name>'` when asked to PREP
            // a benchmark added in a later PR; respawn cleanly and mark the row NO_BASELINE.
            if stderr_text.contains("unknown benchmark") {
                *self = Self::spawn(self.label, &self.binary)?;
                return Ok(PrepOutcome::MissingInBase);
            }
            bail!(
                "{} worker exited unexpectedly during PREP {bench_name}: {}",
                self.label,
                stderr_text.trim()
            );
        }
        parse_worker_prep_response(&line, self.label)
    }

    fn prep(&mut self, bench_name: &str) -> Result<WorkerPrepReply> {
        match self.prep_or_missing(bench_name)? {
            PrepOutcome::Ready {
                ops_per_trial,
                max_regression_pct,
            } => Ok(WorkerPrepReply {
                ops_per_trial,
                max_regression_pct,
            }),
            PrepOutcome::MissingInBase => {
                bail!(
                    "{} worker reported unknown benchmark '{bench_name}'",
                    self.label
                )
            }
        }
    }

    fn run_trial(&mut self) -> Result<u64> {
        writeln!(self.stdin, "RUN")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        if n == 0 {
            let _ = self.child.wait();
            let stderr_text = self.drain_stderr();
            bail!(
                "{} worker exited unexpectedly during RUN: {}",
                self.label,
                stderr_text.trim()
            );
        }
        let reply: WorkerRunReply = serde_json::from_str(&line)
            .with_context(|| format!("decoding RUN reply from {} worker", self.label))?;
        Ok(reply.elapsed_ns)
    }

    fn shutdown(mut self) -> Result<()> {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let status = self.child.wait()?;
        if !status.success() {
            let mut stderr_text = String::new();
            if let Some(mut err) = self.stderr.take() {
                let _ = err.read_to_string(&mut stderr_text);
            }
            bail!(
                "{} worker exited with status {status}: {}",
                self.label,
                stderr_text.trim()
            );
        }
        Ok(())
    }

    fn shutdown_and_respawn(self) -> Result<Self> {
        let label = self.label;
        let binary = self.binary.clone();
        self.shutdown()?;
        Self::spawn(label, &binary)
    }
}

/// Returns `true` when workers should be shut down and respawned immediately before
/// measured trial `trial_idx` (`0..trials`).
///
/// Never triggers on `trial_idx == 0` (initial workers are already prepared), never triggers
/// when `respawn_every == 0` (legacy persistent-worker mode), and never triggers at or past
/// `trials` (no redundant respawn after the final measured trial).
fn should_respawn_before_trial(trial_idx: usize, trials: usize, respawn_every: usize) -> bool {
    respawn_every > 0
        && trial_idx > 0
        && trial_idx < trials
        && trial_idx.is_multiple_of(respawn_every)
}

/// Number of untimed warmup rounds run on freshly respawned worker processes before resuming
/// measurement (`1` when `warmup > 0`, `0` when `--warmup 0` was requested).
const fn respawn_warmup_rounds(warmup: usize) -> usize {
    if warmup > 0 { 1 } else { 0 }
}

fn run_interleaved_pair(
    base_worker: &mut WorkerHandle,
    pr_worker: &mut WorkerHandle,
    base_first: bool,
) -> Result<(u64, u64)> {
    if base_first {
        let b = base_worker.run_trial()?;
        let p = pr_worker.run_trial()?;
        Ok((b, p))
    } else {
        let p = pr_worker.run_trial()?;
        let b = base_worker.run_trial()?;
        Ok((b, p))
    }
}

/// Cleanly shuts down both workers (`QUIT` + `wait`) and spawns a fresh pair in alternating order.
fn respawn_fresh_workers(
    base_worker: WorkerHandle,
    pr_worker: WorkerHandle,
    base_first: bool,
) -> Result<(WorkerHandle, WorkerHandle)> {
    let base_binary = base_worker.binary.clone();
    let pr_binary = pr_worker.binary.clone();
    if base_first {
        base_worker.shutdown()?;
        pr_worker.shutdown()?;
        let new_base = WorkerHandle::spawn("base", &base_binary)?;
        let new_pr = WorkerHandle::spawn("pr", &pr_binary)?;
        Ok((new_base, new_pr))
    } else {
        pr_worker.shutdown()?;
        base_worker.shutdown()?;
        let new_pr = WorkerHandle::spawn("pr", &pr_binary)?;
        let new_base = WorkerHandle::spawn("base", &base_binary)?;
        Ok((new_base, new_pr))
    }
}

/// Cleanly shuts down and respawns both workers symmetrically (alternating order), re-sends
/// `PREP <bench_name>` using only the unmodified `PREP` / `RUN` / `QUIT` protocol, and runs
/// `respawn_warmup` untimed warmup rounds before returning the fresh pair.
fn respawn_and_prep_pair(
    base_worker: WorkerHandle,
    pr_worker: WorkerHandle,
    bench_name: &str,
    expected_ops_per_trial: u64,
    respawn_warmup: usize,
    base_first: bool,
) -> Result<(WorkerHandle, WorkerHandle)> {
    let (mut base_worker, mut pr_worker) =
        respawn_fresh_workers(base_worker, pr_worker, base_first)?;

    let (base_prep, pr_prep) = if base_first {
        let b = base_worker.prep(bench_name)?;
        let p = pr_worker.prep(bench_name)?;
        (b, p)
    } else {
        let p = pr_worker.prep(bench_name)?;
        let b = base_worker.prep(bench_name)?;
        (b, p)
    };
    ensure!(
        base_prep.ops_per_trial == expected_ops_per_trial
            && pr_prep.ops_per_trial == expected_ops_per_trial,
        "ops_per_trial changed across worker respawn for '{bench_name}': expected={expected_ops_per_trial}, base={}, pr={}",
        base_prep.ops_per_trial,
        pr_prep.ops_per_trial
    );

    for w in 0..respawn_warmup {
        let warmup_base_first = if base_first {
            w.is_multiple_of(2)
        } else {
            !w.is_multiple_of(2)
        };
        let _ = run_interleaved_pair(&mut base_worker, &mut pr_worker, warmup_base_first)?;
    }

    Ok((base_worker, pr_worker))
}

fn format_verdict_footer(comparisons: &[BenchComparison], mode: GateMode, gating: bool) -> String {
    let mut gated_total = 0usize;
    let mut gated_pass = 0usize;
    let mut regressed_names = Vec::new();
    let mut report_only_names = Vec::new();
    let mut no_baseline_names = Vec::new();

    for cmp in comparisons {
        match cmp.status {
            GateStatus::Pass | GateStatus::Faster => {
                gated_total += 1;
                gated_pass += 1;
            }
            GateStatus::Regression => {
                gated_total += 1;
                regressed_names.push(cmp.name.as_str());
            }
            GateStatus::ReportOnly => {
                report_only_names.push(cmp.name.as_str());
            }
            GateStatus::NoBaseline => {
                no_baseline_names.push(cmp.name.as_str());
            }
        }
    }

    let mut lines = Vec::new();
    let mode_str = mode.as_str();
    let verdict_line = if gating {
        if regressed_names.is_empty() {
            format!(
                "Verdict ({mode_str}, gating=true): PASS ({gated_pass}/{gated_total} gated passed)"
            )
        } else {
            format!(
                "Verdict ({mode_str}, gating=true): REGRESSION ({gated_pass}/{gated_total} gated passed; regressed: {})",
                regressed_names.join(", ")
            )
        }
    } else if regressed_names.is_empty() {
        format!(
            "Verdict ({mode_str}, gating=false, report-only): PASS ({gated_pass}/{gated_total} within limits)"
        )
    } else {
        format!(
            "Verdict ({mode_str}, gating=false, report-only): REGRESSION ({gated_pass}/{gated_total} within limits; regressed: {})",
            regressed_names.join(", ")
        )
    };
    lines.push(verdict_line);

    if !report_only_names.is_empty() {
        lines.push(format!(
            "  REPORT_ONLY (non-gating, {}): {}",
            report_only_names.len(),
            report_only_names.join(", ")
        ));
    }
    if !no_baseline_names.is_empty() {
        lines.push(format!(
            "  NO_BASELINE (uncompared, {}): {}",
            no_baseline_names.len(),
            no_baseline_names.join(", ")
        ));
    }

    lines.join("\n")
}

struct InterleavedCompared {
    base: BenchStats,
    paired_median_delta_ns: f64,
    paired_median_delta_pct: f64,
    eval: GateEvaluation,
}

struct InterleavedRow {
    pr: BenchStats,
    compared: Option<Box<InterleavedCompared>>,
}

struct InterleavedRunResult {
    all_pass: bool,
    pr_stats: Vec<BenchStats>,
    comparisons: Vec<BenchComparison>,
    pr_bin_sha256: String,
    base_bin_sha256: String,
}

fn run_interleaved_ab(
    base_binary: &Path,
    warmup: usize,
    trials: usize,
    worker_respawn_every: usize,
    mode: GateMode,
) -> Result<InterleavedRunResult> {
    let self_binary = std::env::current_exe().context("locating current benchmark binary")?;
    let pr_bin_sha256 = hash_file_sha256(&self_binary)?;
    let base_bin_sha256 = hash_file_sha256(base_binary)?;
    let mut base_worker = WorkerHandle::spawn("base", base_binary)?;
    let mut pr_worker = WorkerHandle::spawn("pr", &self_binary)?;

    let gating = ComparisonSource::InterleavedBinary.is_gating();
    let respawn_warmup = respawn_warmup_rounds(warmup);
    let mut respawn_seq = 0usize;
    let mut rows = Vec::with_capacity(BENCH_CATALOG.len());
    let mut pr_stats_all = Vec::with_capacity(BENCH_CATALOG.len());
    let mut comparisons = Vec::with_capacity(BENCH_CATALOG.len());

    for (bench_idx, &meta) in BENCH_CATALOG.iter().enumerate() {
        if worker_respawn_every > 0 && bench_idx > 0 {
            let base_first = respawn_seq.is_multiple_of(2);
            respawn_seq += 1;
            let (new_base, new_pr) = respawn_fresh_workers(base_worker, pr_worker, base_first)?;
            base_worker = new_base;
            pr_worker = new_pr;
        }

        let base_prep = base_worker.prep_or_missing(meta.name)?;
        let pr_prep = pr_worker.prep(meta.name)?;

        let PrepOutcome::Ready {
            ops_per_trial: base_ops_per_trial,
            ..
        } = base_prep
        else {
            // Benchmark was added after the base binary (e.g., post-PR 0): do NOT respawn
            // `base_worker` in a loop — still measure PR stats (with the same respawn cadence
            // on `pr_worker` only) and emit `NO_BASELINE` (rule = none), never `PASS`.
            for _ in 0..warmup {
                let _ = pr_worker.run_trial()?;
            }
            let mut pr_samples = Vec::with_capacity(trials);
            for trial_idx in 0..trials {
                if should_respawn_before_trial(trial_idx, trials, worker_respawn_every) {
                    pr_worker = pr_worker.shutdown_and_respawn()?;
                    let respawn_prep = pr_worker.prep(meta.name)?;
                    ensure!(
                        respawn_prep.ops_per_trial == meta.ops_per_trial,
                        "ops_per_trial changed across PR worker respawn for '{}': expected={}, got={}",
                        meta.name,
                        meta.ops_per_trial,
                        respawn_prep.ops_per_trial
                    );
                    for _ in 0..respawn_warmup {
                        let _ = pr_worker.run_trial()?;
                    }
                }
                let pr_ns = pr_worker.run_trial()?;
                pr_samples.push(pr_ns as f64 / meta.ops_per_trial as f64);
            }
            let pr_stats = compute_stats(meta, &pr_samples);
            comparisons.push(BenchComparison::no_baseline(
                &pr_stats,
                mode,
                gating && !meta.report_only,
            ));
            pr_stats_all.push(pr_stats.clone());
            rows.push(InterleavedRow {
                pr: pr_stats,
                compared: None,
            });
            continue;
        };

        ensure!(
            base_ops_per_trial == pr_prep.ops_per_trial,
            "ops_per_trial mismatch for '{}': base={} vs pr={}",
            meta.name,
            base_ops_per_trial,
            pr_prep.ops_per_trial
        );

        for w in 0..warmup {
            let _ = run_interleaved_pair(&mut base_worker, &mut pr_worker, w.is_multiple_of(2))?;
        }

        let mut base_samples = Vec::with_capacity(trials);
        let mut pr_samples = Vec::with_capacity(trials);
        let mut paired_deltas_ns = Vec::with_capacity(trials);
        let mut paired_deltas_pct = Vec::with_capacity(trials);

        for trial_idx in 0..trials {
            if should_respawn_before_trial(trial_idx, trials, worker_respawn_every) {
                let base_first = respawn_seq.is_multiple_of(2);
                respawn_seq += 1;
                let (new_base, new_pr) = respawn_and_prep_pair(
                    base_worker,
                    pr_worker,
                    meta.name,
                    base_ops_per_trial,
                    respawn_warmup,
                    base_first,
                )?;
                base_worker = new_base;
                pr_worker = new_pr;
            }

            let round = warmup + trial_idx;
            let (base_ns, pr_ns) =
                run_interleaved_pair(&mut base_worker, &mut pr_worker, round.is_multiple_of(2))?;

            let b_per_op = base_ns as f64 / meta.ops_per_trial as f64;
            let p_per_op = pr_ns as f64 / meta.ops_per_trial as f64;
            base_samples.push(b_per_op);
            pr_samples.push(p_per_op);
            paired_deltas_ns.push(p_per_op - b_per_op);
            if b_per_op > 0.0 {
                paired_deltas_pct.push(((p_per_op - b_per_op) / b_per_op) * 100.0);
            }
        }

        let base_stats = compute_stats(meta, &base_samples);
        let pr_stats = compute_stats(meta, &pr_samples);
        paired_deltas_ns.sort_by(|a, b| a.total_cmp(b));
        paired_deltas_pct.sort_by(|a, b| a.total_cmp(b));
        let paired_median_delta_ns = if paired_deltas_ns.is_empty() {
            0.0
        } else {
            percentile_sorted(&paired_deltas_ns, 0.50)
        };
        let paired_median_delta_pct = if paired_deltas_pct.is_empty() {
            0.0
        } else {
            percentile_sorted(&paired_deltas_pct, 0.50)
        };
        let eval = evaluate_gate(
            base_stats.median_ns_per_op,
            pr_stats.median_ns_per_op,
            meta.max_regression_pct,
            mode,
        );
        let row_gating = gating && !meta.report_only;
        let (row_effective_limit, row_rule, row_status, row_regressed) = if meta.report_only {
            (None, GateRule::None, GateStatus::ReportOnly, false)
        } else {
            (
                Some(eval.effective_limit_ns),
                eval.rule,
                eval.status,
                eval.regressed,
            )
        };
        comparisons.push(BenchComparison {
            name: pr_stats.name.clone(),
            mode,
            gating: row_gating,
            base_median_ns: Some(base_stats.median_ns_per_op),
            pr_median_ns: pr_stats.median_ns_per_op,
            delta_ns: Some(eval.delta_ns),
            delta_pct: Some(eval.delta_pct),
            paired_delta_ns: Some(paired_median_delta_ns),
            paired_delta_pct: Some(paired_median_delta_pct),
            base_iqr_pct: Some(base_stats.iqr_pct),
            pr_iqr_pct: pr_stats.iqr_pct,
            gate_pct: eval.pct_gate_pct,
            effective_limit_ns: row_effective_limit,
            rule: row_rule,
            status: row_status,
            regressed: row_regressed,
        });
        pr_stats_all.push(pr_stats.clone());
        rows.push(InterleavedRow {
            pr: pr_stats,
            compared: Some(Box::new(InterleavedCompared {
                base: base_stats,
                paired_median_delta_ns,
                paired_median_delta_pct,
                eval,
            })),
        });
    }

    base_worker.shutdown()?;
    pr_worker.shutdown()?;

    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    match mode {
        GateMode::PerPr => {
            println!(
                "\nStep 3 Interleaved A/B Results (mode=per_pr, gating=true, profile={build_profile}, os={}, arch={}, warmup={warmup}, trials={trials}, worker_respawn_every={worker_respawn_every}, sub_ns_cutoff={SUB_NS_FLOOR_CUTOFF_NS:.1}ns, fixed_floor={FIXED_NS_FLOOR:.2}ns)",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("  pr_bin_sha256:   {pr_bin_sha256}");
            println!("  base_bin_sha256: {base_bin_sha256}");
        }
        GateMode::Cumulative => {
            println!(
                "\nStep 3 Cumulative Interleaved A/B Results vs. PR 0 ({PINNED_PR0_BASELINE_COMMIT}) (mode=cumulative, gating=true, profile={build_profile}, os={}, arch={}, warmup={warmup}, trials={trials}, worker_respawn_every={worker_respawn_every}, sub_ns_cutoff={SUB_NS_FLOOR_CUTOFF_NS:.1}ns, cum_floor={CUMULATIVE_SUB_NS_MAX_DELTA_NS:.2}ns, cum_pct_mult={CUMULATIVE_GATE_PCT_MULTIPLIER:.1}x)",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("  pr_bin_sha256:              {pr_bin_sha256}");
            println!("  cumulative_base_bin_sha256: {base_bin_sha256}");
        }
    }
    println!(
        "{:<40} {:>11} {:>11} {:>9} {:>11} {:>10} {:>11} {:>8} {:>8} {:>8} {:>9} {:>11}",
        "benchmark",
        "base(ns)",
        "pr(ns)",
        "delta(%)",
        "delta(ns)",
        "paired(%)",
        "paired(ns)",
        "b_iqr%",
        "p_iqr%",
        "gate",
        "rule",
        "status"
    );
    println!("{}", "-".repeat(158));

    let mut all_pass = true;
    for row in &rows {
        if let Some(cmp) = row.compared.as_deref() {
            let (gate_str, rule_str, status_str) = if row.pr.report_only {
                (
                    "-".to_owned(),
                    GateRule::None.as_str(),
                    GateStatus::ReportOnly.as_str(),
                )
            } else {
                if cmp.eval.regressed {
                    all_pass = false;
                }
                (
                    cmp.eval.format_gate_limit(),
                    cmp.eval.rule.as_str(),
                    cmp.eval.status.as_str(),
                )
            };
            println!(
                "{:<40} {:>11.2} {:>11.2} {:>+9.2} {:>+11.2} {:>+10.2} {:>+11.2} {:>8.2} {:>8.2} {:>8} {:>9} {:>11}",
                row.pr.name,
                cmp.base.median_ns_per_op,
                row.pr.median_ns_per_op,
                cmp.eval.delta_pct,
                cmp.eval.delta_ns,
                cmp.paired_median_delta_pct,
                cmp.paired_median_delta_ns,
                cmp.base.iqr_pct,
                row.pr.iqr_pct,
                gate_str,
                rule_str,
                status_str
            );
        } else {
            println!(
                "{:<40} {:>11} {:>11.2} {:>9} {:>11} {:>10} {:>11} {:>8} {:>8.2} {:>8} {:>9} {:>11}",
                row.pr.name,
                "-",
                row.pr.median_ns_per_op,
                "-",
                "-",
                "-",
                "-",
                "-",
                row.pr.iqr_pct,
                "-",
                GateRule::None.as_str(),
                GateStatus::NoBaseline.as_str()
            );
        }
    }

    println!("{}", format_verdict_footer(&comparisons, mode, gating));

    Ok(InterleavedRunResult {
        all_pass,
        pr_stats: pr_stats_all,
        comparisons,
        pr_bin_sha256,
        base_bin_sha256,
    })
}

// =============================================================================
// Standalone Runner & JSON Comparison (`--compare` / `--cumulative-compare`)
// =============================================================================

fn print_results_table(report: &BenchReport) {
    println!(
        "\nStep 3 Hot-Path Benchmark Results (profile={}, os={}, arch={}, warmup={}, trials={})",
        report.build_profile, report.os, report.arch, report.warmup, report.trials
    );
    if let Some(sha) = &report.pr_bin_sha256 {
        println!("  pr_bin_sha256: {sha}");
    }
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
        let gate_col = if b.report_only {
            "report".to_owned()
        } else {
            format!("{:.2}", b.max_regression_pct)
        };
        println!(
            "{:<40} {:>10} {:>11.2} {:>11.2} {:>11.2} {:>11.2} {:>7.2} {:>7.2} {:>8}",
            b.name,
            b.ops_per_trial,
            b.median_ns_per_op,
            b.min_ns_per_op,
            b.p95_ns_per_op,
            b.max_ns_per_op,
            b.iqr_pct,
            b.cv_pct,
            gate_col
        );
    }
}

fn evaluate_baseline_report(
    current_benchmarks: &[BenchStats],
    baseline: &BenchReport,
    mode: GateMode,
    gating: bool,
) -> (bool, Vec<BenchComparison>) {
    let mut gate_passed = true;
    let mut comparisons = Vec::with_capacity(current_benchmarks.len());
    for curr in current_benchmarks {
        let row_gating = gating && !curr.report_only;
        let Some(base) = baseline.benchmarks.iter().find(|b| b.name == curr.name) else {
            comparisons.push(BenchComparison::no_baseline(curr, mode, row_gating));
            continue;
        };
        let eval = evaluate_gate(
            base.median_ns_per_op,
            curr.median_ns_per_op,
            curr.max_regression_pct,
            mode,
        );
        let (effective_limit_ns, rule, status, regressed) = if curr.report_only {
            (None, GateRule::None, GateStatus::ReportOnly, false)
        } else {
            if row_gating && eval.regressed {
                gate_passed = false;
            }
            (
                Some(eval.effective_limit_ns),
                eval.rule,
                eval.status,
                eval.regressed,
            )
        };
        comparisons.push(BenchComparison {
            name: curr.name.clone(),
            mode,
            gating: row_gating,
            base_median_ns: Some(base.median_ns_per_op),
            pr_median_ns: curr.median_ns_per_op,
            delta_ns: Some(eval.delta_ns),
            delta_pct: Some(eval.delta_pct),
            paired_delta_ns: None,
            paired_delta_pct: None,
            base_iqr_pct: Some(base.iqr_pct),
            pr_iqr_pct: curr.iqr_pct,
            gate_pct: eval.pct_gate_pct,
            effective_limit_ns,
            rule,
            status,
            regressed,
        });
    }
    (gate_passed, comparisons)
}

fn compare_against_baseline_report(
    current_benchmarks: &[BenchStats],
    baseline: &BenchReport,
    mode: GateMode,
) -> (bool, Vec<BenchComparison>) {
    // Cross-session JSON comparisons (`--compare` and `--cumulative-compare`) suffer from the
    // same session-to-session noise and drift, so both are strictly report-only (`gating: false`).
    // Only single-core-pinned interleaved A/B (`--interleave-base` / `--cumulative-base`) gates.
    let gating = ComparisonSource::JsonReport.is_gating();
    match mode {
        GateMode::PerPr => println!(
            "\nComparison vs. Baseline JSON [QUICK CHECK / REPORT ONLY (non-gating — use single-core-pinned --interleave-base for gating)] (mode=per_pr, gating=false, sub_ns_cutoff={SUB_NS_FLOOR_CUTOFF_NS:.1}ns, fixed_floor={FIXED_NS_FLOOR:.2}ns)"
        ),
        GateMode::Cumulative => println!(
            "\nCumulative Comparison vs. PR 0 Baseline JSON ({PINNED_PR0_BASELINE_COMMIT}) [REPORT ONLY (non-gating — use --cumulative-base <PR0_BINARY> for gating)] (mode=cumulative, gating=false, sub_ns_cutoff={SUB_NS_FLOOR_CUTOFF_NS:.1}ns, cum_floor={CUMULATIVE_SUB_NS_MAX_DELTA_NS:.2}ns, cum_pct_mult={CUMULATIVE_GATE_PCT_MULTIPLIER:.1}x)"
        ),
    }
    println!(
        "{:<40} {:>11} {:>11} {:>9} {:>11} {:>8} {:>8} {:>8} {:>9} {:>11}",
        "benchmark",
        "base(ns)",
        "curr(ns)",
        "delta(%)",
        "delta(ns)",
        "b_iqr%",
        "c_iqr%",
        "gate",
        "rule",
        "status"
    );
    println!("{}", "-".repeat(135));

    let (gate_passed, comparisons) =
        evaluate_baseline_report(current_benchmarks, baseline, mode, gating);

    for cmp in &comparisons {
        if cmp.status == GateStatus::NoBaseline {
            println!(
                "{:<40} {:>11} {:>11.2} {:>9} {:>11} {:>8} {:>8.2} {:>8} {:>9} {:>11}",
                cmp.name,
                "-",
                cmp.pr_median_ns,
                "-",
                "-",
                "-",
                cmp.pr_iqr_pct,
                "-",
                cmp.rule.as_str(),
                cmp.status.as_str()
            );
            continue;
        }
        let gate_str = if cmp.status == GateStatus::ReportOnly {
            "-".to_owned()
        } else {
            match cmp.rule {
                GateRule::Floor | GateRule::CumFloor => {
                    format!("{:.2}ns", cmp.effective_limit_ns.unwrap_or(0.0))
                }
                _ => format!("{:.2}%", cmp.gate_pct),
            }
        };
        println!(
            "{:<40} {:>11.2} {:>11.2} {:>+9.2} {:>+11.2} {:>8.2} {:>8.2} {:>8} {:>9} {:>11}",
            cmp.name,
            cmp.base_median_ns.unwrap_or(0.0),
            cmp.pr_median_ns,
            cmp.delta_pct.unwrap_or(0.0),
            cmp.delta_ns.unwrap_or(0.0),
            cmp.base_iqr_pct.unwrap_or(0.0),
            cmp.pr_iqr_pct,
            gate_str,
            cmp.rule.as_str(),
            cmp.status.as_str()
        );
    }
    println!("{}", format_verdict_footer(&comparisons, mode, gating));
    (gate_passed, comparisons)
}

fn compare_against_baseline(
    current_benchmarks: &[BenchStats],
    baseline_path: &Path,
    mode: GateMode,
) -> Result<(bool, Vec<BenchComparison>)> {
    let raw = fs::read_to_string(baseline_path)
        .with_context(|| format!("reading baseline JSON {}", baseline_path.display()))?;
    let baseline: BenchReport = serde_json::from_str(&raw)
        .with_context(|| format!("parsing baseline JSON {}", baseline_path.display()))?;
    Ok(compare_against_baseline_report(
        current_benchmarks,
        &baseline,
        mode,
    ))
}

fn write_json_report(
    out_path: &Path,
    warmup: usize,
    trials: usize,
    worker_respawn_every: Option<usize>,
    digests: BinaryDigests,
    benchmarks: Vec<BenchStats>,
    comparisons: Vec<BenchComparison>,
) -> Result<()> {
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
        worker_respawn_every,
        pr_bin_sha256: digests.pr_bin_sha256,
        base_bin_sha256: digests.base_bin_sha256,
        cumulative_base_bin_sha256: digests.cumulative_base_bin_sha256,
        benchmarks,
        comparisons,
    };
    fs::write(out_path, serde_json::to_string_pretty(&report)?)
        .with_context(|| format!("writing JSON report to {}", out_path.display()))?;
    Ok(())
}

fn run_standalone(
    warmup: usize,
    trials: usize,
    json_out: Option<&Path>,
    compare: Option<&Path>,
    cumulative_compare: Option<&Path>,
) -> Result<bool> {
    let self_binary = std::env::current_exe().context("locating current benchmark binary")?;
    let pr_bin_sha256 = hash_file_sha256(&self_binary)?;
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
        worker_respawn_every: None,
        pr_bin_sha256: Some(pr_bin_sha256.clone()),
        base_bin_sha256: None,
        cumulative_base_bin_sha256: None,
        benchmarks,
        comparisons: Vec::new(),
    };

    print_results_table(&report);

    let mut comparisons = Vec::new();
    if let Some(baseline_path) = compare {
        // Quick check / report-only: never fails exit code.
        let (_non_gating, mut cmp) =
            compare_against_baseline(&report.benchmarks, baseline_path, GateMode::PerPr)?;
        comparisons.append(&mut cmp);
    }
    if let Some(pr0_path) = cumulative_compare {
        // Report-only diagnostic: never fails exit code.
        let (_non_gating, mut cmp) =
            compare_against_baseline(&report.benchmarks, pr0_path, GateMode::Cumulative)?;
        comparisons.append(&mut cmp);
    }

    if let Some(out_path) = json_out {
        write_json_report(
            out_path,
            warmup,
            trials,
            None,
            BinaryDigests {
                pr_bin_sha256: Some(pr_bin_sha256),
                base_bin_sha256: None,
                cumulative_base_bin_sha256: None,
            },
            report.benchmarks,
            comparisons,
        )?;
    }

    Ok(true)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!(
                "ERROR: One or more Step 3 hot paths regressed beyond the configured regression gate."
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
    if cli.cumulative_base.is_some() && cli.cumulative_compare.is_some() {
        bail!("--cumulative-base and --cumulative-compare are mutually exclusive");
    }
    if cli.compare.is_some() && cli.cumulative_base.is_some() {
        bail!(
            "--compare and --cumulative-base cannot be combined; pair --compare with --cumulative-compare or --interleave-base with --cumulative-base"
        );
    }

    if cli.interleave_base.is_some() || cli.cumulative_base.is_some() {
        let mut all_pass = true;
        let mut last_pr_stats = Vec::new();
        let mut all_comparisons = Vec::new();
        let mut digests = BinaryDigests::default();

        if let Some(base_binary) = &cli.interleave_base {
            let mut res = run_interleaved_ab(
                base_binary,
                cli.warmup,
                cli.trials,
                cli.worker_respawn_every,
                GateMode::PerPr,
            )?;
            all_pass &= res.all_pass;
            last_pr_stats = res.pr_stats;
            all_comparisons.append(&mut res.comparisons);
            digests.pr_bin_sha256 = Some(res.pr_bin_sha256);
            digests.base_bin_sha256 = Some(res.base_bin_sha256);
        }

        if let Some(pr0_binary) = &cli.cumulative_base {
            let mut res = run_interleaved_ab(
                pr0_binary,
                cli.warmup,
                cli.trials,
                cli.worker_respawn_every,
                GateMode::Cumulative,
            )?;
            all_pass &= res.all_pass;
            if last_pr_stats.is_empty() {
                last_pr_stats = res.pr_stats;
            }
            all_comparisons.append(&mut res.comparisons);
            digests.pr_bin_sha256 = Some(res.pr_bin_sha256);
            digests.cumulative_base_bin_sha256 = Some(res.base_bin_sha256);
        } else if let Some(pr0_json) = &cli.cumulative_compare {
            // Report-only diagnostic: never fails exit code.
            let (_non_gating, mut cmp) =
                compare_against_baseline(&last_pr_stats, pr0_json, GateMode::Cumulative)?;
            all_comparisons.append(&mut cmp);
        }

        if let Some(out_path) = cli.json_out.as_deref() {
            write_json_report(
                out_path,
                cli.warmup,
                cli.trials,
                Some(cli.worker_respawn_every),
                digests,
                last_pr_stats,
                all_comparisons,
            )?;
        }

        return Ok(all_pass);
    }

    run_standalone(
        cli.warmup,
        cli.trials,
        cli.json_out.as_deref(),
        cli.compare.as_deref(),
        cli.cumulative_compare.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_10ns_within_floor_passes_via_floor_rule() {
        // +0.12 ns (+4.14%) on a 2.90 ns host call exceeds 3% (0.087 ns) but is within 0.20 ns floor.
        let eval = evaluate_gate(2.90, 3.02, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(!eval.regressed);
        assert_eq!(eval.status, GateStatus::Pass);
        assert_eq!(eval.rule, GateRule::Floor);
        assert_eq!(eval.floor_ns, Some(FIXED_NS_FLOOR));
        assert!((eval.effective_limit_ns - FIXED_NS_FLOOR).abs() < 1e-12);
        assert!((eval.delta_ns - 0.12).abs() < 1e-12);
        assert_eq!(eval.format_gate_limit(), "0.20ns");
    }

    #[test]
    fn sub_10ns_exceeding_floor_fails_via_floor_rule() {
        // +0.25 ns (+8.62%) on a 2.90 ns host call exceeds the 0.20 ns floor.
        let eval = evaluate_gate(2.90, 3.15, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(eval.regressed);
        assert_eq!(eval.status, GateStatus::Regression);
        assert_eq!(eval.rule, GateRule::Floor);
        assert_eq!(eval.floor_ns, Some(FIXED_NS_FLOOR));
        assert!((eval.delta_ns - 0.25).abs() < 1e-12);
    }

    #[test]
    fn sub_10ns_within_pct_gate_passes_via_pct_rule() {
        // +0.07 ns (+2.40%) on a 2.92 ns host call passes under pure 3% without leaning on the floor.
        let eval = evaluate_gate(2.92, 2.99, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(!eval.regressed);
        assert_eq!(eval.status, GateStatus::Pass);
        assert_eq!(eval.rule, GateRule::Pct);
        assert_eq!(eval.floor_ns, Some(FIXED_NS_FLOOR));
    }

    #[test]
    fn benchmark_at_or_above_10ns_never_uses_floor() {
        // 22.0 ns with +4% regression MUST fail via pure pct rule (zero loosening >= 10 ns).
        let eval_22 = evaluate_gate(22.0, 22.88, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(eval_22.regressed);
        assert_eq!(eval_22.status, GateStatus::Regression);
        assert_eq!(eval_22.rule, GateRule::Pct);
        assert_eq!(eval_22.floor_ns, None);
        assert_eq!(eval_22.format_gate_limit(), "3.00%");

        // Exact 10.0 ns boundary: floor does NOT apply even if pct_gate_ns < FIXED_NS_FLOOR.
        let eval_boundary_3pct = evaluate_gate(10.0, 10.35, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(eval_boundary_3pct.regressed);
        assert_eq!(eval_boundary_3pct.rule, GateRule::Pct);
        assert_eq!(eval_boundary_3pct.floor_ns, None);

        let eval_boundary_1pct = evaluate_gate(10.0, 10.15, 1.0, GateMode::PerPr);
        assert!(eval_boundary_1pct.regressed);
        assert_eq!(eval_boundary_1pct.rule, GateRule::Pct);
        assert_eq!(eval_boundary_1pct.floor_ns, None);
    }

    #[test]
    fn sub_10ns_where_pct_gate_exceeds_floor_uses_pct_rule() {
        // At 8.0 ns, 3% = 0.24 ns > 0.20 ns floor, so max(pct_gate_ns, floor) = pct_gate_ns.
        let pass = evaluate_gate(8.0, 8.22, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(!pass.regressed);
        assert_eq!(pass.rule, GateRule::Pct);
        assert_eq!(pass.floor_ns, None);

        let fail = evaluate_gate(8.0, 8.25, GATE_STRICT_PCT, GateMode::PerPr);
        assert!(fail.regressed);
        assert_eq!(fail.rule, GateRule::Pct);
        assert_eq!(fail.floor_ns, None);
    }

    #[test]
    fn cumulative_gate_catches_silent_sub_ns_drift_against_pr0_baseline() {
        let pr0_base = 2.90;

        // +0.60 ns cumulative drift (3x per-PR floor) fails loudly against PR 0 baseline.
        let drift_60 = evaluate_gate(
            pr0_base,
            pr0_base + 0.60,
            GATE_STRICT_PCT,
            GateMode::Cumulative,
        );
        assert!(drift_60.regressed);
        assert_eq!(drift_60.status, GateStatus::Regression);
        assert_eq!(drift_60.rule, GateRule::CumFloor);
        assert_eq!(drift_60.floor_ns, Some(CUMULATIVE_SUB_NS_MAX_DELTA_NS));

        // 10 sequential PRs each adding +0.19 ns (within 0.20 ns per-PR floor):
        // every individual PR passes via `floor`, but the cumulative delta (+1.90 ns) fails loudly.
        let mut current = pr0_base;
        for _ in 0..10 {
            let next = current + 0.19;
            let step = evaluate_gate(current, next, GATE_STRICT_PCT, GateMode::PerPr);
            assert!(
                !step.regressed,
                "single +0.19 ns step from {current:.2} -> {next:.2} should pass per-PR floor"
            );
            assert_eq!(step.rule, GateRule::Floor);
            current = next;
        }
        let cum_10x = evaluate_gate(pr0_base, current, GATE_STRICT_PCT, GateMode::Cumulative);
        assert!(cum_10x.regressed);
        assert_eq!(cum_10x.status, GateStatus::Regression);
        assert_eq!(cum_10x.rule, GateRule::CumFloor);

        // Explicit 10 x 0.20 ns = +2.00 ns cumulative drift must fail loudly.
        let cum_2ns = evaluate_gate(
            pr0_base,
            pr0_base + 10.0 * FIXED_NS_FLOOR,
            GATE_STRICT_PCT,
            GateMode::Cumulative,
        );
        assert!(cum_2ns.regressed);
        assert_eq!(cum_2ns.rule, GateRule::CumFloor);
    }

    #[test]
    fn cumulative_gate_above_10ns_uses_strict_pct_cap_only() {
        // 22.0 ns with 3% per-PR gate has 6% cumulative cap and never uses the sub-ns floor.
        let pass = evaluate_gate(22.0, 23.21, GATE_STRICT_PCT, GateMode::Cumulative);
        assert!(!pass.regressed);
        assert_eq!(pass.rule, GateRule::CumPct);
        assert_eq!(pass.floor_ns, None);

        let fail = evaluate_gate(22.0, 23.43, GATE_STRICT_PCT, GateMode::Cumulative);
        assert!(fail.regressed);
        assert_eq!(fail.status, GateStatus::Regression);
        assert_eq!(fail.rule, GateRule::CumPct);
        assert_eq!(fail.floor_ns, None);
    }

    #[test]
    fn five_unpinned_aa_calibration_runs_all_pass_with_zero_false_regressions() {
        // Recorded 5 unpinned quiet-host A/A runs for `host_call_current_time` on `48924745`.
        let runs = [
            (3.13, 3.27, GateRule::Floor), // +4.41%, +0.14 ns
            (3.30, 3.31, GateRule::Pct),   // +0.07%, +0.01 ns
            (2.96, 3.13, GateRule::Floor), // +5.60%, +0.17 ns
            (3.15, 3.01, GateRule::Pct),   // -4.44%, -0.14 ns (within +/-0.20 ns noise -> PASS)
            (2.81, 2.86, GateRule::Pct),   // +1.81%, +0.05 ns
        ];
        for (base, pr, expected_rule) in runs {
            let eval = evaluate_gate(base, pr, GATE_STRICT_PCT, GateMode::PerPr);
            assert!(
                !eval.regressed,
                "A/A run {base} -> {pr} unexpectedly failed"
            );
            assert_eq!(eval.status, GateStatus::Pass);
            assert_eq!(eval.rule, expected_rule);
        }
    }

    fn sample_stats(name: &str, median_ns_per_op: f64, max_regression_pct: f64) -> BenchStats {
        sample_stats_with_report_only(name, median_ns_per_op, max_regression_pct, false)
    }

    fn sample_stats_with_report_only(
        name: &str,
        median_ns_per_op: f64,
        max_regression_pct: f64,
        report_only: bool,
    ) -> BenchStats {
        BenchStats {
            name: name.to_owned(),
            description: String::new(),
            ops_per_trial: 1_000,
            max_regression_pct,
            report_only,
            median_ns_per_op,
            min_ns_per_op: median_ns_per_op,
            p25_ns_per_op: median_ns_per_op,
            p75_ns_per_op: median_ns_per_op,
            p95_ns_per_op: median_ns_per_op,
            max_ns_per_op: median_ns_per_op,
            mean_ns_per_op: median_ns_per_op,
            stddev_ns_per_op: 0.0,
            iqr_pct: 4.0,
            cv_pct: 2.0,
        }
    }

    #[test]
    fn pinned_pr0_baseline_commit_matches_merge_pr134() {
        assert_eq!(
            PINNED_PR0_BASELINE_COMMIT,
            "3b8de6d6172dc5516b4e18a0f3b32470b2439ed6"
        );
    }

    #[test]
    fn json_compare_modes_are_report_only_while_interleaved_ab_remains_strictly_gating() {
        let baseline = BenchReport {
            schema_version: 2,
            build_profile: "release".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            warmup: 5,
            trials: 30,
            worker_respawn_every: None,
            pr_bin_sha256: None,
            base_bin_sha256: None,
            cumulative_base_bin_sha256: None,
            benchmarks: vec![
                sample_stats("host_call_current_time", 2.90, GATE_STRICT_PCT),
                sample_stats("per_tx_apply", 50_000.0, GATE_STRICT_PCT),
            ],
            comparisons: Vec::new(),
        };
        // Both benchmarks regress far beyond per-PR and cumulative limits (+2.00 ns sub-10ns, +20% >=10ns).
        let current = vec![
            sample_stats("host_call_current_time", 4.90, GATE_STRICT_PCT),
            sample_stats("per_tx_apply", 60_000.0, GATE_STRICT_PCT),
        ];

        // 1. `--compare <JSON>` (PerPr): QUICK CHECK / REPORT ONLY (`gating: false`, never fails exit code).
        assert!(!ComparisonSource::JsonReport.is_gating());
        let (per_pr_json_passed, per_pr_json_cmps) =
            compare_against_baseline_report(&current, &baseline, GateMode::PerPr);
        assert!(
            per_pr_json_passed,
            "--compare JSON must NEVER fail the exit gate"
        );
        assert_eq!(per_pr_json_cmps.len(), 2);
        assert!(!per_pr_json_cmps[0].gating);
        assert_eq!(per_pr_json_cmps[0].mode, GateMode::PerPr);
        assert_eq!(per_pr_json_cmps[0].status, GateStatus::Regression);
        assert_eq!(per_pr_json_cmps[0].rule, GateRule::Floor);
        assert!(per_pr_json_cmps[0].regressed);
        assert!(!per_pr_json_cmps[1].gating);
        assert_eq!(per_pr_json_cmps[1].status, GateStatus::Regression);
        assert_eq!(per_pr_json_cmps[1].rule, GateRule::Pct);
        assert!(per_pr_json_cmps[1].regressed);

        // 2. `--cumulative-compare <JSON>` (Cumulative): REPORT ONLY (`gating: false`, never fails exit code).
        let (cum_json_passed, cum_json_cmps) =
            compare_against_baseline_report(&current, &baseline, GateMode::Cumulative);
        assert!(
            cum_json_passed,
            "--cumulative-compare JSON must NEVER fail the exit gate"
        );
        assert_eq!(cum_json_cmps.len(), 2);
        assert!(!cum_json_cmps[0].gating);
        assert_eq!(cum_json_cmps[0].mode, GateMode::Cumulative);
        assert_eq!(cum_json_cmps[0].status, GateStatus::Regression);
        assert_eq!(cum_json_cmps[0].rule, GateRule::CumFloor);
        assert!(cum_json_cmps[0].regressed);
        assert!(!cum_json_cmps[1].gating);
        assert_eq!(cum_json_cmps[1].status, GateStatus::Regression);
        assert_eq!(cum_json_cmps[1].rule, GateRule::CumPct);
        assert!(cum_json_cmps[1].regressed);

        // 3. Contrast: interleaved A/B (`--interleave-base` and `--cumulative-base`) MUST stay strictly gating (`gating: true`).
        assert!(ComparisonSource::InterleavedBinary.is_gating());
        let (interleave_per_pr_passed, interleave_per_pr_cmps) = evaluate_baseline_report(
            &current,
            &baseline,
            GateMode::PerPr,
            ComparisonSource::InterleavedBinary.is_gating(),
        );
        assert!(
            !interleave_per_pr_passed,
            "--interleave-base must fail the exit gate on regression"
        );
        assert!(interleave_per_pr_cmps.iter().all(|c| c.gating));

        let (interleave_cum_passed, interleave_cum_cmps) = evaluate_baseline_report(
            &current,
            &baseline,
            GateMode::Cumulative,
            ComparisonSource::InterleavedBinary.is_gating(),
        );
        assert!(
            !interleave_cum_passed,
            "--cumulative-base must fail the exit gate on cumulative regression"
        );
        assert!(interleave_cum_cmps.iter().all(|c| c.gating));
    }

    #[test]
    fn missing_in_base_benchmark_emits_no_baseline_not_pass_and_not_regression() {
        let baseline = BenchReport {
            schema_version: 2,
            build_profile: "release".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            warmup: 5,
            trials: 30,
            worker_respawn_every: None,
            pr_bin_sha256: None,
            base_bin_sha256: None,
            cumulative_base_bin_sha256: None,
            benchmarks: vec![sample_stats(
                "host_call_current_time",
                2.90,
                GATE_STRICT_PCT,
            )],
            comparisons: Vec::new(),
        };
        // Post-PR 0 benchmark absent from baseline must emit NO_BASELINE (rule=none).
        let current = vec![
            sample_stats("host_call_current_time", 2.95, GATE_STRICT_PCT),
            sample_stats(
                "host_call_is_feature_activated_unknown",
                12.50,
                GATE_STRICT_PCT,
            ),
        ];
        let (gate_passed, cmps) =
            evaluate_baseline_report(&current, &baseline, GateMode::Cumulative, true);
        assert!(gate_passed);
        assert_eq!(cmps.len(), 2);
        assert_eq!(cmps[0].status, GateStatus::Pass);
        assert_eq!(cmps[1].name, "host_call_is_feature_activated_unknown");
        assert_eq!(cmps[1].status, GateStatus::NoBaseline);
        assert_eq!(cmps[1].rule, GateRule::None);
        assert_ne!(cmps[1].status, GateStatus::Pass);
        assert!(!cmps[1].regressed);
        assert_eq!(cmps[1].base_median_ns, None);
        assert_eq!(cmps[1].delta_ns, None);

        // Worker PREP protocol: {"unknown":true} decodes cleanly to MissingInBase.
        assert_eq!(
            parse_worker_prep_response(r#"{"unknown":true}"#, "base").unwrap(),
            PrepOutcome::MissingInBase
        );
        assert_eq!(
            parse_worker_prep_response(
                r#"{"ops_per_trial":15000000,"max_regression_pct":3.0}"#,
                "base"
            )
            .unwrap(),
            PrepOutcome::Ready {
                ops_per_trial: 15_000_000,
                max_regression_pct: 3.0,
            }
        );
    }

    #[test]
    fn comparison_json_serializes_rule_delta_ns_and_iqr_and_preserves_v2_compat() {
        let eval = evaluate_gate(2.90, 3.02, GATE_STRICT_PCT, GateMode::PerPr);
        let cmp = BenchComparison {
            name: "host_call_current_time".to_owned(),
            mode: GateMode::PerPr,
            gating: true,
            base_median_ns: Some(2.90),
            pr_median_ns: 3.02,
            delta_ns: Some(eval.delta_ns),
            delta_pct: Some(eval.delta_pct),
            paired_delta_ns: Some(0.11),
            paired_delta_pct: Some(3.80),
            base_iqr_pct: Some(4.54),
            pr_iqr_pct: 5.45,
            gate_pct: eval.pct_gate_pct,
            effective_limit_ns: Some(eval.effective_limit_ns),
            rule: eval.rule,
            status: eval.status,
            regressed: eval.regressed,
        };
        let serialized = serde_json::to_string(&cmp).expect("serialize BenchComparison");
        assert!(serialized.contains("\"rule\":\"floor\""));
        assert!(serialized.contains("\"status\":\"PASS\""));
        assert!(serialized.contains("\"gating\":true"));
        assert!(serialized.contains("\"delta_ns\":"));
        assert!(serialized.contains("\"paired_delta_ns\":0.11"));
        assert!(serialized.contains("\"base_iqr_pct\":4.54"));
        assert!(serialized.contains("\"pr_iqr_pct\":5.45"));

        // Binary SHA-256 helper hashes current test binary to 64 lowercase hex characters.
        let self_sha = hash_file_sha256(&std::env::current_exe().unwrap()).unwrap();
        assert_eq!(self_sha.len(), 64);
        assert!(self_sha.bytes().all(|b| b.is_ascii_hexdigit()));

        // Legacy schema v2 BenchReport JSON without `comparisons` or binary digests must still deserialize.
        let legacy_json = r#"{
            "schema_version": 2,
            "build_profile": "release",
            "os": "linux",
            "arch": "x86_64",
            "warmup": 5,
            "trials": 30,
            "benchmarks": []
        }"#;
        let report: BenchReport = serde_json::from_str(legacy_json).expect("legacy v2 report");
        assert!(report.comparisons.is_empty());
        assert_eq!(report.worker_respawn_every, None);
        assert_eq!(report.pr_bin_sha256, None);
        assert_eq!(report.base_bin_sha256, None);
        assert_eq!(report.cumulative_base_bin_sha256, None);

        // Interleaved BenchReport serializes explicit `worker_respawn_every` (both non-zero and 0).
        for cadence in [3usize, 0usize] {
            let interleaved_report = BenchReport {
                schema_version: 2,
                build_profile: "release".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                warmup: 5,
                trials: 30,
                worker_respawn_every: Some(cadence),
                pr_bin_sha256: None,
                base_bin_sha256: None,
                cumulative_base_bin_sha256: None,
                benchmarks: Vec::new(),
                comparisons: Vec::new(),
            };
            let json = serde_json::to_string(&interleaved_report).unwrap();
            assert!(json.contains(&format!("\"worker_respawn_every\":{cadence}")));
            let roundtrip: BenchReport = serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip.worker_respawn_every, Some(cadence));
        }
    }

    #[test]
    fn report_only_rows_never_fail_gate_while_gated_rows_enforce_strict_limits() {
        let legacy_meta = find_meta("host_call_db_get_i64").expect("legacy db_get meta");
        assert!(legacy_meta.report_only);
        let zc_meta = find_meta("host_call_db_get_i64_zero_copy").expect("zero-copy db_get meta");
        assert!(zc_meta.report_only);
        let find_meta_row = find_meta("host_call_db_find_i64").expect("db_find meta");
        assert!(!find_meta_row.report_only);
        assert!((find_meta_row.max_regression_pct - GATE_STRICT_PCT).abs() < 1e-12);

        let baseline = BenchReport {
            schema_version: 2,
            build_profile: "release".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            warmup: 5,
            trials: 30,
            worker_respawn_every: None,
            pr_bin_sha256: None,
            base_bin_sha256: None,
            cumulative_base_bin_sha256: None,
            benchmarks: vec![
                sample_stats_with_report_only("host_call_db_get_i64", 34.0, GATE_STRICT_PCT, true),
                sample_stats_with_report_only(
                    "host_call_db_get_i64_zero_copy",
                    9.60,
                    GATE_STRICT_PCT,
                    true,
                ),
                sample_stats("host_call_db_find_i64", 22.0, GATE_STRICT_PCT),
            ],
            comparisons: Vec::new(),
        };

        // 1. Large slowdowns on BOTH report-only db_get rows (+50% / +65%) with a passing gated row
        //    MUST NOT fail either PerPr (3%) or Cumulative (6%) gating runs.
        let report_only_spike = vec![
            sample_stats_with_report_only("host_call_db_get_i64", 51.0, GATE_STRICT_PCT, true),
            sample_stats_with_report_only(
                "host_call_db_get_i64_zero_copy",
                15.84,
                GATE_STRICT_PCT,
                true,
            ),
            sample_stats("host_call_db_find_i64", 22.5, GATE_STRICT_PCT),
        ];
        for mode in [GateMode::PerPr, GateMode::Cumulative] {
            let (passed, cmps) = evaluate_baseline_report(
                &report_only_spike,
                &baseline,
                mode,
                ComparisonSource::InterleavedBinary.is_gating(),
            );
            assert!(
                passed,
                "report_only rows must never fail gate in mode={mode:?}"
            );
            assert_eq!(cmps.len(), 3);
            for (idx, expected_name, expected_delta_pct) in [
                (0usize, "host_call_db_get_i64", 50.0f64),
                (1usize, "host_call_db_get_i64_zero_copy", 65.0f64),
            ] {
                assert_eq!(cmps[idx].name, expected_name);
                assert!(!cmps[idx].gating);
                assert!(!cmps[idx].regressed);
                assert_eq!(cmps[idx].status, GateStatus::ReportOnly);
                assert_eq!(cmps[idx].rule, GateRule::None);
                assert_eq!(cmps[idx].effective_limit_ns, None);
                assert!((cmps[idx].delta_pct.unwrap() - expected_delta_pct).abs() < 1e-6);
            }
            assert_eq!(cmps[2].name, "host_call_db_find_i64");
            assert!(cmps[2].gating);
            assert!(!cmps[2].regressed);
            assert_eq!(cmps[2].status, GateStatus::Pass);
        }

        // 2. Gated rows (e.g. `host_call_db_find_i64`) still enforce strict 3.00% PerPr / 6.00% Cumulative gates.
        let gated_per_pr_fail = vec![
            sample_stats_with_report_only("host_call_db_get_i64", 34.0, GATE_STRICT_PCT, true),
            sample_stats_with_report_only(
                "host_call_db_get_i64_zero_copy",
                9.60,
                GATE_STRICT_PCT,
                true,
            ),
            sample_stats("host_call_db_find_i64", 22.88, GATE_STRICT_PCT), // +4.0% > 3.0%
        ];
        let (per_pr_ok, per_pr_cmps) = evaluate_baseline_report(
            &gated_per_pr_fail,
            &baseline,
            GateMode::PerPr,
            ComparisonSource::InterleavedBinary.is_gating(),
        );
        assert!(
            !per_pr_ok,
            "+4.0% on gated host_call_db_find_i64 must fail 3% per-PR gate"
        );
        assert!(per_pr_cmps[2].gating);
        assert!(per_pr_cmps[2].regressed);
        assert_eq!(per_pr_cmps[2].status, GateStatus::Regression);
        assert_eq!(per_pr_cmps[2].rule, GateRule::Pct);

        // +4.0% stays within the 6.00% cumulative cap, whereas +7.0% fails it.
        let (cum_4pct_ok, cum_4pct_cmps) = evaluate_baseline_report(
            &gated_per_pr_fail,
            &baseline,
            GateMode::Cumulative,
            ComparisonSource::InterleavedBinary.is_gating(),
        );
        assert!(cum_4pct_ok, "+4.0% should pass 6% cumulative gate");
        assert_eq!(cum_4pct_cmps[2].status, GateStatus::Pass);
        assert_eq!(cum_4pct_cmps[2].rule, GateRule::CumPct);

        let gated_cum_fail = vec![
            sample_stats_with_report_only("host_call_db_get_i64", 34.0, GATE_STRICT_PCT, true),
            sample_stats_with_report_only(
                "host_call_db_get_i64_zero_copy",
                9.60,
                GATE_STRICT_PCT,
                true,
            ),
            sample_stats("host_call_db_find_i64", 23.54, GATE_STRICT_PCT), // +7.0% > 6.0%
        ];
        let (cum_7pct_ok, cum_7pct_cmps) = evaluate_baseline_report(
            &gated_cum_fail,
            &baseline,
            GateMode::Cumulative,
            ComparisonSource::InterleavedBinary.is_gating(),
        );
        assert!(
            !cum_7pct_ok,
            "+7.0% on gated host_call_db_find_i64 must fail 6% cumulative gate"
        );
        assert!(cum_7pct_cmps[2].regressed);
        assert_eq!(cum_7pct_cmps[2].status, GateStatus::Regression);
        assert_eq!(cum_7pct_cmps[2].rule, GateRule::CumPct);
    }

    #[test]
    fn zero_copy_db_get_backend_matches_in_memory_backend_semantics() {
        let (contract, scope, table, mut legacy_rt) = seeded_host_runtime();
        let (_, _, _, mut zc_rt) = seeded_zero_copy_host_runtime();
        let mut legacy_mem = vec![0u8; 65_536];
        let mut zc_mem = vec![0u8; 65_536];

        for pk in 0u64..64 {
            let legacy_itr = legacy_rt
                .dispatch_id(
                    IntrinsicId::DbFindI64,
                    &[contract.as_u64(), scope.as_u64(), table.as_u64(), pk],
                    None,
                )
                .unwrap()
                .unwrap();
            let zc_itr = zc_rt
                .dispatch_id(
                    IntrinsicId::DbFindI64,
                    &[contract.as_u64(), scope.as_u64(), table.as_u64(), pk],
                    None,
                )
                .unwrap()
                .unwrap();
            assert_eq!(legacy_itr, zc_itr);

            // Empty buffer (size query): returns full 32-byte payload length.
            let legacy_sz = legacy_rt
                .dispatch_id(
                    IntrinsicId::DbGetI64,
                    &[legacy_itr, 256, 0],
                    Some(&mut legacy_mem),
                )
                .unwrap()
                .unwrap();
            let zc_sz = zc_rt
                .dispatch_id(IntrinsicId::DbGetI64, &[zc_itr, 256, 0], Some(&mut zc_mem))
                .unwrap()
                .unwrap();
            assert_eq!(legacy_sz, 32);
            assert_eq!(zc_sz, legacy_sz);

            // Partial read (12 bytes) and full read (32 bytes): byte-identical linear memory writes.
            for len in [12u64, 32u64] {
                legacy_mem[256..288].fill(0xAA);
                zc_mem[256..288].fill(0xAA);
                let l_n = legacy_rt
                    .dispatch_id(
                        IntrinsicId::DbGetI64,
                        &[legacy_itr, 256, len],
                        Some(&mut legacy_mem),
                    )
                    .unwrap()
                    .unwrap();
                let z_n = zc_rt
                    .dispatch_id(
                        IntrinsicId::DbGetI64,
                        &[zc_itr, 256, len],
                        Some(&mut zc_mem),
                    )
                    .unwrap()
                    .unwrap();
                assert_eq!(l_n, len);
                assert_eq!(z_n, l_n);
                assert_eq!(legacy_mem[256..288], zc_mem[256..288]);
                assert!(
                    zc_mem[256..256 + len as usize]
                        .iter()
                        .all(|&b| b == pk as u8)
                );
            }
        }

        // Invalid iterator returns database error just like InMemoryHostBackend.
        assert!(
            zc_rt
                .dispatch_id(
                    IntrinsicId::DbGetI64,
                    &[u64::from((-1i32) as u32), 256, 32],
                    Some(&mut zc_mem)
                )
                .is_err()
        );
    }

    #[test]
    fn cli_parses_worker_respawn_every_default_explicit_and_zero() {
        let default_cli = Cli::try_parse_from(["bench_step3_hotpaths"]).expect("default CLI");
        assert_eq!(
            default_cli.worker_respawn_every,
            DEFAULT_WORKER_RESPAWN_EVERY
        );
        assert_eq!(default_cli.worker_respawn_every, 3);

        let explicit_cli = Cli::try_parse_from([
            "bench_step3_hotpaths",
            "--warmup",
            "2",
            "--trials",
            "12",
            "--worker-respawn-every",
            "4",
        ])
        .expect("explicit respawn cadence");
        assert_eq!(explicit_cli.warmup, 2);
        assert_eq!(explicit_cli.trials, 12);
        assert_eq!(explicit_cli.worker_respawn_every, 4);

        let disabled_cli =
            Cli::try_parse_from(["bench_step3_hotpaths", "--worker-respawn-every", "0"])
                .expect("zero disables respawning");
        assert_eq!(disabled_cli.worker_respawn_every, 0);

        assert!(
            Cli::try_parse_from(["bench_step3_hotpaths", "--worker-respawn-every", "-1"]).is_err()
        );
    }

    #[test]
    fn respawn_cadence_triggers_on_exact_boundaries_and_never_on_zero_or_after_last_trial() {
        // Default cadence: 30 trials / every 3 -> 9 respawns (10 processes total), exact indices.
        let triggers_30_by_3: Vec<usize> = (0..30)
            .filter(|&idx| should_respawn_before_trial(idx, 30, 3))
            .collect();
        assert_eq!(triggers_30_by_3, vec![3, 6, 9, 12, 15, 18, 21, 24, 27]);
        assert!(!should_respawn_before_trial(0, 30, 3));
        assert!(!should_respawn_before_trial(30, 30, 3));

        // Smoke-test cadence: 6 trials / every 3 -> single respawn before trial 3 (2 processes).
        let triggers_6_by_3: Vec<usize> = (0..6)
            .filter(|&idx| should_respawn_before_trial(idx, 6, 3))
            .collect();
        assert_eq!(triggers_6_by_3, vec![3]);
        assert!(!should_respawn_before_trial(6, 6, 3));

        // Non-divisible trial count: 7 trials / every 3 -> respawns before trials 3 and 6 only.
        let triggers_7_by_3: Vec<usize> = (0..7)
            .filter(|&idx| should_respawn_before_trial(idx, 7, 3))
            .collect();
        assert_eq!(triggers_7_by_3, vec![3, 6]);

        // Cadence >= trials -> zero mid-benchmark respawns.
        let triggers_3_by_3: Vec<usize> = (0..3)
            .filter(|&idx| should_respawn_before_trial(idx, 3, 3))
            .collect();
        assert!(triggers_3_by_3.is_empty());

        // Cadence == 1 -> respawns before every trial after 0, never after final trial.
        let triggers_4_by_1: Vec<usize> = (0..4)
            .filter(|&idx| should_respawn_before_trial(idx, 4, 1))
            .collect();
        assert_eq!(triggers_4_by_1, vec![1, 2, 3]);
        assert!(!should_respawn_before_trial(4, 4, 1));

        // Legacy mode (0) -> never triggers for any trial index.
        let triggers_disabled: Vec<usize> = (0..=30)
            .filter(|&idx| should_respawn_before_trial(idx, 30, 0))
            .collect();
        assert!(triggers_disabled.is_empty());

        // Post-respawn warmup honors `--warmup 0` and caps subsequent respawns at 1 round.
        assert_eq!(respawn_warmup_rounds(0), 0);
        assert_eq!(respawn_warmup_rounds(1), 1);
        assert_eq!(respawn_warmup_rounds(5), 1);
    }

    #[test]
    fn verdict_footer_lists_report_only_and_no_baseline_rows_explicitly() {
        let baseline = BenchReport {
            schema_version: 2,
            build_profile: "release".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            warmup: 5,
            trials: 30,
            worker_respawn_every: Some(3),
            pr_bin_sha256: None,
            base_bin_sha256: None,
            cumulative_base_bin_sha256: None,
            benchmarks: vec![
                sample_stats("host_call_current_time", 2.90, GATE_STRICT_PCT),
                sample_stats_with_report_only("host_call_db_get_i64", 34.0, GATE_STRICT_PCT, true),
                sample_stats("per_tx_apply", 50_000.0, GATE_STRICT_PCT),
            ],
            comparisons: Vec::new(),
        };

        // Case 1: Cumulative PASS with both REPORT_ONLY and NO_BASELINE rows.
        let current_pass = vec![
            sample_stats("host_call_current_time", 2.92, GATE_STRICT_PCT),
            sample_stats_with_report_only("host_call_db_get_i64", 42.0, GATE_STRICT_PCT, true),
            sample_stats_with_report_only(
                "host_call_db_get_i64_zero_copy",
                10.5,
                GATE_STRICT_PCT,
                true,
            ),
            sample_stats(
                "host_call_is_feature_activated_known",
                14.0,
                GATE_STRICT_PCT,
            ),
            sample_stats("per_tx_apply", 50_500.0, GATE_STRICT_PCT),
        ];
        let (passed, cmps) =
            evaluate_baseline_report(&current_pass, &baseline, GateMode::Cumulative, true);
        assert!(passed);
        let footer = format_verdict_footer(&cmps, GateMode::Cumulative, true);
        assert_eq!(
            footer,
            concat!(
                "Verdict (cumulative, gating=true): PASS (2/2 gated passed)\n",
                "  REPORT_ONLY (non-gating, 1): host_call_db_get_i64\n",
                "  NO_BASELINE (uncompared, 2): host_call_db_get_i64_zero_copy, host_call_is_feature_activated_known"
            )
        );

        // Case 2: PerPr REGRESSION with REPORT_ONLY rows and zero NO_BASELINE rows.
        let current_fail = vec![
            sample_stats("host_call_current_time", 2.92, GATE_STRICT_PCT),
            sample_stats_with_report_only("host_call_db_get_i64", 42.0, GATE_STRICT_PCT, true),
            sample_stats("per_tx_apply", 53_000.0, GATE_STRICT_PCT), // +6% > 3%
        ];
        let (per_pr_passed, per_pr_cmps) =
            evaluate_baseline_report(&current_fail, &baseline, GateMode::PerPr, true);
        assert!(!per_pr_passed);
        let fail_footer = format_verdict_footer(&per_pr_cmps, GateMode::PerPr, true);
        assert_eq!(
            fail_footer,
            concat!(
                "Verdict (per_pr, gating=true): REGRESSION (1/2 gated passed; regressed: per_tx_apply)\n",
                "  REPORT_ONLY (non-gating, 1): host_call_db_get_i64"
            )
        );

        // Case 3: Non-gating JSON report marks report-only verdict while preserving row lists.
        let json_footer = format_verdict_footer(&per_pr_cmps, GateMode::PerPr, false);
        assert!(json_footer.starts_with(
            "Verdict (per_pr, gating=false, report-only): REGRESSION (1/2 within limits; regressed: per_tx_apply)"
        ));
        assert!(json_footer.contains("REPORT_ONLY (non-gating, 1): host_call_db_get_i64"));
    }
}
