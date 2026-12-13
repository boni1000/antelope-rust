//! Read-only `antelope-node topology` CLI commands.
//!
//! Strictly operational tooling: fetches a `/v1/monitor/topology` JSON snapshot over
//! HTTP(S) or reads an offline JSON snapshot file, independently verifies internal
//! self-consistency between the embedded `graph` and `schedule_advisor` (recomputing
//! `topology_digest`, `candidate_ring`, tour metrics, and savings), and renders a
//! deterministic schedule recommendation diff in human-readable table or JSON form.
//!
//! Security note: `topology_digest` and embedded-graph verification establish internal
//! self-consistency only; the underlying telemetry is only as trustworthy as its source
//! (the queried node or offline snapshot file).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use antelope_primitives::{Checksum256, Name};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use super::graph::{
    AdvisorStatus, Evidence, ScheduleAdvisor, ScheduleRecommendation, TopologyMap, TourMetrics,
};

/// Hard ceiling for `/v1/monitor/topology` HTTP responses and offline JSON files (4 MiB).
pub const MAX_TOPOLOGY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const MAX_ERROR_BODY_BYTES: usize = 512;
const GRAPH_VERIFIED_LABEL: &str =
    "verified (internal self-consistency only; data is as trustworthy as its source)";
const GRAPH_UNVERIFIED_LABEL: &str = "UNVERIFIED (no graph)";
const HISTORY_PROVENANCE_NOTE: &str =
    "reported by source (depends on node history, not verified from graph alone)";

/// Subcommands under `antelope-node topology`.
#[derive(Debug, Subcommand)]
pub enum TopologyCommand {
    /// Inspect or verify the deterministic Tier 2 producer schedule recommendation.
    RecommendSchedule(RecommendScheduleArgs),
}

/// CLI arguments for `antelope-node topology recommend-schedule`.
///
/// Note on trust and networking:
/// - Embedded `graph` verification checks internal self-consistency between `graph`,
///   `topology_digest`, `candidate_ring`, tour metrics, and savings; telemetry data is
///   only as trustworthy as its source. `status` and `consecutive_epochs` depend on
///   multi-epoch node history and are reported by the source rather than verified from
///   the graph alone.
/// - HTTP(S) fetches honor standard `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`
///   environment variables, disable redirects, and enforce a 4 MiB response limit.
#[derive(Debug, Args)]
#[command(
    long_about = "Inspect or verify a deterministic Tier 2 producer schedule recommendation from a running node's /v1/monitor/topology endpoint or an offline JSON snapshot.\n\nTrust model: topology_digest and embedded-graph recomputation verify internal self-consistency only; telemetry data is only as trustworthy as its source. status and consecutive_epochs depend on node history and cannot be verified from a single graph snapshot.\n\nNetworking: --url honors standard HTTP_PROXY, HTTPS_PROXY, and NO_PROXY environment variables, rejects non-HTTP(S) schemes and redirects, and caps responses at 4 MiB."
)]
pub struct RecommendScheduleArgs {
    /// Running node monitor base URL (e.g. `http://127.0.0.1:9090` or `http://127.0.0.1:9090/v1/monitor/topology`).
    /// Honors `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` environment variables.
    #[arg(
        long,
        alias = "monitor",
        value_name = "URL",
        required_unless_present = "input",
        conflicts_with = "input"
    )]
    pub url: Option<String>,

    /// Path to an offline `/v1/monitor/topology` JSON snapshot file.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "url",
        conflicts_with = "url"
    )]
    pub input: Option<PathBuf>,

    /// Emit machine-readable JSON diff suitable for BP msig tooling.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Chain block interval in milliseconds (e.g. `200` on Alcor, `500` on Vaulta/Telos/WAX).
    /// Used to verify `candidate_ring` and handoff costs against an embedded `graph` if the
    /// snapshot omits `block_interval_ms`, or cross-checked if both are present.
    #[arg(
        long,
        value_name = "MS",
        value_parser = clap::value_parser!(u32).range(1..=60_000)
    )]
    pub block_interval_ms: Option<u32>,

    /// Allow inspecting a snapshot that omits `graph` (disables digest and solver verification
    /// and marks the output `UNVERIFIED (no graph)` / `"graph_verified": false`).
    #[arg(long, default_value_t = false)]
    pub allow_unverified_no_graph: bool,

    /// HTTP request timeout in seconds when fetching from `--url` (default: 10).
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    pub timeout_secs: u64,
}

impl TopologyCommand {
    /// Execute the selected topology CLI subcommand and print output to stdout.
    pub async fn run(self) -> Result<()> {
        match self {
            Self::RecommendSchedule(args) => {
                let rendered = execute_recommend_schedule(&args).await?;
                print!("{rendered}");
                Ok(())
            }
        }
    }
}

/// Options controlling offline/live snapshot verification in [`parse_topology_snapshot`].
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    pub cli_block_interval_ms: Option<u32>,
    pub allow_unverified_no_graph: bool,
    pub source: String,
}

/// Single ring slot where the candidate schedule differs from the active schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingPositionDiff {
    pub index: usize,
    pub current: Name,
    pub candidate: Name,
}

/// Per-hop summary for a cyclic producer ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingHopSummary {
    pub from: Name,
    pub to: Name,
    pub rtt_p50_ms: u16,
    pub rtt_p95_ms: u16,
    pub status: Evidence,
}

/// Aggregated latency and cost metrics for one cyclic producer ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TourMetricsSummary {
    pub total_cost: u64,
    pub total_rtt_ms: u64,
    pub max_hop_rtt_p50_ms: u16,
    pub worst_p95_ms: u16,
    pub corroborated_hops: usize,
    pub total_hops: usize,
    pub hops: Vec<RingHopSummary>,
}

/// Signed integer improvements relative to the current ring (positive = saving, negative = regression).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TourSavingsSummary {
    pub total_cost: i64,
    pub total_cost_improvement_bps: i64,
    pub total_rtt_ms: i64,
    pub max_hop_rtt_p50_ms: i32,
    pub worst_p95_ms: i32,
}

/// Machine-readable schedule recommendation report emitted by `--json` and rendered into tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendScheduleReport {
    /// Chain ID from the embedded `graph` (`None` when `--allow-unverified-no-graph` is used
    /// on a graph-less snapshot).
    pub chain_id: Option<Checksum256>,
    /// Input provenance (`url:...` or `file:...`), sanitized of control characters.
    pub source: String,
    pub topology_digest: Checksum256,
    pub epoch_id: u64,
    pub schedule_version: u32,
    pub status: AdvisorStatus,
    pub actionable: bool,
    /// `true` iff the snapshot included `graph` and its `topology_digest`, `candidate_ring`,
    /// tour metrics, and savings were independently recomputed and verified for internal
    /// self-consistency.
    pub graph_verified: bool,
    pub graph_verification: String,
    /// Provenance caveat for `status` and `consecutive_epochs` (multi-epoch node state).
    pub history_note: String,
    pub coverage_bps: u16,
    pub fresh_coverage_bps: u16,
    pub consecutive_epochs: u16,
    pub cooldown_remaining_secs: u64,
    pub current_ring: Vec<Name>,
    pub candidate_ring: Option<Vec<Name>>,
    pub changed_positions: Vec<RingPositionDiff>,
    pub current: Option<TourMetricsSummary>,
    pub candidate: Option<TourMetricsSummary>,
    pub savings: Option<TourSavingsSummary>,
}

#[derive(Debug, Deserialize)]
struct TopologyMonitorEnvelope {
    enabled: bool,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default)]
    schedule_version: Option<u32>,
    #[serde(default)]
    block_interval_ms: Option<u32>,
    #[serde(default)]
    graph: Option<TopologyMap>,
    #[serde(default)]
    schedule_advisor: Option<ScheduleRecommendation>,
}

/// Escape all Unicode control characters (including ANSI ESC, CR, LF, NUL) before printing
/// untrusted strings to terminal stderr/stdout.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Validate an HTTP(S) monitor URL and normalize its path to `/v1/monitor/topology`.
pub fn resolve_topology_url(raw: &str) -> Result<reqwest::Url> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "monitor URL must not be empty");
    let mut url = reqwest::Url::parse(trimmed).map_err(|e| {
        anyhow!(
            "invalid monitor URL '{}': {}",
            sanitize_terminal_text(trimmed),
            sanitize_terminal_text(&e.to_string())
        )
    })?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "unsupported URL scheme '{}': only http and https are allowed",
        sanitize_terminal_text(url.scheme())
    );
    ensure!(
        url.host_str().is_some(),
        "monitor URL '{}' must include a host",
        sanitize_terminal_text(trimmed)
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "monitor URL must not contain embedded credentials"
    );
    ensure!(
        url.fragment().is_none(),
        "monitor URL must not contain a fragment"
    );
    let path = url.path().trim_end_matches('/').to_owned();
    if path.ends_with("/v1/monitor/topology") || path.ends_with("/api/topology") {
        url.set_path(&path);
    } else {
        url.set_path(&format!("{path}/v1/monitor/topology"));
    }
    Ok(url)
}

/// Fetch a `/v1/monitor/topology` JSON payload with strict size, scheme, redirect, and timeout bounds.
pub async fn fetch_topology_snapshot(url: &reqwest::Url, timeout: Duration) -> Result<Vec<u8>> {
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "unsupported URL scheme '{}': only http and https are allowed",
        sanitize_terminal_text(url.scheme())
    );
    let safe_url = sanitize_terminal_text(url.as_str());
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client")?;
    let mut resp = client.get(url.clone()).send().await.map_err(|e| {
        anyhow!(
            "GET {safe_url} failed: {}",
            sanitize_terminal_text(&e.to_string())
        )
    })?;
    if !resp.status().is_success() {
        let status = resp.status();
        let mut snippet = Vec::new();
        while let Some(chunk) = resp.chunk().await.unwrap_or(None) {
            let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(snippet.len());
            if remaining == 0 {
                break;
            }
            snippet.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        }
        let raw_body = String::from_utf8_lossy(&snippet);
        let safe_body = sanitize_terminal_text(raw_body.trim());
        if safe_body.is_empty() {
            bail!("GET {safe_url} returned HTTP {status}");
        }
        bail!("GET {safe_url} returned HTTP {status}: {safe_body}");
    }
    if let Some(len) = resp.content_length() {
        ensure!(
            len <= MAX_TOPOLOGY_SNAPSHOT_BYTES as u64,
            "topology HTTP response exceeds {MAX_TOPOLOGY_SNAPSHOT_BYTES} byte limit (Content-Length: {len})"
        );
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        anyhow!(
            "reading response body from {safe_url}: {}",
            sanitize_terminal_text(&e.to_string())
        )
    })? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_TOPOLOGY_SNAPSHOT_BYTES,
            "topology HTTP response exceeds {MAX_TOPOLOGY_SNAPSHOT_BYTES} byte limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Read an offline `/v1/monitor/topology` JSON snapshot file with a strict byte ceiling.
pub fn read_topology_snapshot_file(path: &Path) -> Result<Vec<u8>> {
    let safe_path = sanitize_terminal_text(&path.display().to_string());
    let file = File::open(path).map_err(|e| {
        anyhow!(
            "opening topology snapshot file {safe_path}: {}",
            sanitize_terminal_text(&e.to_string())
        )
    })?;
    let meta = file.metadata().map_err(|e| {
        anyhow!(
            "reading metadata for {safe_path}: {}",
            sanitize_terminal_text(&e.to_string())
        )
    })?;
    ensure!(
        meta.len() <= MAX_TOPOLOGY_SNAPSHOT_BYTES as u64,
        "topology snapshot file {safe_path} exceeds {MAX_TOPOLOGY_SNAPSHOT_BYTES} byte limit ({} bytes)",
        meta.len()
    );
    let mut bytes = Vec::new();
    file.take((MAX_TOPOLOGY_SNAPSHOT_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            anyhow!(
                "reading topology snapshot file {safe_path}: {}",
                sanitize_terminal_text(&e.to_string())
            )
        })?;
    ensure!(
        bytes.len() <= MAX_TOPOLOGY_SNAPSHOT_BYTES,
        "topology snapshot file {safe_path} exceeds {MAX_TOPOLOGY_SNAPSHOT_BYTES} byte limit"
    );
    Ok(bytes)
}

fn canonical_pair(a: Name, b: Name) -> (Name, Name) {
    if a < b { (a, b) } else { (b, a) }
}

fn summarize_tour(ring: &[Name], tour: &TourMetrics, label: &str) -> Result<TourMetricsSummary> {
    ensure!(
        tour.hops.len() == ring.len(),
        "{label} hop count ({}) does not match ring length ({})",
        tour.hops.len(),
        ring.len()
    );
    let mut hops = Vec::with_capacity(ring.len());
    let mut summed_rtt_ms = 0u64;
    let mut worst_p95_ms = 0u16;
    let mut corroborated_hops = 0usize;
    for (i, edge) in tour.hops.iter().enumerate() {
        let from = ring[i];
        let to = ring[(i + 1) % ring.len()];
        ensure!(
            (edge.a, edge.b) == canonical_pair(from, to),
            "{label} hop #{i} ({} <-> {}) does not match ring endpoints ({from} -> {to})",
            edge.a,
            edge.b
        );
        summed_rtt_ms = summed_rtt_ms.saturating_add(u64::from(edge.rtt_p50_ms));
        worst_p95_ms = worst_p95_ms.max(edge.rtt_p95_ms);
        if edge.status == Evidence::Corroborated && edge.loss_bps.is_some() {
            corroborated_hops += 1;
        }
        hops.push(RingHopSummary {
            from,
            to,
            rtt_p50_ms: edge.rtt_p50_ms,
            rtt_p95_ms: edge.rtt_p95_ms,
            status: edge.status,
        });
    }
    ensure!(
        tour.total_rtt_ms == summed_rtt_ms,
        "{label} total_rtt_ms ({}) does not match sum of hop rtt_p50_ms ({summed_rtt_ms})",
        tour.total_rtt_ms
    );
    ensure!(
        tour.worst_p95_ms == worst_p95_ms,
        "{label} worst_p95_ms ({}) does not match max hop rtt_p95_ms ({worst_p95_ms})",
        tour.worst_p95_ms
    );
    ensure!(
        tour.corroborated_hops == corroborated_hops,
        "{label} corroborated_hops ({}) does not match evidenced hop count ({corroborated_hops})",
        tour.corroborated_hops
    );
    let max_hop_rtt_p50_ms = hops.iter().map(|h| h.rtt_p50_ms).max().unwrap_or(0);
    Ok(TourMetricsSummary {
        total_cost: tour.total_cost,
        total_rtt_ms: tour.total_rtt_ms,
        max_hop_rtt_p50_ms,
        worst_p95_ms: tour.worst_p95_ms,
        corroborated_hops: tour.corroborated_hops,
        total_hops: hops.len(),
        hops,
    })
}

fn validate_ring_names(ring: &[Name], label: &str) -> Result<BTreeSet<Name>> {
    ensure!(!ring.is_empty(), "{label} must not be empty");
    let mut set = BTreeSet::new();
    for &producer in ring {
        ensure!(producer != Name(0), "{label} contains empty producer name");
        ensure!(
            set.insert(producer),
            "{label} contains duplicate producer '{producer}'"
        );
    }
    Ok(set)
}

/// Validate canonical node and edge ordering/completeness on a deserialized `TopologyMap`
/// before passing it to `ScheduleAdvisor::recommend`.
fn verify_graph_structure(graph: &TopologyMap) -> Result<()> {
    ensure!(
        !graph.nodes.is_empty() && graph.nodes.len() <= 64,
        "topology graph must contain between 1 and 64 nodes (got {})",
        graph.nodes.len()
    );
    let mut prev_node = Name(0);
    for node in &graph.nodes {
        ensure!(
            node.producer > prev_node,
            "topology graph nodes must be non-empty and strictly ascending by producer name"
        );
        prev_node = node.producer;
    }
    let n = graph.nodes.len();
    let expected_edges = n * (n - 1) / 2;
    ensure!(
        graph.edges.len() == expected_edges,
        "topology graph edge count ({}) does not match complete canonical graph ({expected_edges})",
        graph.edges.len()
    );
    let mut idx = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            let expected_a = graph.nodes[i].producer;
            let expected_b = graph.nodes[j].producer;
            let e = &graph.edges[idx];
            ensure!(
                e.a == expected_a && e.b == expected_b,
                "topology graph edge #{idx} ({} <-> {}) does not match canonical pair ({expected_a} <-> {expected_b})",
                e.a,
                e.b
            );
            idx += 1;
        }
    }
    Ok(())
}

/// Independently verify `topology_digest`, `candidate_ring`, tour metrics, and `savings`
/// against the embedded `TopologyMap`.
fn verify_recommendation_against_graph(
    graph: &TopologyMap,
    rec: &ScheduleRecommendation,
    block_interval_ms: Option<u32>,
) -> Result<()> {
    verify_graph_structure(graph)?;
    let computed_digest = graph
        .compute_digest()
        .context("recomputing topology_digest from snapshot graph")?;
    ensure!(
        computed_digest == graph.topology_digest,
        "topology graph digest mismatch: claimed {}, computed {computed_digest}",
        graph.topology_digest
    );
    ensure!(
        graph.topology_digest == rec.topology_digest,
        "schedule_advisor.topology_digest ({}) does not match graph.topology_digest ({})",
        rec.topology_digest,
        graph.topology_digest
    );
    ensure!(
        graph.epoch_id == rec.epoch_id,
        "schedule_advisor.epoch_id ({}) does not match graph.epoch_id ({})",
        rec.epoch_id,
        graph.epoch_id
    );
    ensure!(
        graph.schedule_version == rec.schedule_version,
        "schedule_advisor.schedule_version ({}) does not match graph.schedule_version ({})",
        rec.schedule_version,
        graph.schedule_version
    );
    ensure!(
        graph.coverage_bps == rec.coverage_bps,
        "schedule_advisor.coverage_bps ({}) does not match graph.coverage_bps ({})",
        rec.coverage_bps,
        graph.coverage_bps
    );
    ensure!(
        graph.fresh_coverage_bps == rec.fresh_coverage_bps,
        "schedule_advisor.fresh_coverage_bps ({}) does not match graph.fresh_coverage_bps ({})",
        rec.fresh_coverage_bps,
        graph.fresh_coverage_bps
    );

    let graph_names: Vec<Name> = graph.nodes.iter().map(|n| n.producer).collect();
    let mut sorted_current = rec.current_ring.clone();
    sorted_current.sort_unstable();
    ensure!(
        sorted_current == graph_names,
        "schedule_advisor.current_ring producer set does not match graph.nodes"
    );

    if matches!(
        rec.status,
        AdvisorStatus::Disabled | AdvisorStatus::StaleEpoch | AdvisorStatus::RevisedEpoch
    ) {
        ensure!(
            rec.candidate_ring.is_none()
                && rec.current.is_none()
                && rec.candidate.is_none()
                && rec.savings.is_none(),
            "schedule_advisor with status '{}' must not include candidate_ring, tour metrics, or savings",
            rec.status
        );
        return Ok(());
    }

    let needs_solver = (4..=42).contains(&rec.current_ring.len()) && graph.coverage_bps >= 7_500;
    let effective_block_ms = match block_interval_ms {
        Some(ms) => {
            ensure!(ms > 0, "block_interval_ms must be positive");
            ms
        }
        None if needs_solver => {
            bail!(
                "snapshot includes 'graph' but omits 'block_interval_ms'; pass --block-interval-ms <MS> to verify candidate_ring and tour metrics against the graph"
            );
        }
        None => 200,
    };

    let recomputed = ScheduleAdvisor::default()
        .recommend(graph, &rec.current_ring, effective_block_ms, 1)
        .context("recomputing schedule recommendation from embedded graph")?;

    ensure!(
        rec.candidate_ring == recomputed.candidate_ring,
        "schedule_advisor.candidate_ring does not match deterministic solver output for the embedded graph (claimed {:?}, recomputed {:?})",
        rec.candidate_ring,
        recomputed.candidate_ring
    );
    ensure!(
        rec.current == recomputed.current,
        "schedule_advisor.current tour metrics do not match the embedded graph"
    );
    ensure!(
        rec.candidate == recomputed.candidate,
        "schedule_advisor.candidate tour metrics do not match the embedded graph"
    );
    ensure!(
        rec.savings == recomputed.savings,
        "schedule_advisor.savings do not match recomputed before/after tour metrics"
    );

    if matches!(
        recomputed.status,
        AdvisorStatus::InsufficientEvidence
            | AdvisorStatus::UnsupportedSchedule
            | AdvisorStatus::NoAlternative
    ) {
        ensure!(
            rec.status == recomputed.status,
            "schedule_advisor.status ('{}') conflicts with embedded graph (recomputed '{}')",
            rec.status,
            recomputed.status
        );
    } else {
        ensure!(
            matches!(
                rec.status,
                AdvisorStatus::HoldNoGain
                    | AdvisorStatus::HoldHysteresis
                    | AdvisorStatus::HoldCooldown
                    | AdvisorStatus::Actionable
            ),
            "schedule_advisor.status ('{}') conflicts with evidenced candidate ring from embedded graph",
            rec.status
        );
        if matches!(
            rec.status,
            AdvisorStatus::HoldHysteresis | AdvisorStatus::HoldCooldown | AdvisorStatus::Actionable
        ) {
            ensure!(
                rec.candidate_ring.as_ref() != Some(&rec.current_ring),
                "schedule_advisor.status ('{}') cannot claim a change when candidate_ring equals current_ring",
                rec.status
            );
        }
    }

    Ok(())
}

/// Parse and validate a `/v1/monitor/topology` JSON snapshot into a deterministic report.
///
/// By default, `graph` is required and independently verified (recomputing `topology_digest`,
/// `candidate_ring`, before/after tour metrics, and `savings`). If `graph` is omitted, this
/// fails closed unless `options.allow_unverified_no_graph` is set, in which case the output
/// is explicitly marked `graph_verified = false` (`UNVERIFIED (no graph)`).
pub fn parse_topology_snapshot(
    bytes: &[u8],
    options: &ParseOptions,
) -> Result<RecommendScheduleReport> {
    ensure!(!bytes.is_empty(), "topology snapshot input is empty");
    ensure!(
        bytes.len() <= MAX_TOPOLOGY_SNAPSHOT_BYTES,
        "topology snapshot exceeds {MAX_TOPOLOGY_SNAPSHOT_BYTES} byte limit"
    );
    let env: TopologyMonitorEnvelope = serde_json::from_slice(bytes).map_err(|e| {
        anyhow!(
            "failed to parse topology snapshot JSON: {}",
            sanitize_terminal_text(&e.to_string())
        )
    })?;
    if !env.enabled {
        bail!("topology gossip is disabled on this node (enabled=false)");
    }
    let Some(rec) = env.schedule_advisor else {
        if let Some(status) = env.status {
            let safe_status = sanitize_terminal_text(&status);
            if let Some(reason) = env.reason {
                let safe_reason = sanitize_terminal_text(&reason);
                bail!(
                    "topology snapshot is not ready (status: {safe_status}, reason: {safe_reason})"
                );
            }
            bail!("topology snapshot is not ready (status: {safe_status})");
        }
        bail!("topology snapshot is missing required 'schedule_advisor' field");
    };
    if let Some(epoch) = env.epoch {
        ensure!(
            epoch == rec.epoch_id,
            "snapshot epoch ({epoch}) does not match schedule_advisor.epoch_id ({})",
            rec.epoch_id
        );
    }
    if let Some(version) = env.schedule_version {
        ensure!(
            version == rec.schedule_version,
            "snapshot schedule_version ({version}) does not match schedule_advisor.schedule_version ({})",
            rec.schedule_version
        );
    }
    let resolved_block_ms = match (env.block_interval_ms, options.cli_block_interval_ms) {
        (Some(snap_ms), Some(cli_ms)) => {
            ensure!(
                snap_ms == cli_ms,
                "--block-interval-ms ({cli_ms}) does not match snapshot block_interval_ms ({snap_ms})"
            );
            Some(snap_ms)
        }
        (Some(snap_ms), None) => {
            ensure!(snap_ms > 0, "snapshot block_interval_ms must be positive");
            Some(snap_ms)
        }
        (None, Some(cli_ms)) => {
            ensure!(cli_ms > 0, "--block-interval-ms must be positive");
            Some(cli_ms)
        }
        (None, None) => None,
    };

    let current_set = validate_ring_names(&rec.current_ring, "schedule_advisor.current_ring")?;
    if let Some(cand_ring) = &rec.candidate_ring {
        let candidate_set = validate_ring_names(cand_ring, "schedule_advisor.candidate_ring")?;
        ensure!(
            candidate_set == current_set,
            "schedule_advisor.candidate_ring producer set does not match current_ring"
        );
    }

    let (chain_id, graph_verified, graph_verification) = if let Some(graph) = &env.graph {
        verify_recommendation_against_graph(graph, &rec, resolved_block_ms)?;
        (Some(graph.chain_id), true, GRAPH_VERIFIED_LABEL.to_owned())
    } else if options.allow_unverified_no_graph {
        (None, false, GRAPH_UNVERIFIED_LABEL.to_owned())
    } else {
        bail!(
            "topology snapshot omits 'graph' and cannot be verified; pass --allow-unverified-no-graph to inspect an unverified snapshot"
        );
    };

    let current = rec
        .current
        .as_ref()
        .map(|m| summarize_tour(&rec.current_ring, m, "current"))
        .transpose()?;
    let candidate = match (&rec.candidate, &rec.candidate_ring) {
        (Some(m), Some(ring)) => Some(summarize_tour(ring, m, "candidate")?),
        (Some(_), None) => {
            bail!("schedule_advisor contains 'candidate' metrics without 'candidate_ring'")
        }
        (None, _) => None,
    };

    let changed_positions = rec
        .candidate_ring
        .as_ref()
        .map(|cand_ring| {
            rec.current_ring
                .iter()
                .zip(cand_ring.iter())
                .enumerate()
                .filter_map(|(index, (&current, &candidate))| {
                    (current != candidate).then_some(RingPositionDiff {
                        index,
                        current,
                        candidate,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let savings = match (&rec.savings, &current, &candidate) {
        (Some(s), Some(cur), Some(cand)) => {
            let expected_cost = i64::try_from(cur.total_cost)
                .context("current total_cost out of i64 range")?
                .checked_sub(
                    i64::try_from(cand.total_cost)
                        .context("candidate total_cost out of i64 range")?,
                )
                .context("total_cost saving overflow")?;
            let expected_rtt = i64::try_from(cur.total_rtt_ms)
                .context("current total_rtt_ms out of i64 range")?
                .checked_sub(
                    i64::try_from(cand.total_rtt_ms)
                        .context("candidate total_rtt_ms out of i64 range")?,
                )
                .context("total_rtt_ms saving overflow")?;
            let expected_p95 = i32::from(cur.worst_p95_ms) - i32::from(cand.worst_p95_ms);
            ensure!(
                s.total_cost == expected_cost
                    && s.total_rtt_ms == expected_rtt
                    && s.worst_p95_ms == expected_p95,
                "schedule_advisor.savings do not match current vs candidate tour metrics"
            );
            let total_cost_improvement_bps = if cur.total_cost > 0 {
                let scaled = i128::from(s.total_cost)
                    .checked_mul(10_000)
                    .context("total_cost improvement bps overflow")?
                    / i128::from(cur.total_cost);
                i64::try_from(scaled).context("total_cost improvement bps out of i64 range")?
            } else {
                0
            };
            Some(TourSavingsSummary {
                total_cost: s.total_cost,
                total_cost_improvement_bps,
                total_rtt_ms: s.total_rtt_ms,
                max_hop_rtt_p50_ms: i32::from(cur.max_hop_rtt_p50_ms)
                    - i32::from(cand.max_hop_rtt_p50_ms),
                worst_p95_ms: s.worst_p95_ms,
            })
        }
        (Some(_), _, _) => {
            bail!(
                "schedule_advisor contains 'savings' without both 'current' and 'candidate' metrics"
            )
        }
        (None, _, _) => None,
    };

    Ok(RecommendScheduleReport {
        chain_id,
        source: sanitize_terminal_text(&options.source),
        topology_digest: rec.topology_digest,
        epoch_id: rec.epoch_id,
        schedule_version: rec.schedule_version,
        status: rec.status,
        actionable: rec.status == AdvisorStatus::Actionable,
        graph_verified,
        graph_verification,
        history_note: HISTORY_PROVENANCE_NOTE.to_owned(),
        coverage_bps: rec.coverage_bps,
        fresh_coverage_bps: rec.fresh_coverage_bps,
        consecutive_epochs: rec.consecutive_epochs,
        cooldown_remaining_secs: rec.cooldown_remaining_secs,
        current_ring: rec.current_ring,
        candidate_ring: rec.candidate_ring,
        changed_positions,
        current,
        candidate,
        savings,
    })
}

fn format_bps_pct(bps: u16) -> String {
    format!("{}.{:02}% ({bps} bps)", bps / 100, bps % 100)
}

fn format_signed_bps_pct(bps: i64) -> String {
    let sign = if bps >= 0 { "+" } else { "-" };
    let abs = bps.unsigned_abs();
    format!("{sign}{}.{:02}% ({sign}{abs} bps)", abs / 100, abs % 100)
}

fn format_signed_i64_ms(v: i64) -> String {
    if v >= 0 {
        format!("+{v} ms")
    } else {
        format!("{v} ms")
    }
}

fn format_signed_i32_ms(v: i32) -> String {
    if v >= 0 {
        format!("+{v} ms")
    } else {
        format!("{v} ms")
    }
}

fn format_signed_i64(v: i64) -> String {
    if v >= 0 {
        format!("+{v}")
    } else {
        format!("{v}")
    }
}

fn format_hop_cell(hop: Option<&RingHopSummary>) -> String {
    match hop {
        Some(h) => format!("{} / {} ms", h.rtt_p50_ms, h.rtt_p95_ms),
        None => "-".to_owned(),
    }
}

/// Render a human-readable ASCII table summary for operators.
#[must_use]
pub fn format_recommend_schedule_table(report: &RecommendScheduleReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Topology Schedule Recommendation");
    if !report.source.is_empty() {
        let _ = writeln!(out, "  source:                  {}", report.source);
    }
    if let Some(chain_id) = report.chain_id {
        let _ = writeln!(out, "  chain_id:                {chain_id}");
    }
    let _ = writeln!(out, "  topology_digest:         {}", report.topology_digest);
    let _ = writeln!(out, "  epoch_id:                {}", report.epoch_id);
    let _ = writeln!(
        out,
        "  schedule_version:        {}",
        report.schedule_version
    );
    let _ = writeln!(
        out,
        "  status:                  {}  [{}]",
        report.status, report.history_note
    );
    let _ = writeln!(
        out,
        "  consecutive_epochs:      {}  [{}]",
        report.consecutive_epochs, report.history_note
    );
    let _ = writeln!(
        out,
        "  graph_verification:      {}",
        report.graph_verification
    );
    let _ = writeln!(
        out,
        "  cooldown_remaining_secs: {}",
        report.cooldown_remaining_secs
    );
    let _ = writeln!(
        out,
        "  coverage:                {} | fresh: {}",
        format_bps_pct(report.coverage_bps),
        format_bps_pct(report.fresh_coverage_bps)
    );
    let _ = writeln!(out);

    if let Some(cand_ring) = &report.candidate_ring {
        let _ = writeln!(
            out,
            "Ring Comparison ({}/{} positions changed)",
            report.changed_positions.len(),
            report.current_ring.len()
        );
        let _ = writeln!(
            out,
            "  {:>3}  {:<13}  {:<13}  {:<4}  {:<18}  {:<18}",
            "IDX", "CURRENT", "CANDIDATE", "DIFF", "CUR HOP (p50/p95)", "NEW HOP (p50/p95)"
        );
        for (i, (&cur, &cand)) in report.current_ring.iter().zip(cand_ring.iter()).enumerate() {
            let diff = if cur != cand { "*" } else { "" };
            let cur_hop = format_hop_cell(report.current.as_ref().and_then(|t| t.hops.get(i)));
            let new_hop = format_hop_cell(report.candidate.as_ref().and_then(|t| t.hops.get(i)));
            let _ = writeln!(
                out,
                "  {i:>3}  {:<13}  {:<13}  {:<4}  {:<18}  {:<18}",
                cur.to_string(),
                cand.to_string(),
                diff,
                cur_hop,
                new_hop
            );
        }
    } else {
        let _ = writeln!(out, "Current Ring (no candidate ring available)");
        let _ = writeln!(
            out,
            "  {:>3}  {:<13}  {:<18}",
            "IDX", "CURRENT", "CUR HOP (p50/p95)"
        );
        for (i, &cur) in report.current_ring.iter().enumerate() {
            let cur_hop = format_hop_cell(report.current.as_ref().and_then(|t| t.hops.get(i)));
            let _ = writeln!(out, "  {i:>3}  {:<13}  {:<18}", cur.to_string(), cur_hop);
        }
    }

    if let Some(cur) = &report.current {
        let _ = writeln!(out);
        let _ = writeln!(out, "Metrics Summary");
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}  SAVING",
            "METRIC", "CURRENT", "CANDIDATE"
        );
        let cand_total_rtt = report
            .candidate
            .as_ref()
            .map_or_else(|| "-".to_owned(), |c| format!("{} ms", c.total_rtt_ms));
        let save_total_rtt = report
            .savings
            .as_ref()
            .map_or_else(|| "-".to_owned(), |s| format_signed_i64_ms(s.total_rtt_ms));
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}  {save_total_rtt}",
            "total_rtt_ms",
            format!("{} ms", cur.total_rtt_ms),
            cand_total_rtt
        );

        let cand_max_p50 = report.candidate.as_ref().map_or_else(
            || "-".to_owned(),
            |c| format!("{} ms", c.max_hop_rtt_p50_ms),
        );
        let save_max_p50 = report.savings.as_ref().map_or_else(
            || "-".to_owned(),
            |s| format_signed_i32_ms(s.max_hop_rtt_p50_ms),
        );
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}  {save_max_p50}",
            "max_hop_rtt_p50_ms",
            format!("{} ms", cur.max_hop_rtt_p50_ms),
            cand_max_p50
        );

        let cand_worst_p95 = report
            .candidate
            .as_ref()
            .map_or_else(|| "-".to_owned(), |c| format!("{} ms", c.worst_p95_ms));
        let save_worst_p95 = report
            .savings
            .as_ref()
            .map_or_else(|| "-".to_owned(), |s| format_signed_i32_ms(s.worst_p95_ms));
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}  {save_worst_p95}",
            "max_hop_rtt_p95_ms",
            format!("{} ms", cur.worst_p95_ms),
            cand_worst_p95
        );

        let cand_cost = report
            .candidate
            .as_ref()
            .map_or_else(|| "-".to_owned(), |c| c.total_cost.to_string());
        let save_cost = report.savings.as_ref().map_or_else(
            || "-".to_owned(),
            |s| {
                format!(
                    "{} ({})",
                    format_signed_i64(s.total_cost),
                    format_signed_bps_pct(s.total_cost_improvement_bps)
                )
            },
        );
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}  {save_cost}",
            "total_cost", cur.total_cost, cand_cost
        );

        let cand_corrob = report.candidate.as_ref().map_or_else(
            || "-".to_owned(),
            |c| format!("{}/{}", c.corroborated_hops, c.total_hops),
        );
        let _ = writeln!(
            out,
            "  {:<20}  {:<12}  {:<12}",
            "corroborated_hops",
            format!("{}/{}", cur.corroborated_hops, cur.total_hops),
            cand_corrob
        );
    }

    out
}

/// Render a pretty-printed machine-readable JSON diff with trailing newline.
pub fn format_recommend_schedule_json(report: &RecommendScheduleReport) -> Result<String> {
    let mut json = serde_json::to_string_pretty(report)?;
    json.push('\n');
    Ok(json)
}

/// Execute `antelope-node topology recommend-schedule` and return the formatted output string.
pub async fn execute_recommend_schedule(args: &RecommendScheduleArgs) -> Result<String> {
    let (bytes, source) = match (&args.url, &args.input) {
        (Some(raw_url), None) => {
            let url = resolve_topology_url(raw_url)?;
            if url.scheme() == "http" {
                eprintln!(
                    "warning: fetching topology snapshot over unencrypted http:// ({}); digest checks internal self-consistency only",
                    sanitize_terminal_text(url.as_str())
                );
            }
            let bytes =
                fetch_topology_snapshot(&url, Duration::from_secs(args.timeout_secs)).await?;
            (bytes, format!("url:{}", url.as_str()))
        }
        (None, Some(path)) => {
            let bytes = read_topology_snapshot_file(path)?;
            (bytes, format!("file:{}", path.display()))
        }
        (Some(_), Some(_)) => bail!("specify either --url or --input, not both"),
        (None, None) => bail!("one of --url or --input is required"),
    };
    let options = ParseOptions {
        cli_block_interval_ms: args.block_interval_ms,
        allow_unverified_no_graph: args.allow_unverified_no_graph,
        source,
    };
    let report = parse_topology_snapshot(&bytes, &options)?;
    if args.json {
        format_recommend_schedule_json(&report)
    } else {
        Ok(format_recommend_schedule_table(&report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::graph::{AdvisorConfig, ScheduleAdvisor};
    use crate::topology::wire::{NodeSelfMetrics, PeerEdgeMetric, TopologyReportBody};
    use serde_json::json;
    use std::str::FromStr;

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn default_opts() -> ParseOptions {
        ParseOptions {
            cli_block_interval_ms: None,
            allow_unverified_no_graph: false,
            source: "file:test-snapshot.json".to_owned(),
        }
    }

    fn sample_snapshot(status_epochs: u16) -> serde_json::Value {
        let chain = Checksum256([0x42; 32]);
        let names = [
            name("bp.alpha"),
            name("bp.bravo"),
            name("bp.charlie"),
            name("bp.delta"),
            name("bp.echo"),
            name("bp.foxtrot"),
        ];
        let current = [names[0], names[3], names[1], names[4], names[2], names[5]];
        let mut advisor = ScheduleAdvisor::new(AdvisorConfig {
            hysteresis_epochs: 3,
            ..Default::default()
        });
        let mut last_map = None;
        let mut last_rec = None;
        for step in 0..status_epochs {
            let epoch = 100 + u64::from(step);
            let reports: Vec<TopologyReportBody> = names
                .iter()
                .map(|&src| TopologyReportBody {
                    version: 1,
                    chain_id_prefix: [0x42; 8],
                    reporter: src,
                    epoch_id: epoch,
                    seq: epoch + 1,
                    timestamp_ms: epoch * 120_000,
                    schedule_version: 9,
                    self_metrics: NodeSelfMetrics::default(),
                    edges: names
                        .iter()
                        .filter(|&&dst| dst != src)
                        .map(|&dst| {
                            let same = (src <= names[2]) == (dst <= names[2]);
                            let p50 = if same { 10 } else { 100 };
                            let p95 = if same { 12 } else { 110 };
                            PeerEdgeMetric {
                                peer_producer: dst,
                                rtt_p50_ms: p50,
                                rtt_p95_ms: p95,
                                jitter_ms: 1,
                                loss_bps: 0,
                                flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 8,
                                ..Default::default()
                            }
                        })
                        .collect(),
                })
                .collect();
            let map = TopologyMap::build(chain, epoch, 9, &names, &reports).unwrap();
            let rec = advisor.recommend(&map, &current, 200, 120).unwrap();
            last_map = Some(map);
            last_rec = Some(rec);
        }
        let map = last_map.unwrap();
        let rec = last_rec.unwrap();
        json!({
            "enabled": true,
            "epoch": map.epoch_id,
            "schedule_version": map.schedule_version,
            "block_interval_ms": 200,
            "graph": map,
            "schedule_advisor": rec,
            "reports": 6,
            "reports_valid": 6,
            "reports_rejected": 0,
            "queue_drops": 0,
        })
    }

    #[test]
    fn resolve_topology_url_normalizes_paths_and_rejects_non_http_schemes() {
        assert_eq!(
            resolve_topology_url("http://127.0.0.1:9090")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9090/v1/monitor/topology"
        );
        assert_eq!(
            resolve_topology_url("http://127.0.0.1:9090/")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9090/v1/monitor/topology"
        );
        assert_eq!(
            resolve_topology_url("https://monitor.bp.example/v1/monitor/topology")
                .unwrap()
                .as_str(),
            "https://monitor.bp.example/v1/monitor/topology"
        );
        assert_eq!(
            resolve_topology_url("http://127.0.0.1:9090/api/topology")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9090/api/topology"
        );
        assert_eq!(
            resolve_topology_url("https://bp.example/node1/")
                .unwrap()
                .as_str(),
            "https://bp.example/node1/v1/monitor/topology"
        );
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://127.0.0.1:9090",
            "ws://127.0.0.1:9090",
            "http://user:pass@127.0.0.1:9090",
            "http://127.0.0.1:9090/#frag",
            "not-a-url",
        ] {
            assert!(
                resolve_topology_url(bad).is_err(),
                "expected error for URL '{bad}'"
            );
        }
    }

    #[test]
    fn parse_and_render_actionable_and_hysteresis_snapshots() {
        let opts = default_opts();
        let hold_bytes = serde_json::to_vec(&sample_snapshot(1)).unwrap();
        let hold = parse_topology_snapshot(&hold_bytes, &opts).unwrap();
        assert_eq!(hold.chain_id, Some(Checksum256([0x42; 32])));
        assert_eq!(hold.source, "file:test-snapshot.json");
        assert_eq!(hold.status, AdvisorStatus::HoldHysteresis);
        assert!(!hold.actionable);
        assert!(hold.graph_verified);
        assert_eq!(hold.graph_verification, GRAPH_VERIFIED_LABEL);
        assert_eq!(hold.history_note, HISTORY_PROVENANCE_NOTE);
        assert_eq!(hold.consecutive_epochs, 1);
        assert_eq!(hold.changed_positions.len(), 4);
        assert_eq!(hold.current.as_ref().unwrap().total_rtt_ms, 600);
        assert_eq!(hold.candidate.as_ref().unwrap().total_rtt_ms, 240);
        assert_eq!(hold.savings.as_ref().unwrap().total_rtt_ms, 360);

        let table = format_recommend_schedule_table(&hold);
        assert!(table.contains(&hold.topology_digest.to_string()));
        assert!(table.contains("schedule_version:        9"));
        assert!(table.contains("status:                  hold_hysteresis"));
        assert!(table.contains(HISTORY_PROVENANCE_NOTE));
        assert!(table.contains("graph_verification:      verified"));
        assert!(table.contains("consecutive_epochs:      1"));
        assert!(table.contains("4/6 positions changed"));
        assert!(table.contains("+360 ms"));

        let actionable_bytes = serde_json::to_vec(&sample_snapshot(3)).unwrap();
        let actionable = parse_topology_snapshot(&actionable_bytes, &opts).unwrap();
        assert_eq!(actionable.status, AdvisorStatus::Actionable);
        assert!(actionable.actionable);
        assert!(actionable.graph_verified);
        assert_eq!(actionable.consecutive_epochs, 3);

        let json_str = format_recommend_schedule_json(&actionable).unwrap();
        let reparsed: RecommendScheduleReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(reparsed, actionable);
    }

    #[test]
    fn parse_rejects_tampered_candidate_ring_and_fake_savings_with_intact_graph() {
        let opts = default_opts();

        // 1. Valid graph + valid topology_digest, but forged candidate_ring (reordered valid permutation).
        let mut forged_ring = sample_snapshot(3);
        forged_ring["schedule_advisor"]["candidate_ring"] = json!([
            "bp.alpha",
            "bp.bravo",
            "bp.charlie",
            "bp.echo",
            "bp.delta",
            "bp.foxtrot"
        ]);
        let err = parse_topology_snapshot(&serde_json::to_vec(&forged_ring).unwrap(), &opts)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("candidate_ring does not match deterministic solver output"),
            "unexpected error: {err}"
        );

        // 2. Valid graph + valid topology_digest + valid candidate_ring, but inflated savings.
        let mut fake_savings = sample_snapshot(3);
        fake_savings["schedule_advisor"]["savings"]["total_rtt_ms"] = json!(500);
        let err = parse_topology_snapshot(&serde_json::to_vec(&fake_savings).unwrap(), &opts)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("savings do not match"),
            "unexpected error: {err}"
        );

        // 3. Valid graph + valid digest, but tampered candidate total_cost.
        let mut fake_cost = sample_snapshot(3);
        fake_cost["schedule_advisor"]["candidate"]["total_cost"] = json!(1);
        let err = parse_topology_snapshot(&serde_json::to_vec(&fake_cost).unwrap(), &opts)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("candidate tour metrics do not match"),
            "unexpected error: {err}"
        );

        // 4. Embedded graph without block_interval_ms fails closed unless --block-interval-ms is supplied.
        let mut no_interval = sample_snapshot(3);
        no_interval
            .as_object_mut()
            .unwrap()
            .remove("block_interval_ms");
        let no_interval_bytes = serde_json::to_vec(&no_interval).unwrap();
        let err = parse_topology_snapshot(&no_interval_bytes, &opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("block_interval_ms"), "unexpected error: {err}");
        let mut with_interval = opts;
        with_interval.cli_block_interval_ms = Some(200);
        let verified_with_flag =
            parse_topology_snapshot(&no_interval_bytes, &with_interval).unwrap();
        assert!(verified_with_flag.graph_verified);
    }

    #[test]
    fn parse_requires_graph_by_default_and_labels_explicit_unverified_override() {
        let mut snap = sample_snapshot(3);
        snap.as_object_mut().unwrap().remove("graph");
        let bytes = serde_json::to_vec(&snap).unwrap();

        // Fail closed by default when `graph` is omitted.
        let err = parse_topology_snapshot(&bytes, &default_opts())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("--allow-unverified-no-graph"),
            "unexpected error: {err}"
        );

        // Explicit opt-in succeeds and clearly labels output as UNVERIFIED (no graph).
        let mut opt_in = default_opts();
        opt_in.allow_unverified_no_graph = true;
        let report = parse_topology_snapshot(&bytes, &opt_in).unwrap();
        assert_eq!(report.chain_id, None);
        assert!(!report.graph_verified);
        assert_eq!(report.graph_verification, GRAPH_UNVERIFIED_LABEL);

        let table = format_recommend_schedule_table(&report);
        assert!(table.contains("UNVERIFIED (no graph)"));

        let json_val: serde_json::Value =
            serde_json::from_str(&format_recommend_schedule_json(&report).unwrap()).unwrap();
        assert_eq!(json_val["graph_verified"], json!(false));
        assert_eq!(
            json_val["graph_verification"],
            json!("UNVERIFIED (no graph)")
        );
        assert_eq!(json_val["chain_id"], json!(null));
        assert_eq!(json_val["source"], json!("file:test-snapshot.json"));
    }

    #[test]
    fn parse_escapes_control_characters_in_untrusted_error_strings() {
        let payload = json!({
            "enabled": true,
            "status": "unavailable\u{001b}[31m",
            "reason": "boom\r\n\u{001b}[2J"
        });
        let err = parse_topology_snapshot(&serde_json::to_vec(&payload).unwrap(), &default_opts())
            .unwrap_err()
            .to_string();
        assert!(
            !err.chars().any(char::is_control),
            "raw control char in error: {err:?}"
        );
        assert!(err.contains("\\u{1b}"));
        assert!(err.contains("\\r\\n"));
    }

    #[test]
    fn parse_rejects_disabled_not_ready_malformed_and_tampered_snapshots() {
        let opts = default_opts();
        let disabled = br#"{"enabled": false}"#;
        assert!(
            parse_topology_snapshot(disabled, &opts)
                .unwrap_err()
                .to_string()
                .contains("disabled")
        );

        let awaiting = br#"{"enabled": true, "status": "awaiting_schedule"}"#;
        assert!(
            parse_topology_snapshot(awaiting, &opts)
                .unwrap_err()
                .to_string()
                .contains("awaiting_schedule")
        );

        assert!(parse_topology_snapshot(b"", &opts).is_err());
        assert!(parse_topology_snapshot(b"{not json", &opts).is_err());
        assert!(parse_topology_snapshot(br#"{"enabled": true}"#, &opts).is_err());

        // Tampering with a single edge RTT inside `graph` must fail digest verification.
        let mut tampered = sample_snapshot(1);
        tampered["graph"]["edges"][0]["rtt_p50_ms"] = json!(999);
        let err = parse_topology_snapshot(&serde_json::to_vec(&tampered).unwrap(), &opts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("digest mismatch"), "unexpected error: {err}");

        // Truncated graph edges must fail cleanly without panicking.
        let mut truncated = sample_snapshot(1);
        truncated["graph"]["edges"].as_array_mut().unwrap().pop();
        assert!(parse_topology_snapshot(&serde_json::to_vec(&truncated).unwrap(), &opts).is_err());
    }
}
