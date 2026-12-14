//! Opt-in, off-chain telemetry for existing P2P sessions.

pub mod cli;
pub mod graph;
mod metrics;
pub mod wire;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_crypto::BlockSigner;
use antelope_primitives::{Checksum256, Name, ProducerAuthoritySchedule};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::monitor::TelemetryHub;
use crate::p2p_server::TopologyTransport;
pub use graph::AdvisorConfig;
use graph::{ScheduleAdvisor, TopologyMap};
use wire::{
    NodeSelfMetrics, PeerEdgeMetric, TopologyReportBody, TopologySignerAuth,
    WireSignedTopologyReport,
};

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportSigner {
    #[default]
    None,
    ProducerBlockKey,
}

/// Local endpoints in peer_labels are used only to attribute measurements.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TopologyConfig {
    pub enabled: bool,
    pub epoch_duration_secs: u32,
    pub gossip_ttl: u8,
    /// Opt in to per-pair Prometheus series (quadratic in schedule size).
    pub export_edge_metrics: bool,
    pub sign_with: ReportSigner,
    pub reporter: Option<Name>,
    pub schedule_optimizer: AdvisorConfig,
    pub peer_labels: BTreeMap<String, Name>,
}

impl Default for TopologyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            epoch_duration_secs: 120,
            gossip_ttl: 6,
            export_edge_metrics: false,
            sign_with: ReportSigner::None,
            reporter: None,
            schedule_optimizer: AdvisorConfig::default(),
            peer_labels: BTreeMap::new(),
        }
    }
}

impl TopologyConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (60..=300).contains(&self.epoch_duration_secs),
            "topology.epoch_duration_secs must be 60..=300"
        );
        ensure!(
            (1..=wire::MAX_TOPOLOGY_TTL).contains(&self.gossip_ttl),
            "topology.gossip_ttl must be 1..=8"
        );
        ensure!(
            self.sign_with == ReportSigner::None || self.reporter.is_some_and(|n| n.as_u64() != 0),
            "topology producer_block_key requires an explicit reporter account"
        );
        ensure!(
            self.peer_labels.len() <= 256
                && self
                    .peer_labels
                    .iter()
                    .all(|(peer, name)| !peer.trim().is_empty() && name.as_u64() != 0),
            "invalid topology.peer_labels"
        );
        ensure!(
            self.schedule_optimizer.min_improvement_bps <= 10_000
                && self.schedule_optimizer.hysteresis_epochs >= 1,
            "topology.schedule_optimizer requires min_improvement_bps <= 10000 and hysteresis_epochs >= 1"
        );
        Ok(())
    }
}

const SAMPLE_LIMIT: usize = 128;
const HISTORY_EPOCHS: u64 = 5;
const MAX_REPORT_ENTRIES: usize = 2048;
const MAX_EPOCH_UPDATES: u8 = 2;

#[derive(Default)]
struct Samples {
    rtt: VecDeque<u16>,
    lag: VecDeque<u16>,
    votes: VecDeque<u16>,
    jitter_us: u64,
    last_rtt_us: Option<u64>,
    outcomes: VecDeque<bool>,
}

fn push<T>(window: &mut VecDeque<T>, value: T) {
    push_bounded(window, value, SAMPLE_LIMIT);
}

fn push_bounded<T>(window: &mut VecDeque<T>, value: T, limit: usize) {
    if window.len() == limit {
        window.pop_front();
    }
    window.push_back(value);
}

fn quantile<T: Copy + Ord>(window: &VecDeque<T>, pct: usize) -> Option<T> {
    let mut values: Vec<_> = window.iter().copied().collect();
    values.sort_unstable();
    values
        .get((values.len() * pct).div_ceil(100).saturating_sub(1))
        .copied()
}

fn milliseconds(us: u64) -> u16 {
    (us.saturating_add(500) / 1000).min(u64::from(u16::MAX - 1)) as u16
}

// Bounded by SAMPLE_LIMIT. The schedule has at most 64 entries and any
// authority change clears the window, so one bit per producer suffices.
const _: () = assert!(wire::MAX_TOPOLOGY_EDGES <= u64::BITS as usize);

struct SeenBlock {
    id: Checksum256,
    received_us: i64,
    voters: u64,
}

#[derive(Default)]
struct Measurements {
    epoch: u64,
    edges: BTreeMap<Name, Samples>,
    recent: VecDeque<SeenBlock>,
    apply: VecDeque<u32>,
    peak_cpu_skew: Option<u16>,
    max_apply_us: Option<u32>,
}

impl Measurements {
    fn advance(&mut self, epoch: u64) {
        if self.epoch != epoch {
            *self = Self {
                epoch,
                ..Default::default()
            };
        }
    }

    fn edges(&self, reporter: Name) -> Vec<PeerEdgeMetric> {
        self.edges
            .iter()
            .filter(|(peer, _)| **peer != reporter)
            .map(|(&peer, s)| {
                let direct = if s.outcomes.is_empty() {
                    0
                } else {
                    PeerEdgeMetric::DIRECT_P2P_PEER
                };
                PeerEdgeMetric {
                    peer_producer: peer,
                    rtt_p50_ms: quantile(&s.rtt, 50).unwrap_or(u16::MAX),
                    rtt_p95_ms: quantile(&s.rtt, 95).unwrap_or(u16::MAX),
                    jitter_ms: if s.rtt.len() > 1 {
                        milliseconds(s.jitter_us)
                    } else {
                        u16::MAX
                    },
                    loss_bps: if s.outcomes.is_empty() {
                        0
                    } else {
                        (s.outcomes.iter().filter(|&&ok| !ok).count() * 10000 / s.outcomes.len())
                            as u16
                    },
                    block_prop_p50_ms: quantile(&s.lag, 50).unwrap_or(u16::MAX),
                    block_prop_p95_ms: quantile(&s.lag, 95).unwrap_or(u16::MAX),
                    vote_latency_p50_ms: quantile(&s.votes, 50).unwrap_or(u16::MAX),
                    flags_and_samples: direct
                        | (s.outcomes.len().max(s.lag.len()).max(s.votes.len()) as u16),
                }
            })
            .take(wire::MAX_TOPOLOGY_EDGES)
            .collect()
    }
}

type Relay = (Option<u64>, Arc<WireSignedTopologyReport>);
type Received = (u64, WireSignedTopologyReport);

pub(crate) struct TopologyService {
    cfg: TopologyConfig,
    chain: Checksum256,
    telemetry: Weak<TelemetryHub>,
    block_ms: u32,
    schedule: RwLock<Option<Arc<ProducerAuthoritySchedule>>>,
    samples: Mutex<Measurements>,
    ingress: mpsc::SyncSender<Received>,
    relay: broadcast::Sender<Relay>,
    published: RwLock<Arc<Value>>,
    // Retain the typed graph only for the matching schedule and closed epoch.
    peering_graph: RwLock<Option<Arc<TopologyMap>>>,
    accepted: AtomicU64,
    dropped: AtomicU64,
    rejected: AtomicU64,
}

impl std::fmt::Debug for TopologyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TopologyService")
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl TopologyService {
    pub(crate) fn start(
        cfg: TopologyConfig,
        chain: Checksum256,
        block_ms: u64,
        signer: Arc<dyn BlockSigner>,
        telemetry: Weak<TelemetryHub>,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        let (ingress, rx) = mpsc::sync_channel(128);
        let signer = (cfg.sign_with == ReportSigner::ProducerBlockKey).then_some(signer);
        let service = Arc::new(Self {
            telemetry,
            cfg,
            chain,
            block_ms: block_ms.try_into()?,
            schedule: Default::default(),
            samples: Default::default(),
            ingress,
            relay: broadcast::channel(64).0,
            peering_graph: Default::default(),
            published: RwLock::new(Arc::new(
                json!({"enabled":true,"status":"awaiting_schedule"}),
            )),
            accepted: Default::default(),
            dropped: Default::default(),
            rejected: Default::default(),
        });
        let weak = Arc::downgrade(&service);
        std::thread::Builder::new()
            .name("topology-gossip".into())
            .spawn(move || Worker::run(weak, rx, signer))?;
        Ok(service)
    }

    fn epoch_ms(&self) -> u64 {
        u64::from(self.cfg.epoch_duration_secs) * 1000
    }

    pub(crate) fn set_schedule(&self, schedule: &ProducerAuthoritySchedule) {
        if self.schedule.read().unwrap().as_deref() != Some(schedule) {
            let mut active = self.schedule.write().unwrap();
            *self.samples.lock().unwrap() = Measurements::default();
            *self.peering_graph.write().unwrap() = None;
            *active = Some(Arc::new(schedule.clone()));
        }
    }

    pub(crate) fn peering_graph(
        &self,
        active: &ProducerAuthoritySchedule,
        now_ms: u64,
    ) -> Option<Arc<TopologyMap>> {
        let current = self.schedule.read().unwrap();
        if current.as_deref()? != active {
            return None;
        }
        let map = self.peering_graph.read().unwrap().clone()?;
        (map.epoch_id == (now_ms / self.epoch_ms()).checked_sub(2)?).then_some(map)
    }

    fn active(&self, name: Name) -> bool {
        self.schedule.read().unwrap().as_ref().is_some_and(|s| {
            s.producers.len() <= wire::MAX_TOPOLOGY_EDGES
                && s.producers.iter().any(|p| p.producer_name == name)
        })
    }

    pub(crate) fn snapshot(&self) -> Value {
        let published = self.published.read().unwrap().clone();
        let mut result = published.as_ref().clone();
        result["reports_valid"] = self.accepted.load(Ordering::Relaxed).into();
        result["reports_rejected"] = self.rejected.load(Ordering::Relaxed).into();
        result["queue_drops"] = self.dropped.load(Ordering::Relaxed).into();
        result
    }

    pub(crate) fn write_metrics(&self, body: &mut String) {
        use std::fmt::Write;
        let view = self.published.read().unwrap().clone();
        metrics::write_graph(body, &view, self.cfg.export_edge_metrics);
        for (metric, value) in [
            ("epoch_id", view["epoch"].as_u64()),
            (
                "reporters_active",
                view["graph"]["covered_producers"].as_u64(),
            ),
            ("coverage_bps", view["graph"]["coverage_bps"].as_u64()),
        ] {
            if let Some(value) = value {
                let _ = writeln!(
                    body,
                    "# TYPE antelope_topology_{metric} gauge\nantelope_topology_{metric} {value}"
                );
            }
        }
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_valid_total counter\nantelope_topology_reports_valid_total {}",
            self.accepted.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_rejected_total counter\nantelope_topology_reports_rejected_total {}",
            self.rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_dropped_total counter\nantelope_topology_reports_dropped_total {}",
            self.dropped.load(Ordering::Relaxed)
        );
    }

    /// Called after worker verification and writer acceptance. Both timestamps
    /// are local wire times, independent of verification and aggregation delays.
    pub(crate) fn record_vote(&self, id: Checksum256, producer: Name, received_us: i64) {
        let schedule = self.schedule.read().unwrap();
        let Some(schedule) = schedule.as_ref() else {
            return;
        };
        if schedule.producers.len() > wire::MAX_TOPOLOGY_EDGES {
            return;
        }
        let Some(index) = schedule
            .producers
            .iter()
            .position(|p| p.producer_name == producer)
        else {
            return;
        };
        let mask = 1u64 << index;
        let mut samples = self.samples.lock().unwrap();
        samples.advance(unix_ms() / self.epoch_ms());
        let Some(block) = samples.recent.iter_mut().rev().find(|b| b.id == id) else {
            return;
        };
        if block.voters & mask != 0 || received_us < block.received_us {
            return;
        }
        block.voters |= mask;
        let lag = received_us.abs_diff(block.received_us);
        push(
            &mut samples.edges.entry(producer).or_default().votes,
            milliseconds(lag),
        );
    }

    pub(crate) fn record_apply(&self, us: u64, billed_cpu_us: Option<u64>) {
        let mut s = self.samples.lock().unwrap();
        s.advance(unix_ms() / self.epoch_ms());
        let applied = us.min(u64::from(u32::MAX - 1)) as u32;
        s.max_apply_us = Some(s.max_apply_us.unwrap_or_default().max(applied));
        push_bounded(&mut s.apply, applied, 4095);
        if let Some(billed) = billed_cpu_us {
            let ratio =
                (us.saturating_mul(100) / billed.max(1_000)).min(u64::from(u16::MAX - 1)) as u16;
            s.peak_cpu_skew = Some(s.peak_cpu_skew.unwrap_or_default().max(ratio));
        }
    }
}

impl TopologyTransport for TopologyService {
    fn subscribe(&self) -> broadcast::Receiver<Relay> {
        self.relay.subscribe()
    }
    fn try_receive(&self, ingress: u64, report: WireSignedTopologyReport) {
        if self.ingress.try_send((ingress, report)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn peer_label(&self, configured_endpoint: &str) -> Option<Name> {
        self.cfg.peer_labels.get(configured_endpoint).copied()
    }
    fn keepalive(&self, producer: Name, rtt_us: u64) {
        if !self.active(producer) {
            return;
        }
        let mut samples = self.samples.lock().unwrap();
        samples.advance(unix_ms() / self.epoch_ms());
        let s = samples.edges.entry(producer).or_default();
        if let Some(prev) = s.last_rtt_us {
            let delta = rtt_us.abs_diff(prev);
            s.jitter_us = (u128::from(s.jitter_us) * 15 + u128::from(delta)).div_euclid(16) as u64;
        }
        s.last_rtt_us = Some(rtt_us);
        push(&mut s.rtt, milliseconds(rtt_us));
        push(&mut s.outcomes, true);
    }
    fn keepalive_missed(&self, producer: Name) {
        if !self.active(producer) {
            return;
        }
        let mut samples = self.samples.lock().unwrap();
        samples.advance(unix_ms() / self.epoch_ms());
        push(
            &mut samples.edges.entry(producer).or_default().outcomes,
            false,
        );
    }
    fn block_arrived(&self, id: Checksum256, producer: Name, block_time_us: i64, received_us: i64) {
        let lag = received_us.saturating_sub(block_time_us);
        // Historical sync and future-dated blocks cannot measure live propagation.
        if !(0..=65_534_000).contains(&lag) || !self.active(producer) {
            return;
        }
        let mut s = self.samples.lock().unwrap();
        s.advance(unix_ms() / self.epoch_ms());
        if !s.recent.iter().any(|block| block.id == id) {
            push(
                &mut s.recent,
                SeenBlock {
                    id,
                    received_us,
                    voters: 0,
                },
            );
            push(
                &mut s.edges.entry(producer).or_default().lag,
                milliseconds(lag as u64),
            );
        }
    }
}

/// Give every active producer a distinct publication slot. A chain/epoch shuffle
/// rotates early slots, and spacing them evenly avoids synchronized report bursts.
/// The first sixth remains available for sampling and the last sixth for delivery.
fn emission_due(
    chain: Checksum256,
    schedule: &ProducerAuthoritySchedule,
    reporter: Name,
    now_ms: u64,
    epoch_ms: u64,
) -> bool {
    if schedule.producers.is_empty() || epoch_ms == 0 {
        return false;
    }
    let mut seed = [0u8; 48];
    seed[..32].copy_from_slice(chain.as_bytes());
    seed[40..].copy_from_slice(&(now_ms / epoch_ms).to_le_bytes());
    let mut priority = |name: Name| {
        seed[32..40].copy_from_slice(&name.as_u64().to_le_bytes());
        (antelope_crypto::sha256(&seed).0, name)
    };
    let own = priority(reporter);
    let rank = schedule
        .producers
        .iter()
        .filter(|p| priority(p.producer_name) < own)
        .count() as u64;
    let slot = epoch_ms / 6 + (epoch_ms * 2 / 3) * rank / schedule.producers.len() as u64;
    // Ticks run every five seconds. Skip missed slots after downtime.
    (slot..slot + 10_000).contains(&(now_ms % epoch_ms))
}

struct Stored {
    seq: u64,
    updates: u8,
    // Equal signed sequence numbers with different bodies are discarded for this epoch.
    body: Option<TopologyReportBody>,
}

#[derive(Default)]
struct Worker {
    schedule: Option<Arc<ProducerAuthoritySchedule>>,
    reports: BTreeMap<(u64, Name), Stored>,
    highest_seq: BTreeMap<Name, u64>,
    last_sent: Option<u64>,
    advisor: ScheduleAdvisor,
    closed_view: Option<(u64, Value)>,
}

impl Worker {
    fn run(
        service: Weak<TopologyService>,
        rx: mpsc::Receiver<Received>,
        signer: Option<Arc<dyn BlockSigner>>,
    ) {
        let mut worker = Self::default();
        let mut next_tick = Instant::now();
        loop {
            let input = match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(input) => Some(input),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let Some(svc) = service.upgrade() else { break };
            let Some(schedule) = svc.schedule.read().unwrap().clone() else {
                continue;
            };
            let now = unix_ms();
            if worker
                .schedule
                .as_ref()
                .is_none_or(|s| !Arc::ptr_eq(s, &schedule))
            {
                worker.replace_schedule(&svc, schedule.clone(), now);
                next_tick = Instant::now();
            }
            if let Some((ingress, report)) = input {
                worker.admit(&svc, &schedule, now, Some(ingress), report);
            }
            if Instant::now() >= next_tick {
                worker.tick(&svc, &schedule, signer.as_deref(), now);
                next_tick = Instant::now() + Duration::from_secs(5);
            }
        }
    }

    fn replace_schedule(
        &mut self,
        svc: &TopologyService,
        schedule: Arc<ProducerAuthoritySchedule>,
        now: u64,
    ) {
        if let Some(old) = &self.schedule {
            let closed = (now / svc.epoch_ms()).saturating_sub(2);
            self.advisor
                .invalidate_schedule(closed, svc.cfg.epoch_duration_secs);
            // Sequence numbers belong to the signer's authority across schedule
            // revisions. Reset only for reporters that left or changed authority.
            self.highest_seq.retain(|reporter, _| {
                let previous = old.producers.iter().find(|p| p.producer_name == *reporter);
                previous.is_some_and(|p| schedule.producers.contains(p))
            });
        } else {
            self.advisor = ScheduleAdvisor::new(svc.cfg.schedule_optimizer.clone());
        }
        self.schedule = Some(schedule);
        self.last_sent = None;
        self.closed_view = None;
        self.reports.clear();
    }

    fn admit(
        &mut self,
        svc: &TopologyService,
        schedule: &ProducerAuthoritySchedule,
        now: u64,
        ingress: Option<u64>,
        mut report: WireSignedTopologyReport,
    ) {
        let reporter = report.body.reporter;
        let key = (report.body.epoch_id, reporter);
        let seq = report.body.seq;
        let old = self.reports.get(&key);
        let same_seq = old.is_some_and(|r| r.seq == seq);
        if self
            .highest_seq
            .get(&reporter)
            .is_some_and(|&high| seq < high || (seq == high && !same_seq))
        {
            return;
        }
        // An already authenticated body can be discarded cheaply. A different body at
        // the same sequence must still authenticate before it can invalidate evidence.
        if same_seq
            && old.is_some_and(|r| r.body.is_none() || r.body.as_ref() == Some(&report.body))
        {
            return;
        }
        if !same_seq && old.is_some_and(|r| r.updates >= MAX_EPOCH_UPDATES) {
            svc.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if old.is_none() && self.reports.len() >= MAX_REPORT_ENTRIES {
            svc.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if schedule.producers.len() > wire::MAX_TOPOLOGY_EDGES
            || report
                .verify(&svc.chain, schedule, now, svc.epoch_ms())
                .is_err()
        {
            svc.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        svc.accepted.fetch_add(1, Ordering::Relaxed);
        self.highest_seq.insert(reporter, seq);
        if same_seq {
            // Forward the second authenticated body once so observers can exclude it.
            self.reports.get_mut(&key).unwrap().body = None;
        } else {
            let updates = old.map_or(1, |r| r.updates + 1);
            self.reports.insert(
                key,
                Stored {
                    seq,
                    updates,
                    body: Some(report.body.clone()),
                },
            );
        }
        if ingress.is_some() {
            if report.ttl <= 1 {
                return;
            }
            report.ttl -= 1;
        }
        let _ = svc.relay.send((ingress, Arc::new(report)));
    }

    fn tick(
        &mut self,
        svc: &TopologyService,
        schedule: &ProducerAuthoritySchedule,
        signer: Option<&dyn BlockSigner>,
        now: u64,
    ) {
        let epoch = now / svc.epoch_ms();
        let retained = epoch.saturating_sub(HISTORY_EPOCHS + 1)..=epoch.saturating_add(1);
        self.reports.retain(|(e, _), _| retained.contains(e));
        if schedule.producers.len() > wire::MAX_TOPOLOGY_EDGES {
            *svc.published.write().unwrap() = Arc::new(
                json!({"enabled":true,"status":"schedule_too_large","schedule_version":schedule.version}),
            );
            return;
        }
        if self.last_sent != Some(epoch)
            && let Some(signer) = signer
            && let Some(reporter) = svc.cfg.reporter
            && emission_due(svc.chain, schedule, reporter, now, svc.epoch_ms())
            && let Some(authority) = schedule
                .producers
                .iter()
                .find(|p| p.producer_name == reporter)
                .map(|p| &p.authority)
            && signer.can_satisfy(authority)
        {
            let (active_peers, head_lag_blocks) = svc
                .telemetry
                .upgrade()
                .map_or((u16::MAX, u16::MAX), |hub| hub.topology_peer_counts());
            let mut samples = svc.samples.lock().unwrap();
            samples.advance(epoch);
            let body = TopologyReportBody {
                version: 1,
                chain_id_prefix: svc.chain.0[..8].try_into().unwrap(),
                reporter,
                epoch_id: epoch,
                seq: now,
                timestamp_ms: now,
                schedule_version: schedule.version,
                self_metrics: NodeSelfMetrics {
                    active_peers,
                    head_lag_blocks,
                    peak_cpu_skew_x100: samples.peak_cpu_skew.unwrap_or(u16::MAX),
                    apply_p50_us: quantile(&samples.apply, 50).unwrap_or(u32::MAX),
                    apply_p99_us: quantile(&samples.apply, 99).unwrap_or(u32::MAX),
                    apply_max_us: samples.max_apply_us.unwrap_or(u32::MAX),
                    ..Default::default()
                },
                edges: samples.edges(reporter),
            };
            drop(samples);
            if let Ok(digest) = body.signing_digest(&svc.chain)
                && let Ok(signatures) = signer.sign_block_id(&digest, authority)
            {
                self.admit(
                    svc,
                    schedule,
                    now,
                    None,
                    WireSignedTopologyReport {
                        ttl: svc.cfg.gossip_ttl,
                        body,
                        auth: TopologySignerAuth::ProducerBlockKey { signatures },
                    },
                );
                self.last_sent = Some(epoch);
            }
        }
        // The wire accepts reports from the neighboring epochs. An epoch is
        // closed only once its one-epoch grace period has also elapsed.
        let closed = epoch.saturating_sub(2);
        if self.closed_view.as_ref().is_none_or(|(e, _)| *e != closed) {
            let names: Vec<_> = schedule.producers.iter().map(|p| p.producer_name).collect();
            let bodies = self.reports.values().filter_map(|s| s.body.as_ref());
            let view = TopologyMap::build(svc.chain, closed, schedule.version, &names, bodies)
                .and_then(|map| {
                    let recommendation = self.advisor.recommend(
                        &map,
                        &names,
                        svc.block_ms,
                        svc.cfg.epoch_duration_secs,
                    )?;
                    let view = json!({
                        "enabled": true,
                        "epoch": closed,
                        "schedule_version": schedule.version,
                        "block_interval_ms": svc.block_ms,
                        "graph": map,
                        "schedule_advisor": recommendation,
                    });
                    // Never republish evidence from a worker tick that raced a
                    // rotation, even if the new schedule reused the version.
                    let active = svc.schedule.read().unwrap();
                    if active
                        .as_ref()
                        .zip(self.schedule.as_ref())
                        .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
                    {
                        *svc.peering_graph.write().unwrap() = Some(Arc::new(map));
                    }
                    Ok(view)
                })
                .unwrap_or_else(
                    |e| json!({"enabled":true,"status":"unavailable","reason":e.to_string()}),
                );
            self.closed_view = Some((closed, view));
        }
        let mut latest = BTreeMap::new();
        for body in self.reports.values().filter_map(|s| s.body.as_ref()) {
            latest.insert(body.reporter, body);
        }
        let mut view = self.closed_view.as_ref().unwrap().1.clone();
        view["reports"] = self
            .reports
            .values()
            .filter(|s| s.body.is_some())
            .count()
            .into();
        view["latest_reports"] = json!(latest.values().collect::<Vec<_>>());
        *svc.published.write().unwrap() = Arc::new(view);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
    };

    const CHAIN: Checksum256 = Checksum256([0x31; 32]);
    const EPOCH_MS: u64 = 120_000;

    fn service() -> TopologyService {
        TopologyService {
            cfg: TopologyConfig::default(),
            chain: CHAIN,
            telemetry: Weak::new(),
            block_ms: 200,
            schedule: Default::default(),
            samples: Default::default(),
            ingress: mpsc::sync_channel(1).0,
            relay: broadcast::channel(8).0,
            peering_graph: Default::default(),
            published: RwLock::new(Arc::new(json!({}))),
            accepted: Default::default(),
            dropped: Default::default(),
            rejected: Default::default(),
        }
    }

    fn authority(key: &PrivateKey) -> ProducerAuthoritySchedule {
        ProducerAuthoritySchedule {
            version: 9,
            producers: vec![ProducerAuthority {
                producer_name: Name(1),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        }
    }

    fn signed(key: &PrivateKey, epoch: u64, seq: u64, peers: u16) -> WireSignedTopologyReport {
        let body = TopologyReportBody {
            version: 1,
            chain_id_prefix: [0x31; 8],
            reporter: Name(1),
            epoch_id: epoch,
            seq,
            timestamp_ms: epoch * EPOCH_MS,
            schedule_version: 9,
            self_metrics: NodeSelfMetrics {
                active_peers: peers,
                ..Default::default()
            },
            edges: vec![],
        };
        let sig = key
            .sign_digest(&body.signing_digest(&CHAIN).unwrap())
            .unwrap();
        WireSignedTopologyReport {
            ttl: 4,
            body,
            auth: TopologySignerAuth::ProducerBlockKey {
                signatures: vec![sig],
            },
        }
    }

    #[test]
    fn admission_verifies_before_replacement_and_relays_conflicts_once() {
        let svc = service();
        let mut rx = svc.subscribe();
        let key = PrivateKey::from_k1_bytes([0x11; 32]).unwrap();
        let rotated = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        let now = 8 * EPOCH_MS;
        let original = signed(&key, 8, 3, 10);
        worker.admit(&svc, &schedule, now, Some(17), original.clone());
        let (source, forwarded) = rx.try_recv().unwrap();
        assert_eq!(source, Some(17));
        assert_eq!(forwarded.ttl, 3);
        assert_eq!(forwarded.body, original.body);
        worker.admit(&svc, &schedule, now, Some(18), original.clone());
        worker.admit(&svc, &schedule, now, Some(18), signed(&rotated, 8, 3, 11));
        assert!(rx.try_recv().is_err());
        assert_eq!(
            worker.reports[&(8, Name(1))].body.as_ref(),
            Some(&original.body)
        );
        let conflicting = signed(&key, 8, 3, 11);
        worker.admit(&svc, &schedule, now, Some(18), conflicting.clone());
        assert_eq!(rx.try_recv().unwrap().0, Some(18));
        worker.admit(&svc, &schedule, now, Some(19), conflicting);
        assert!(rx.try_recv().is_err());
        assert!(worker.reports[&(8, Name(1))].body.is_none());
        let mut correction = signed(&key, 8, 4, 12);
        correction.ttl = 1;
        worker.admit(&svc, &schedule, now, Some(17), correction.clone());
        assert!(rx.try_recv().is_err());
        assert_eq!(
            worker.reports[&(8, Name(1))].body.as_ref(),
            Some(&correction.body)
        );
        worker.admit(
            &svc,
            &authority(&rotated),
            now,
            None,
            signed(&key, 8, 5, 13),
        );
        worker.admit(&svc, &schedule, now, Some(17), signed(&key, 4, 6, 1));
        assert_eq!(svc.rejected.load(Ordering::Relaxed), 3);
        assert_eq!(worker.reports.len(), 1);
    }

    #[test]
    fn unrelated_authority_rotation_preserves_reporter_sequence_floor() {
        let svc = service();
        let k1 = PrivateKey::from_k1_bytes([0x11; 32]).unwrap();
        let k2 = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let mut first = authority(&k1);
        let mut second = authority(&k2).producers.remove(0);
        second.producer_name = Name(2);
        first.producers.push(second);
        let mut worker = Worker::default();
        let now = 8 * EPOCH_MS;
        worker.replace_schedule(&svc, Arc::new(first.clone()), now);
        let prior = signed(&k1, 8, 15, 1);
        worker.admit(&svc, &first, now, None, prior.clone());
        let mut other = signed(&k2, 8, 101, 1);
        other.body.reporter = Name(2);
        other.auth = TopologySignerAuth::ProducerBlockKey {
            signatures: vec![
                k2.sign_digest(&other.body.signing_digest(&CHAIN).unwrap())
                    .unwrap(),
            ],
        };
        worker.admit(&svc, &first, now, None, other);
        assert_eq!(worker.highest_seq.len(), 2);

        let mut updated = first;
        updated.producers[1].authority = updated.producers[0].authority.clone();
        worker.replace_schedule(&svc, Arc::new(updated.clone()), now);
        assert!(worker.reports.is_empty());
        assert_eq!(worker.highest_seq, BTreeMap::from([(Name(1), 15)]));
        worker.admit(&svc, &updated, now, None, prior);
        assert!(worker.reports.is_empty());
        worker.admit(&svc, &updated, now, None, signed(&k1, 8, 16, 2));
        assert_eq!(worker.highest_seq[&Name(1)], 16);
        updated.producers.remove(0);
        worker.replace_schedule(&svc, Arc::new(updated), now);
        assert!(worker.highest_seq.is_empty());
    }

    #[test]
    fn signed_sequences_advance_across_epochs_and_allow_two_updates_per_epoch() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        let mut rx = svc.subscribe();
        for (epoch, seq) in [(8, 10), (8, 11), (8, 12), (9, 9), (9, 11), (9, 13)] {
            worker.admit(
                &svc,
                &schedule,
                epoch * EPOCH_MS,
                Some(7),
                signed(&key, epoch, seq, 1),
            );
        }
        let mut forwarded = Vec::new();
        while let Ok((_, report)) = rx.try_recv() {
            forwarded.push(report.body.seq);
        }
        assert_eq!(forwarded, [10, 11, 13]);
        assert_eq!(worker.highest_seq[&Name(1)], 13);
        assert_eq!(worker.reports[&(8, Name(1))].updates, 2);
        worker.tick(&svc, &schedule, None, 6 * EPOCH_MS);
        assert!(worker.reports.is_empty());
        worker.admit(&svc, &schedule, 6 * EPOCH_MS, None, signed(&key, 6, 12, 1));
        assert!(worker.reports.is_empty());
    }

    #[test]
    fn admission_has_an_absolute_report_table_limit_before_the_next_tick() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        // Simulate retained entries around clock changes without a maintenance tick.
        for epoch in 0..MAX_REPORT_ENTRIES as u64 {
            worker.reports.insert(
                (epoch, Name(2)),
                Stored {
                    seq: epoch,
                    updates: 1,
                    body: None,
                },
            );
        }
        worker.admit(&svc, &schedule, EPOCH_MS, None, signed(&key, 1, 1, 1));
        assert_eq!(worker.reports.len(), MAX_REPORT_ENTRIES);
        assert!(worker.highest_seq.is_empty());
        assert_eq!(svc.dropped.load(Ordering::Relaxed), 1);
        worker.tick(&svc, &schedule, None, EPOCH_MS);
        worker.admit(&svc, &schedule, EPOCH_MS, None, signed(&key, 1, 1, 1));
        assert_eq!(worker.highest_seq[&Name(1)], 1);
    }

    #[test]
    fn publication_slots_rotate_by_epoch_and_spread_a_42_producer_mesh() {
        let key = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let p = authority(&key).producers.remove(0);
        let mut schedule = ProducerAuthoritySchedule {
            version: 9,
            producers: (1..=42)
                .map(|i| ProducerAuthority {
                    producer_name: Name(i),
                    authority: p.authority.clone(),
                })
                .collect(),
        };
        let slots = |schedule: &ProducerAuthoritySchedule, epoch: u64| {
            let mut sent = BTreeMap::new();
            let mut bursts = vec![];
            for ms in (0..60_000).step_by(5000) {
                let mut sent_this_tick = 0;
                for p in &schedule.producers {
                    if !sent.contains_key(&p.producer_name)
                        && emission_due(
                            CHAIN,
                            schedule,
                            p.producer_name,
                            epoch * 60_000 + ms,
                            60_000,
                        )
                    {
                        sent.insert(p.producer_name, ms);
                        sent_this_tick += 1;
                    }
                }
                bursts.push(sent_this_tick);
            }
            assert_eq!(sent.len(), schedule.producers.len());
            assert!(bursts.into_iter().max().unwrap() <= 6);
            sent
        };
        let first = slots(&schedule, 10);
        schedule.producers.reverse();
        assert_eq!(first, slots(&schedule, 10));
        assert_ne!(first, slots(&schedule, 11));
    }

    #[test]
    fn closed_graph_waits_for_entire_grace_epoch_and_latest_reports_update_sooner() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        worker.tick(&svc, &schedule, None, 10 * EPOCH_MS);
        let before = svc.snapshot();
        assert_eq!(before["epoch"], 8);
        // Report nine arrives during its grace epoch. It is visible immediately
        // after publication and will enter the next immutable graph.
        worker.admit(&svc, &schedule, 10 * EPOCH_MS, None, signed(&key, 9, 1, 8));
        worker.tick(&svc, &schedule, None, 10 * EPOCH_MS);
        let current = svc.snapshot();
        assert_eq!(current["graph"], before["graph"]);
        assert_eq!(current["latest_reports"][0]["epoch_id"], 9);
        worker.tick(&svc, &schedule, None, 11 * EPOCH_MS);
        let closed = svc.snapshot();
        assert_eq!(closed["epoch"], 9);
        assert_eq!(closed["graph"]["nodes"][0]["last_report_epoch"], 9);
    }

    #[test]
    fn metrics_distinguish_lost_keepalives_and_skip_historical_and_duplicate_blocks() {
        let mut svc = service();
        let endpoint = "peer.internal.example:9899";
        svc.cfg.peer_labels.insert(endpoint.into(), Name(1));
        let key = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
        svc.set_schedule(&authority(&key));
        assert_eq!(svc.peer_label(endpoint), Some(Name(1)));
        assert_eq!(svc.peer_label("other.example:9899"), None);
        svc.keepalive(Name(1), 9_000);
        svc.keepalive(Name(1), 13_000);
        svc.keepalive_missed(Name(1));
        svc.block_arrived(CHAIN, Name(1), 5_000_000, 5_025_000);
        svc.block_arrived(CHAIN, Name(1), 5_000_000, 5_926_000);
        svc.block_arrived(Checksum256([2; 32]), Name(1), 5_000_000, 90_000_000);
        svc.record_apply(200_000, Some(1340));
        svc.record_apply(50, None);
        let s = svc.samples.lock().unwrap();
        let edges = s.edges(Name(2));
        assert_eq!(edges.len(), 1);
        let e = &edges[0];
        assert_eq!((e.rtt_p50_ms, e.rtt_p95_ms, e.loss_bps), (9, 13, 3333));
        assert_eq!((e.block_prop_p50_ms, e.block_prop_p95_ms), (25, 25));
        assert_eq!(s.peak_cpu_skew, Some(14925));
        assert_eq!(quantile(&s.apply, 99), Some(200_000));
        assert!(!serde_json::to_string(&edges).unwrap().contains(endpoint));
    }

    #[test]
    fn vote_latency_uses_first_live_block_and_unique_active_voters() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
        let mut schedule = authority(&key);
        let mut second = schedule.producers[0].clone();
        second.producer_name = Name(2);
        schedule.producers.push(second);
        svc.set_schedule(&schedule);
        svc.record_vote(CHAIN, Name(2), 1_050_000); // unknown block
        svc.block_arrived(CHAIN, Name(1), 1_000_000, 1_020_000);
        svc.block_arrived(CHAIN, Name(1), 1_000_000, 1_035_000);
        svc.record_vote(CHAIN, Name(3), 1_040_000); // outside schedule
        svc.record_vote(CHAIN, Name(2), 1_010_000); // before the block
        assert!(svc.samples.lock().unwrap().edges(Name(1)).is_empty());
        svc.record_vote(CHAIN, Name(2), 1_060_000);
        svc.record_vote(CHAIN, Name(2), 1_080_000); // replay
        svc.record_vote(CHAIN, Name(1), 1_070_000); // independent voter
        let id = Checksum256([9; 32]);
        svc.block_arrived(id, Name(1), 1_100_000, 1_110_000);
        svc.record_vote(id, Name(2), 1_120_000);
        let next = Checksum256([10; 32]);
        svc.block_arrived(next, Name(1), 1_200_000, 1_210_000);
        svc.record_vote(next, Name(2), i64::MAX);
        let samples = svc.samples.lock().unwrap();
        assert_eq!(samples.edges[&Name(2)].votes, [40, 10, u16::MAX - 1]);
        assert_eq!(samples.edges[&Name(1)].votes, [50]);
        let edges = samples.edges(Name(1));
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].vote_latency_p50_ms, 40);
        assert_eq!(edges[0].sample_count(), 3);
        assert_eq!(edges[0].rtt_p50_ms, u16::MAX);
        assert!(!edges[0].is_direct());
    }

    #[test]
    fn vote_latency_drops_evicted_blocks_and_resets_with_authority() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
        svc.set_schedule(&authority(&key));
        for n in 0..=SAMPLE_LIMIT {
            svc.block_arrived(Checksum256([n as u8; 32]), Name(1), 1_000, 2_000);
        }
        svc.record_vote(Checksum256::ZERO, Name(1), 5_000);
        assert_eq!(
            svc.samples.lock().unwrap().edges(Name(2))[0].vote_latency_p50_ms,
            u16::MAX
        );
        svc.set_schedule(&authority(&PrivateKey::from_k1_bytes([0x44; 32]).unwrap()));
        svc.record_vote(Checksum256([1; 32]), Name(1), 5_000);
        assert!(svc.samples.lock().unwrap().edges.is_empty());
    }

    #[test]
    fn same_version_authority_rotation_starts_a_new_measurement_window() {
        let svc = service();
        let first = authority(&PrivateKey::from_k1_bytes([0x11; 32]).unwrap());
        let rotated = authority(&PrivateKey::from_k1_bytes([0x22; 32]).unwrap());
        svc.set_schedule(&first);
        let before = svc.schedule.read().unwrap().clone().unwrap();
        svc.keepalive(Name(1), 15_000);
        svc.set_schedule(&first);
        assert!(Arc::ptr_eq(
            &before,
            svc.schedule.read().unwrap().as_ref().unwrap()
        ));
        assert!(!svc.samples.lock().unwrap().edges.is_empty());
        svc.set_schedule(&rotated);
        assert!(!Arc::ptr_eq(
            &before,
            svc.schedule.read().unwrap().as_ref().unwrap()
        ));
        assert!(svc.samples.lock().unwrap().edges.is_empty());
    }

    #[test]
    fn peering_graph_rejects_stale_epochs_and_same_version_schedule_races() {
        let svc = service();
        let schedule = authority(&PrivateKey::from_k1_bytes([0x33; 32]).unwrap());
        svc.set_schedule(&schedule);
        let now = EPOCH_MS * 20;
        let mut worker = Worker::default();
        worker.replace_schedule(&svc, svc.schedule.read().unwrap().clone().unwrap(), now);
        worker.tick(&svc, &schedule, None, now);
        assert_eq!(svc.peering_graph(&schedule, now).unwrap().epoch_id, 18);
        assert!(svc.peering_graph(&schedule, now + EPOCH_MS).is_none());
        let rotated = authority(&PrivateKey::from_k1_bytes([0x44; 32]).unwrap());
        assert!(svc.peering_graph(&rotated, now).is_none());
        svc.set_schedule(&rotated);
        worker.tick(&svc, &schedule, None, now + EPOCH_MS);
        assert!(svc.peering_graph(&rotated, now + EPOCH_MS).is_none());
        assert!(svc.peering_graph(&schedule, now + EPOCH_MS).is_none());
    }

    #[test]
    fn config_defaults_to_disabled_observer_and_validates_explicit_signing_and_advice() {
        let mut cfg = TopologyConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.sign_with, ReportSigner::None);
        cfg.validate().unwrap();
        cfg.sign_with = ReportSigner::ProducerBlockKey;
        assert!(cfg.validate().is_err());
        cfg.reporter = Some(Name(1));
        cfg.validate().unwrap();
        cfg.schedule_optimizer.hysteresis_epochs = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn two_independent_workers_converge_to_identical_digest_and_ring_regardless_of_order() {
        use antelope_primitives::{FcDecode, WirePublicKey};
        use std::path::Path;
        use std::str::FromStr;

        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("topology-ring-determinism.json");
        let fixture: Value =
            serde_json::from_str(&std::fs::read_to_string(&fixture_path).unwrap()).unwrap();

        let chain = Checksum256::from_str(fixture["chain_id"].as_str().unwrap()).unwrap();
        let epoch_duration_secs = fixture["epoch_duration_secs"].as_u64().unwrap() as u32;
        let epoch_ms = u64::from(epoch_duration_secs) * 1_000;
        let block_ms = fixture["block_interval_ms"].as_u64().unwrap() as u32;
        let cutoff_epoch = fixture["cutoff_epoch"].as_u64().unwrap();
        let schedule_version = fixture["schedule_version"].as_u64().unwrap() as u32;

        let schedule = ProducerAuthoritySchedule {
            version: schedule_version,
            producers: fixture["active_schedule"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    let producer_name =
                        Name::from_str(entry["producer"].as_str().unwrap()).unwrap();
                    let key_bytes = hex::decode(entry["public_key_fc_hex"].as_str().unwrap())
                        .expect("valid pubkey hex");
                    let key = WirePublicKey::from_fc_bytes(&key_bytes).expect("decode key");
                    ProducerAuthority {
                        producer_name,
                        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                            threshold: 1,
                            keys: vec![KeyWeight { key, weight: 1 }],
                        }),
                    }
                })
                .collect(),
        };

        let all_reports: Vec<(u64, WireSignedTopologyReport)> = fixture["signed_reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let verify_now_ms = entry["verify_now_ms"].as_u64().unwrap();
                let wire_bytes = hex::decode(entry["wire_fc_hex"].as_str().unwrap()).unwrap();
                let report = WireSignedTopologyReport::from_fc_bytes(&wire_bytes).unwrap();
                (verify_now_ms, report)
            })
            .collect();

        let expired_reports: Vec<_> = all_reports
            .iter()
            .filter(|(_, r)| r.body.epoch_id == 95)
            .cloned()
            .collect();
        let fresh_reports: Vec<_> = all_reports
            .iter()
            .filter(|(_, r)| r.body.epoch_id == cutoff_epoch)
            .cloned()
            .collect();
        assert_eq!(expired_reports.len(), 2);
        assert_eq!(fresh_reports.len(), 6);

        let bp_alpha = Name::from_str("bp.alpha").unwrap();
        let bp_echo = Name::from_str("bp.echo").unwrap();

        let run_worker = |reverse_order: bool| -> Value {
            let svc = TopologyService {
                cfg: TopologyConfig {
                    epoch_duration_secs,
                    ..TopologyConfig::default()
                },
                chain,
                telemetry: Weak::new(),
                block_ms,
                schedule: Default::default(),
                samples: Default::default(),
                ingress: mpsc::sync_channel(1).0,
                relay: broadcast::channel(16).0,
                peering_graph: Default::default(),
                published: RwLock::new(Arc::new(json!({}))),
                accepted: Default::default(),
                dropped: Default::default(),
                rejected: Default::default(),
            };
            let mut worker = Worker::default();
            worker.replace_schedule(&svc, Arc::new(schedule.clone()), 95 * epoch_ms);

            // 1. Admit epoch-95 shortcut reports and prove they genuinely enter and affect
            //    the closed graph while fresh (closed epoch 95 at tick 97).
            let mut exp = expired_reports.clone();
            if reverse_order {
                exp.reverse();
            }
            for (i, (now_ms, rep)) in exp.into_iter().enumerate() {
                worker.admit(&svc, &schedule, now_ms, Some(i as u64 + 1), rep);
            }
            assert_eq!(svc.accepted.load(Ordering::Relaxed), 2);
            assert!(worker.reports.contains_key(&(95, bp_alpha)));
            assert!(worker.reports.contains_key(&(95, bp_echo)));

            worker.tick(&svc, &schedule, None, 97 * epoch_ms);
            let snap_95 = svc.snapshot();
            assert_eq!(snap_95["epoch"], 95);
            let shortcut_at_95 = snap_95["graph"]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["a"] == "bp.alpha" && e["b"] == "bp.echo")
                .unwrap();
            assert_eq!(shortcut_at_95["status"], "corroborated");
            assert_eq!(shortcut_at_95["rtt_p50_ms"], 5);
            assert_eq!(shortcut_at_95["last_observed_epoch"], 95);

            // 2. Admit epoch-100 reports and close epoch 100 (at tick 102); epoch-95 reports
            //    must now expire out of the rolling 5-epoch window (96..=100).
            let mut fresh = fresh_reports.clone();
            if reverse_order {
                fresh.reverse();
            }
            for (i, (now_ms, rep)) in fresh.into_iter().enumerate() {
                worker.admit(&svc, &schedule, now_ms, Some(i as u64 + 10), rep);
            }
            assert_eq!(svc.accepted.load(Ordering::Relaxed), 8);

            worker.tick(&svc, &schedule, None, (cutoff_epoch + 2) * epoch_ms);
            assert!(!worker.reports.contains_key(&(95, bp_alpha)));
            assert!(!worker.reports.contains_key(&(95, bp_echo)));
            svc.snapshot()
        };

        let snap_fwd = run_worker(false);
        let snap_rev = run_worker(true);

        assert_eq!(snap_fwd["epoch"], cutoff_epoch);
        assert_eq!(
            snap_fwd["graph"]["topology_digest"],
            fixture["expected"]["topology_digest"]
        );
        assert_eq!(
            snap_fwd["graph"]["topology_digest"],
            snap_rev["graph"]["topology_digest"]
        );
        assert_eq!(snap_fwd["graph"]["edges"], snap_rev["graph"]["edges"]);
        assert_eq!(
            snap_fwd["schedule_advisor"]["candidate_ring"],
            snap_rev["schedule_advisor"]["candidate_ring"]
        );
        assert_eq!(
            snap_fwd["schedule_advisor"]["candidate_ring"],
            fixture["expected"]["candidate_ring"]
        );
        let expired_edge = snap_fwd["graph"]["edges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["a"] == "bp.alpha" && e["b"] == "bp.echo")
            .unwrap();
        assert_eq!(expired_edge["status"], "imputed");
        assert_eq!(expired_edge["rtt_p50_ms"], 110);
        assert!(expired_edge["last_observed_epoch"].is_null());

        // Live TopologyService snapshot must pass full offline CLI graph verification.
        let parsed = cli::parse_topology_snapshot(
            &serde_json::to_vec(&snap_fwd).unwrap(),
            &cli::ParseOptions {
                source: "url:http://127.0.0.1:9090/v1/monitor/topology".to_owned(),
                ..Default::default()
            },
        )
        .expect("verify live worker snapshot");
        assert!(parsed.graph_verified);
        assert_eq!(parsed.chain_id, Some(chain));
    }
}
