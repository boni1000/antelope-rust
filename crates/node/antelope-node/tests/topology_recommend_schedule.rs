//! Phase 3 Topology Gossip tests:
//! 1. Shared cross-node determinism test vector (`tests/fixtures/topology-ring-determinism.json`)
//!    proving bit-identical `topology_digest`, canonical edges, equal-cost `Name(u64)`
//!    tie-breaking, and deterministic 5-epoch link expiry across ingestion orders.
//! 2. End-to-end CLI tests for `antelope-node topology recommend-schedule` in `--input`
//!    (offline JSON snapshot) and `--url` (live HTTP monitor) modes, covering both
//!    human-readable table output, `--json` machine-readable diff, and error paths.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;

use antelope_crypto::{PrivateKey, ed25519_public_key_from_seed, format_public_key, sign_ed_wire};
use antelope_node::topology::cli::{MAX_TOPOLOGY_SNAPSHOT_BYTES, RecommendScheduleReport};
use antelope_node::topology::graph::{
    AdvisorConfig, AdvisorStatus, CanonicalEdge, Evidence, ScheduleAdvisor, TopologyMap,
};
use antelope_node::topology::wire::{
    NodeSelfMetrics, PeerEdgeMetric, TopologyReportBody, TopologySignerAuth,
    WireSignedTopologyReport,
};
use antelope_primitives::{
    BlockSigningAuthority, BlockSigningAuthorityV0, Checksum256, FcDecode, FcEncode, KeyWeight,
    Name, ProducerAuthority, ProducerAuthoritySchedule, WirePublicKey, WireSignature,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureProducerEntry {
    producer: Name,
    public_key: String,
    public_key_fc_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureSignedReport {
    label: String,
    verify_now_ms: u64,
    wire_fc_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureExpiredEdgeExpectation {
    a: Name,
    b: Name,
    status: Evidence,
    rtt_p50_ms: u16,
    last_observed_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureExpectations {
    topology_digest: Checksum256,
    candidate_ring: Vec<Name>,
    tied_optimal_rings: Vec<Vec<Name>>,
    expired_edge: FixtureExpiredEdgeExpectation,
    current_total_rtt_ms: u64,
    candidate_total_rtt_ms: u64,
    current_worst_p95_ms: u16,
    candidate_worst_p95_ms: u16,
    current_total_cost: u64,
    candidate_total_cost: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeterminismFixture {
    schema_version: u32,
    description: String,
    chain_id: Checksum256,
    epoch_duration_secs: u32,
    block_interval_ms: u32,
    cutoff_epoch: u64,
    schedule_version: u32,
    active_schedule: Vec<FixtureProducerEntry>,
    signed_reports: Vec<FixtureSignedReport>,
    expected: FixtureExpectations,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("topology-ring-determinism.json")
}

fn name(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn pair(a: Name, b: Name) -> (Name, Name) {
    if a < b { (a, b) } else { (b, a) }
}

fn handoff_cost(e: &CanonicalEdge, block_interval_ms: u32) -> u64 {
    let excess = u64::from(e.rtt_p95_ms).saturating_sub(u64::from(block_interval_ms) / 2);
    u64::from(e.rtt_p50_ms)
        + u64::from(e.rtt_p95_ms.saturating_sub(e.rtt_p50_ms)) / 2
        + 2 * u64::from(e.loss_bps.unwrap_or(0))
        + excess * excess / 10
}

fn ring_metrics(ring: &[Name], map: &TopologyMap, block_interval_ms: u32) -> (u64, u64) {
    let edges: BTreeMap<(Name, Name), &CanonicalEdge> =
        map.edges.iter().map(|e| ((e.a, e.b), e)).collect();
    let mut total_cost = 0u64;
    let mut total_rtt = 0u64;
    for i in 0..ring.len() {
        let e = edges[&pair(ring[i], ring[(i + 1) % ring.len()])];
        assert_eq!(e.status, Evidence::Corroborated);
        total_cost += handoff_cost(e, block_interval_ms);
        total_rtt += u64::from(e.rtt_p50_ms);
    }
    (total_cost, total_rtt)
}

fn format_fixture_public_key(key: &WirePublicKey) -> String {
    match key {
        WirePublicKey::Ed(raw) => {
            format!("PUB_ED_{}", antelope_crypto::alcor_strings::ed_body(raw))
        }
        other => format_public_key(other).expect("format pubkey"),
    }
}

fn decode_fixture_schedule(fixture: &DeterminismFixture) -> ProducerAuthoritySchedule {
    ProducerAuthoritySchedule {
        version: fixture.schedule_version,
        producers: fixture
            .active_schedule
            .iter()
            .map(|entry| {
                let key_bytes = hex::decode(&entry.public_key_fc_hex).expect("valid pubkey hex");
                let key = WirePublicKey::from_fc_bytes(&key_bytes).expect("decode WirePublicKey");
                assert_eq!(format_fixture_public_key(&key), entry.public_key);
                ProducerAuthority {
                    producer_name: entry.producer,
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![KeyWeight { key, weight: 1 }],
                    }),
                }
            })
            .collect(),
    }
}

fn load_and_verify_fixture() -> (
    DeterminismFixture,
    ProducerAuthoritySchedule,
    Vec<WireSignedTopologyReport>,
) {
    let raw = std::fs::read_to_string(fixture_path()).expect("read determinism fixture");
    let fixture: DeterminismFixture =
        serde_json::from_str(&raw).expect("parse determinism fixture JSON");
    assert_eq!(fixture.schema_version, 1);

    let schedule = decode_fixture_schedule(&fixture);
    let epoch_ms = u64::from(fixture.epoch_duration_secs) * 1_000;

    let reports: Vec<WireSignedTopologyReport> = fixture
        .signed_reports
        .iter()
        .map(|entry| {
            let bytes = hex::decode(&entry.wire_fc_hex).expect("valid wire hex");
            let report = WireSignedTopologyReport::from_fc_bytes(&bytes)
                .unwrap_or_else(|e| panic!("decode report '{}': {e}", entry.label));
            assert_eq!(
                hex::encode(report.to_fc_bytes().expect("re-encode report")),
                entry.wire_fc_hex,
                "canonical wire round-trip mismatch on '{}'",
                entry.label
            );
            report
                .verify(&fixture.chain_id, &schedule, entry.verify_now_ms, epoch_ms)
                .unwrap_or_else(|e| panic!("verify report '{}': {e}", entry.label));
            report
        })
        .collect();

    (fixture, schedule, reports)
}

#[test]
#[ignore = "utility to regenerate tests/fixtures/topology-ring-determinism.json deterministically"]
fn generate_determinism_fixture() {
    enum Signer {
        K1(PrivateKey),
        R1(PrivateKey),
        Ed([u8; 32]),
    }

    impl Signer {
        fn public_key(&self) -> WirePublicKey {
            match self {
                Self::K1(k) | Self::R1(k) => k.public_key(),
                Self::Ed(seed) => WirePublicKey::Ed(ed25519_public_key_from_seed(seed)),
            }
        }
        fn sign(&self, digest: &Checksum256) -> WireSignature {
            match self {
                Self::K1(k) | Self::R1(k) => k.sign_digest(digest).unwrap(),
                Self::Ed(seed) => WireSignature::Ed(sign_ed_wire(seed, digest)),
            }
        }
    }

    let chain_id = Checksum256([0x42; 32]);
    let epoch_duration_secs = 120u32;
    let epoch_ms = u64::from(epoch_duration_secs) * 1_000;
    let block_interval_ms = 200u32;
    let cutoff_epoch = 100u64;
    let schedule_version = 9u32;

    let sorted_names = [
        name("bp.alpha"),
        name("bp.bravo"),
        name("bp.charlie"),
        name("bp.delta"),
        name("bp.echo"),
        name("bp.foxtrot"),
    ];
    for w in sorted_names.windows(2) {
        assert!(w[0] < w[1], "producer names must be strictly ascending");
    }

    let active_order = [
        sorted_names[0],
        sorted_names[3],
        sorted_names[1],
        sorted_names[4],
        sorted_names[2],
        sorted_names[5],
    ];

    // Mix K1, R1, and Ed25519 keys across the 6 active producers.
    let signers: BTreeMap<Name, Signer> = BTreeMap::from([
        (
            sorted_names[0],
            Signer::K1(PrivateKey::from_k1_bytes([0x11; 32]).unwrap()),
        ),
        (
            sorted_names[1],
            Signer::R1(PrivateKey::from_r1_bytes([0x22; 32]).unwrap()),
        ),
        (sorted_names[2], Signer::Ed([0x33; 32])),
        (
            sorted_names[3],
            Signer::K1(PrivateKey::from_k1_bytes([0x44; 32]).unwrap()),
        ),
        (
            sorted_names[4],
            Signer::R1(PrivateKey::from_r1_bytes([0x55; 32]).unwrap()),
        ),
        (sorted_names[5], Signer::Ed([0x66; 32])),
    ]);

    let active_schedule: Vec<FixtureProducerEntry> = active_order
        .iter()
        .map(|&producer| {
            let key = signers[&producer].public_key();
            FixtureProducerEntry {
                producer,
                public_key: format_fixture_public_key(&key),
                public_key_fc_hex: hex::encode(key.to_fc_bytes().unwrap()),
            }
        })
        .collect();

    let sign_report =
        |label: &str, reporter: Name, epoch_id: u64, seq: u64, edges: Vec<PeerEdgeMetric>| {
            let body = TopologyReportBody {
                version: 1,
                chain_id_prefix: chain_id.0[..8].try_into().unwrap(),
                reporter,
                epoch_id,
                seq,
                timestamp_ms: epoch_id * epoch_ms,
                schedule_version,
                self_metrics: NodeSelfMetrics {
                    apply_p50_us: 700,
                    apply_p99_us: 1_400,
                    apply_max_us: 2_100,
                    vote_participation_bps: 10_000,
                    head_lag_blocks: 0,
                    missed_slots_epoch: 0,
                    active_peers: 5,
                    peak_cpu_skew_x100: 105,
                    reserved: 0,
                },
                edges,
            };
            let digest = body.signing_digest(&chain_id).unwrap();
            let sig = signers[&reporter].sign(&digest);
            let wire = WireSignedTopologyReport {
                ttl: 4,
                body,
                auth: TopologySignerAuth::ProducerBlockKey {
                    signatures: vec![sig],
                },
            };
            FixtureSignedReport {
                label: label.to_owned(),
                verify_now_ms: epoch_id * epoch_ms,
                wire_fc_hex: hex::encode(wire.to_fc_bytes().unwrap()),
            }
        };

    let mut signed_reports = Vec::new();

    // Expired epoch 95 shortcut between bp.alpha and bp.echo (outside 96..=100 window).
    signed_reports.push(sign_report(
        "expired-epoch-95-bp.alpha-to-bp.echo",
        sorted_names[0],
        95,
        9501,
        vec![PeerEdgeMetric {
            peer_producer: sorted_names[4],
            rtt_p50_ms: 5,
            rtt_p95_ms: 6,
            jitter_ms: 1,
            loss_bps: 0,
            flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 10,
            ..Default::default()
        }],
    ));
    signed_reports.push(sign_report(
        "expired-epoch-95-bp.echo-to-bp.alpha",
        sorted_names[4],
        95,
        9502,
        vec![PeerEdgeMetric {
            peer_producer: sorted_names[0],
            rtt_p50_ms: 5,
            rtt_p95_ms: 6,
            jitter_ms: 1,
            loss_bps: 0,
            flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 10,
            ..Default::default()
        }],
    ));

    // Fresh epoch 100 reports from all 6 producers (omitting bp.alpha <-> bp.echo).
    for (idx, &src) in sorted_names.iter().enumerate() {
        let edges = sorted_names
            .iter()
            .copied()
            .filter(|&dst| dst != src)
            .filter(|&dst| pair(src, dst) != (sorted_names[0], sorted_names[4]))
            .map(|dst| {
                let same_cluster = (src <= sorted_names[2]) == (dst <= sorted_names[2]);
                let (p50, p95, jitter) = if same_cluster {
                    (10, 12, 1)
                } else if pair(src, dst) == (sorted_names[0], sorted_names[3]) {
                    (100, 140, 6)
                } else {
                    (100, 110, 4)
                };
                PeerEdgeMetric {
                    peer_producer: dst,
                    rtt_p50_ms: p50,
                    rtt_p95_ms: p95,
                    jitter_ms: jitter,
                    loss_bps: 0,
                    flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 8,
                    ..Default::default()
                }
            })
            .collect();
        signed_reports.push(sign_report(
            &format!("epoch-100-{src}"),
            src,
            cutoff_epoch,
            10_000 + idx as u64,
            edges,
        ));
    }

    let decoded_bodies: Vec<TopologyReportBody> = signed_reports
        .iter()
        .map(|r| {
            WireSignedTopologyReport::from_fc_bytes(&hex::decode(&r.wire_fc_hex).unwrap())
                .unwrap()
                .body
        })
        .collect();
    let map = TopologyMap::build(
        chain_id,
        cutoff_epoch,
        schedule_version,
        &active_order,
        &decoded_bodies,
    )
    .unwrap();
    let rec = ScheduleAdvisor::default()
        .recommend(&map, &active_order, block_interval_ms, epoch_duration_secs)
        .unwrap();

    let fixture = DeterminismFixture {
        schema_version: 1,
        description: "Shared cross-node determinism test vector for Antelope Topology Gossip Phase 3: verifies ingestion-order independence, equal-cost Name(u64) tie-breaking across four optimal tours, and deterministic 5-epoch rolling-window link expiry.".to_owned(),
        chain_id,
        epoch_duration_secs,
        block_interval_ms,
        cutoff_epoch,
        schedule_version,
        active_schedule,
        signed_reports,
        expected: FixtureExpectations {
            topology_digest: map.topology_digest,
            candidate_ring: rec.candidate_ring.clone().unwrap(),
            tied_optimal_rings: vec![
                vec![
                    sorted_names[0],
                    sorted_names[1],
                    sorted_names[2],
                    sorted_names[3],
                    sorted_names[4],
                    sorted_names[5],
                ],
                vec![
                    sorted_names[0],
                    sorted_names[1],
                    sorted_names[2],
                    sorted_names[4],
                    sorted_names[3],
                    sorted_names[5],
                ],
                vec![
                    sorted_names[0],
                    sorted_names[2],
                    sorted_names[1],
                    sorted_names[3],
                    sorted_names[4],
                    sorted_names[5],
                ],
                vec![
                    sorted_names[0],
                    sorted_names[2],
                    sorted_names[1],
                    sorted_names[4],
                    sorted_names[3],
                    sorted_names[5],
                ],
            ],
            expired_edge: FixtureExpiredEdgeExpectation {
                a: sorted_names[0],
                b: sorted_names[4],
                status: Evidence::Imputed,
                rtt_p50_ms: 110,
                last_observed_epoch: None,
            },
            current_total_rtt_ms: rec.current.as_ref().unwrap().total_rtt_ms,
            candidate_total_rtt_ms: rec.candidate.as_ref().unwrap().total_rtt_ms,
            current_worst_p95_ms: rec.current.as_ref().unwrap().worst_p95_ms,
            candidate_worst_p95_ms: rec.candidate.as_ref().unwrap().worst_p95_ms,
            current_total_cost: rec.current.as_ref().unwrap().total_cost,
            candidate_total_cost: rec.candidate.as_ref().unwrap().total_cost,
        },
    };
    let mut out = serde_json::to_string_pretty(&fixture).unwrap();
    out.push('\n');
    std::fs::write(fixture_path(), out).unwrap();
}

#[test]
fn shared_cross_node_determinism_fixture_matches_across_ingestion_orders() {
    let (fixture, schedule, reports) = load_and_verify_fixture();
    let active_ring: Vec<Name> = schedule.producers.iter().map(|p| p.producer_name).collect();

    // First verify that the expired epoch-95 link WAS a corroborated 5 ms shortcut at epoch 95.
    let at_epoch_95 = TopologyMap::build(
        fixture.chain_id,
        95,
        fixture.schedule_version,
        &active_ring,
        reports.iter().map(|r| &r.body),
    )
    .expect("build map at epoch 95");
    let link_at_95 = at_epoch_95
        .edges
        .iter()
        .find(|e| {
            (e.a, e.b)
                == (
                    fixture.expected.expired_edge.a,
                    fixture.expected.expired_edge.b,
                )
        })
        .expect("expired edge exists at epoch 95");
    assert_eq!(link_at_95.status, Evidence::Corroborated);
    assert_eq!(link_at_95.rtt_p50_ms, 5);

    // Three distinct ingestion orders (forward, reversed, deterministic permutation).
    let forward: Vec<&TopologyReportBody> = reports.iter().map(|r| &r.body).collect();
    let mut reversed = forward.clone();
    reversed.reverse();
    let perm = [5, 0, 7, 2, 1, 6, 3, 4];
    assert_eq!(perm.len(), forward.len());
    let shuffled: Vec<&TopologyReportBody> = perm.iter().map(|&i| forward[i]).collect();

    let mut reversed_producers = active_ring.clone();
    reversed_producers.reverse();

    let eval = |producers_arg: &[Name], input: &[&TopologyReportBody]| {
        let map = TopologyMap::build(
            fixture.chain_id,
            fixture.cutoff_epoch,
            fixture.schedule_version,
            producers_arg,
            input.iter().copied(),
        )
        .expect("build map at cutoff epoch");
        let rec = ScheduleAdvisor::default()
            .recommend(
                &map,
                &active_ring,
                fixture.block_interval_ms,
                fixture.epoch_duration_secs,
            )
            .expect("recommend schedule");
        (map, rec)
    };

    let (map_fwd, rec_fwd) = eval(&active_ring, &forward);
    let (map_rev, rec_rev) = eval(&active_ring, &reversed);
    let (map_shuf, rec_shuf) = eval(&reversed_producers, &shuffled);

    // Bit-identical topology_digest, canonical edges, nodes, and recommended ring across all orders.
    assert_eq!(map_fwd.topology_digest, fixture.expected.topology_digest);
    assert_eq!(map_rev.topology_digest, map_fwd.topology_digest);
    assert_eq!(map_shuf.topology_digest, map_fwd.topology_digest);
    assert_eq!(map_fwd.edges, map_rev.edges);
    assert_eq!(map_fwd.edges, map_shuf.edges);
    assert_eq!(map_fwd.nodes, map_rev.nodes);
    assert_eq!(map_fwd.nodes, map_shuf.nodes);
    assert_eq!(rec_fwd, rec_rev);
    assert_eq!(rec_fwd, rec_shuf);

    // Verify deterministic expiry of epoch-95 shortcut link at cutoff epoch 100.
    let expired = map_fwd
        .edges
        .iter()
        .find(|e| {
            (e.a, e.b)
                == (
                    fixture.expected.expired_edge.a,
                    fixture.expected.expired_edge.b,
                )
        })
        .expect("expired edge present in canonical edges");
    assert_eq!(expired.status, fixture.expected.expired_edge.status);
    assert_eq!(expired.rtt_p50_ms, fixture.expected.expired_edge.rtt_p50_ms);
    assert_eq!(
        expired.last_observed_epoch,
        fixture.expected.expired_edge.last_observed_epoch
    );

    // Verify equal-cost tie is genuine and broken deterministically by Name(u64) lexicographical order.
    assert!(fixture.expected.tied_optimal_rings.len() >= 2);
    for tied_ring in &fixture.expected.tied_optimal_rings {
        let (cost, rtt) = ring_metrics(tied_ring, &map_fwd, fixture.block_interval_ms);
        assert_eq!(cost, fixture.expected.candidate_total_cost);
        assert_eq!(rtt, fixture.expected.candidate_total_rtt_ms);
    }
    let min_tied_ring = fixture
        .expected
        .tied_optimal_rings
        .iter()
        .min()
        .expect("at least one tied ring");
    assert_eq!(min_tied_ring, &fixture.expected.candidate_ring);
    assert_eq!(
        rec_fwd.candidate_ring.as_ref(),
        Some(&fixture.expected.candidate_ring)
    );

    // Verify exact before/after metrics.
    let cur = rec_fwd.current.as_ref().expect("current tour metrics");
    let cand = rec_fwd.candidate.as_ref().expect("candidate tour metrics");
    assert_eq!(cur.total_rtt_ms, fixture.expected.current_total_rtt_ms);
    assert_eq!(cand.total_rtt_ms, fixture.expected.candidate_total_rtt_ms);
    assert_eq!(cur.worst_p95_ms, fixture.expected.current_worst_p95_ms);
    assert_eq!(cand.worst_p95_ms, fixture.expected.candidate_worst_p95_ms);
    assert_eq!(cur.total_cost, fixture.expected.current_total_cost);
    assert_eq!(cand.total_cost, fixture.expected.candidate_total_cost);
}

fn build_snapshot_from_fixture(hysteresis_epochs: u16, run_epochs: u16) -> serde_json::Value {
    let (fixture, schedule, reports) = load_and_verify_fixture();
    let active_ring: Vec<Name> = schedule.producers.iter().map(|p| p.producer_name).collect();
    let fresh_template: Vec<TopologyReportBody> = reports
        .iter()
        .filter(|r| r.body.epoch_id == fixture.cutoff_epoch)
        .map(|r| r.body.clone())
        .collect();

    let mut advisor = ScheduleAdvisor::new(AdvisorConfig {
        hysteresis_epochs,
        ..Default::default()
    });
    let mut last_map = None;
    let mut last_rec = None;
    for step in 0..run_epochs {
        let epoch = fixture.cutoff_epoch + u64::from(step);
        let epoch_reports: Vec<TopologyReportBody> = fresh_template
            .iter()
            .map(|r| {
                let mut cloned = r.clone();
                cloned.epoch_id = epoch;
                cloned.seq += u64::from(step);
                cloned.timestamp_ms = epoch * u64::from(fixture.epoch_duration_secs) * 1_000;
                cloned
            })
            .collect();
        let map = TopologyMap::build(
            fixture.chain_id,
            epoch,
            fixture.schedule_version,
            &active_ring,
            &epoch_reports,
        )
        .expect("build epoch map");
        let rec = advisor
            .recommend(
                &map,
                &active_ring,
                fixture.block_interval_ms,
                fixture.epoch_duration_secs,
            )
            .expect("recommend");
        last_map = Some(map);
        last_rec = Some(rec);
    }
    let map = last_map.unwrap();
    let rec = last_rec.unwrap();
    json!({
        "enabled": true,
        "epoch": map.epoch_id,
        "schedule_version": map.schedule_version,
        "block_interval_ms": fixture.block_interval_ms,
        "graph": map,
        "schedule_advisor": rec,
        "reports": 6,
        "reports_valid": 6,
        "reports_rejected": 0,
        "queue_drops": 0,
    })
}

fn build_insufficient_evidence_snapshot() -> serde_json::Value {
    let (fixture, schedule, _) = load_and_verify_fixture();
    let active_ring: Vec<Name> = schedule.producers.iter().map(|p| p.producer_name).collect();
    let map = TopologyMap::build(
        fixture.chain_id,
        fixture.cutoff_epoch,
        fixture.schedule_version,
        &active_ring,
        std::iter::empty(),
    )
    .expect("build sparse map");
    let rec = ScheduleAdvisor::default()
        .recommend(
            &map,
            &active_ring,
            fixture.block_interval_ms,
            fixture.epoch_duration_secs,
        )
        .expect("recommend on sparse map");
    assert_eq!(rec.status, AdvisorStatus::InsufficientEvidence);
    json!({
        "enabled": true,
        "epoch": map.epoch_id,
        "schedule_version": map.schedule_version,
        "block_interval_ms": fixture.block_interval_ms,
        "graph": map,
        "schedule_advisor": rec,
        "reports": 0,
        "reports_valid": 0,
        "reports_rejected": 0,
        "queue_drops": 0,
    })
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_antelope-node"))
        .args(args)
        .output()
        .expect("spawn antelope-node binary")
}

#[test]
fn cli_recommend_schedule_input_file_table_and_json_modes() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. HoldHysteresis snapshot (1 of 6 epochs).
    let hold_path = dir.path().join("hold.json");
    let hold_snap = build_snapshot_from_fixture(6, 1);
    std::fs::write(&hold_path, serde_json::to_vec_pretty(&hold_snap).unwrap()).unwrap();

    let table_out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        hold_path.to_str().unwrap(),
    ]);
    assert!(
        table_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&table_out.stderr)
    );
    let stdout = String::from_utf8(table_out.stdout).expect("utf8 stdout");
    let expected_digest = hold_snap["graph"]["topology_digest"].as_str().unwrap();
    assert!(stdout.contains(expected_digest));
    assert!(stdout.contains("schedule_version:        9"));
    assert!(stdout.contains("status:                  hold_hysteresis"));
    assert!(stdout.contains("graph_verification:      verified"));
    assert!(stdout.contains("consecutive_epochs:      1"));
    assert!(stdout.contains("4/6 positions changed"));
    assert!(stdout.contains("bp.alpha"));
    assert!(stdout.contains("bp.foxtrot"));
    assert!(stdout.contains("600 ms"));
    assert!(stdout.contains("240 ms"));
    assert!(stdout.contains("+360 ms"));
    assert!(stdout.contains("140 ms"));
    assert!(stdout.contains("110 ms"));
    assert!(stdout.contains("+30 ms"));

    // 2. Actionable snapshot (3 of 3 epochs) in --json mode.
    let action_path = dir.path().join("actionable.json");
    let action_snap = build_snapshot_from_fixture(3, 3);
    std::fs::write(
        &action_path,
        serde_json::to_vec_pretty(&action_snap).unwrap(),
    )
    .unwrap();

    let json_out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        action_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: RecommendScheduleReport =
        serde_json::from_slice(&json_out.stdout).expect("parse --json output");
    assert_eq!(parsed.status, AdvisorStatus::Actionable);
    assert!(parsed.actionable);
    assert!(parsed.graph_verified);
    assert!(parsed.graph_verification.starts_with("verified"));
    assert_eq!(parsed.chain_id, Some(Checksum256([0x42; 32])));
    assert!(parsed.source.starts_with("file:"));
    assert!(parsed.history_note.contains("reported by source"));
    assert_eq!(parsed.schedule_version, 9);
    assert_eq!(parsed.consecutive_epochs, 3);
    assert_eq!(parsed.changed_positions.len(), 4);
    assert_eq!(parsed.current.as_ref().unwrap().total_rtt_ms, 600);
    assert_eq!(parsed.candidate.as_ref().unwrap().total_rtt_ms, 240);
    assert_eq!(parsed.current.as_ref().unwrap().worst_p95_ms, 140);
    assert_eq!(parsed.candidate.as_ref().unwrap().worst_p95_ms, 110);
    assert_eq!(parsed.savings.as_ref().unwrap().total_rtt_ms, 360);
    assert_eq!(parsed.savings.as_ref().unwrap().worst_p95_ms, 30);
    assert_eq!(parsed.savings.as_ref().unwrap().total_cost, 581);

    // 3. Genuine InsufficientEvidence snapshot (verified against sparse graph, no candidate ring).
    let insuff_snap = build_insufficient_evidence_snapshot();
    let insuff_path = dir.path().join("insufficient.json");
    std::fs::write(
        &insuff_path,
        serde_json::to_vec_pretty(&insuff_snap).unwrap(),
    )
    .unwrap();
    let insuff_out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        insuff_path.to_str().unwrap(),
    ]);
    assert!(
        insuff_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&insuff_out.stderr)
    );
    let insuff_text = String::from_utf8(insuff_out.stdout).unwrap();
    assert!(insuff_text.contains("status:                  insufficient_evidence"));
    assert!(insuff_text.contains("graph_verification:      verified"));
    assert!(insuff_text.contains("no candidate ring available"));

    // 4. Graph-less snapshot fails closed by default; explicit --allow-unverified-no-graph
    //    succeeds and clearly labels output as UNVERIFIED (no graph) / graph_verified=false.
    let mut graphless_snap = action_snap.clone();
    graphless_snap.as_object_mut().unwrap().remove("graph");
    let graphless_path = dir.path().join("graphless.json");
    std::fs::write(
        &graphless_path,
        serde_json::to_vec_pretty(&graphless_snap).unwrap(),
    )
    .unwrap();

    let rejected_graphless = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        graphless_path.to_str().unwrap(),
    ]);
    assert!(!rejected_graphless.status.success());
    assert!(
        String::from_utf8_lossy(&rejected_graphless.stderr).contains("--allow-unverified-no-graph")
    );

    let graphless_table = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        graphless_path.to_str().unwrap(),
        "--allow-unverified-no-graph",
    ]);
    assert!(
        graphless_table.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&graphless_table.stderr)
    );
    let graphless_stdout = String::from_utf8(graphless_table.stdout).unwrap();
    assert!(graphless_stdout.contains("UNVERIFIED (no graph)"));

    let graphless_json = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        graphless_path.to_str().unwrap(),
        "--allow-unverified-no-graph",
        "--json",
    ]);
    assert!(
        graphless_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&graphless_json.stderr)
    );
    let graphless_report: RecommendScheduleReport =
        serde_json::from_slice(&graphless_json.stdout).expect("parse graphless --json");
    assert!(!graphless_report.graph_verified);
    assert_eq!(graphless_report.graph_verification, "UNVERIFIED (no graph)");
    assert_eq!(graphless_report.chain_id, None);

    // 5. Embedded graph without block_interval_ms fails closed until --block-interval-ms is passed.
    let mut no_interval = action_snap;
    no_interval
        .as_object_mut()
        .unwrap()
        .remove("block_interval_ms");
    let no_interval_path = dir.path().join("no_interval.json");
    std::fs::write(
        &no_interval_path,
        serde_json::to_vec_pretty(&no_interval).unwrap(),
    )
    .unwrap();
    let missing_interval = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        no_interval_path.to_str().unwrap(),
    ]);
    assert!(!missing_interval.status.success());
    assert!(String::from_utf8_lossy(&missing_interval.stderr).contains("block_interval_ms"));

    let supplied_interval = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        no_interval_path.to_str().unwrap(),
        "--block-interval-ms",
        "200",
        "--json",
    ]);
    assert!(
        supplied_interval.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&supplied_interval.stderr)
    );
    let verified_report: RecommendScheduleReport =
        serde_json::from_slice(&supplied_interval.stdout).expect("parse --block-interval-ms");
    assert!(verified_report.graph_verified);
}

#[test]
fn cli_recommend_schedule_rejects_malformed_missing_tampered_oversized_and_bad_schemes() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Malformed JSON
    let malformed = dir.path().join("malformed.json");
    std::fs::write(&malformed, b"{not valid json").unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        malformed.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("parse topology snapshot JSON"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Missing schedule_advisor field
    let missing = dir.path().join("missing.json");
    std::fs::write(&missing, br#"{"enabled": true}"#).unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        missing.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("schedule_advisor"));

    // Disabled topology
    let disabled = dir.path().join("disabled.json");
    std::fs::write(&disabled, br#"{"enabled": false}"#).unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        disabled.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("disabled"));

    // Tampered graph digest
    let mut tampered = build_snapshot_from_fixture(6, 1);
    tampered["graph"]["edges"][0]["rtt_p50_ms"] = json!(1);
    let tampered_path = dir.path().join("tampered.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        tampered_path.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("digest mismatch"));

    // Tampered candidate_ring with intact graph and valid topology_digest must be rejected
    let mut forged_ring = build_snapshot_from_fixture(3, 3);
    forged_ring["schedule_advisor"]["candidate_ring"] = json!([
        "bp.alpha",
        "bp.bravo",
        "bp.charlie",
        "bp.echo",
        "bp.delta",
        "bp.foxtrot"
    ]);
    let forged_ring_path = dir.path().join("forged_ring.json");
    std::fs::write(
        &forged_ring_path,
        serde_json::to_vec_pretty(&forged_ring).unwrap(),
    )
    .unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        forged_ring_path.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("candidate_ring does not match deterministic solver output"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Fake savings with intact graph, digest, and candidate_ring must be rejected
    let mut fake_savings = build_snapshot_from_fixture(3, 3);
    fake_savings["schedule_advisor"]["savings"]["total_rtt_ms"] = json!(999);
    let fake_savings_path = dir.path().join("fake_savings.json");
    std::fs::write(
        &fake_savings_path,
        serde_json::to_vec_pretty(&fake_savings).unwrap(),
    )
    .unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        fake_savings_path.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("savings do not match"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Oversized input file (> 4 MiB)
    let huge = dir.path().join("huge.json");
    std::fs::write(&huge, vec![b' '; MAX_TOPOLOGY_SNAPSHOT_BYTES + 1]).unwrap();
    let out = run_cli(&[
        "topology",
        "recommend-schedule",
        "--input",
        huge.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("byte limit"));

    // Non-HTTP(S) URL schemes rejected cleanly
    for bad_url in ["file:///etc/passwd", "ftp://127.0.0.1:9090"] {
        let out = run_cli(&["topology", "recommend-schedule", "--url", bad_url]);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("only http and https are allowed"),
            "stderr for {bad_url}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Conflicting or missing flags rejected by clap
    assert!(
        !run_cli(&["topology", "recommend-schedule"])
            .status
            .success()
    );
    assert!(
        !run_cli(&[
            "topology",
            "recommend-schedule",
            "--url",
            "http://127.0.0.1:9090",
            "--input",
            disabled.to_str().unwrap(),
        ])
        .status
        .success()
    );
}

async fn spawn_single_response_http_server(
    expected_path: &'static str,
    status_line: &'static str,
    body: Vec<u8>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut req_buf = vec![0u8; 4096];
        let n = sock.read(&mut req_buf).await.expect("read request");
        let req_text = String::from_utf8_lossy(&req_buf[..n]);
        let first_line = req_text.lines().next().unwrap_or("");
        assert!(
            first_line.starts_with(&format!("GET {expected_path} HTTP/1.")),
            "unexpected HTTP request line: {first_line}"
        );
        let header = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = sock.write_all(header.as_bytes()).await;
        let _ = sock.write_all(&body).await;
        let _ = sock.shutdown().await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn cli_recommend_schedule_url_mode_live_http_enabled_disabled_and_oversized() {
    let snap = build_snapshot_from_fixture(3, 3);
    let snap_bytes = serde_json::to_vec(&snap).unwrap();

    // 1. Live HTTP enabled snapshot via base URL (auto-appends /v1/monitor/topology).
    let (base_url, srv) =
        spawn_single_response_http_server("/v1/monitor/topology", "200 OK", snap_bytes).await;
    let url_arg = base_url.clone();
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&[
            "topology",
            "recommend-schedule",
            "--url",
            &url_arg,
            "--json",
        ])
    })
    .await
    .unwrap();
    srv.await.unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: RecommendScheduleReport =
        serde_json::from_slice(&out.stdout).expect("parse live --url --json");
    assert_eq!(parsed.status, AdvisorStatus::Actionable);
    assert!(parsed.actionable);
    assert!(parsed.graph_verified);
    assert_eq!(parsed.chain_id, Some(Checksum256([0x42; 32])));
    assert!(parsed.source.starts_with("url:http://"));
    assert_eq!(parsed.savings.as_ref().unwrap().total_rtt_ms, 360);
    // Plain http:// emits a transport warning strictly on stderr (stdout stays valid JSON).
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unencrypted http://"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Live HTTP with topology disabled -> clean error.
    let (disabled_url, srv) = spawn_single_response_http_server(
        "/v1/monitor/topology",
        "200 OK",
        br#"{"enabled":false}"#.to_vec(),
    )
    .await;
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&["topology", "recommend-schedule", "--url", &disabled_url])
    })
    .await
    .unwrap();
    srv.await.unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("disabled"));

    // 3. Live HTTP oversized response (> 4 MiB) with Content-Length -> rejected cleanly.
    let (huge_url, srv) = spawn_single_response_http_server(
        "/v1/monitor/topology",
        "200 OK",
        vec![b'x'; MAX_TOPOLOGY_SNAPSHOT_BYTES + 128],
    )
    .await;
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&["topology", "recommend-schedule", "--url", &huge_url])
    })
    .await
    .unwrap();
    let _ = srv.await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("byte limit"));

    // 4. Live HTTP 503 error with ANSI escape sequence in body -> control chars escaped cleanly.
    let (err_url, srv) = spawn_single_response_http_server(
        "/v1/monitor/topology",
        "503 Service Unavailable",
        b"monitor \x1b[31moverloaded\x1b[0m".to_vec(),
    )
    .await;
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&["topology", "recommend-schedule", "--url", &err_url])
    })
    .await
    .unwrap();
    srv.await.unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("503"), "stderr: {stderr}");
    assert!(
        !stderr.contains('\x1b'),
        "raw ANSI escape leaked: {stderr:?}"
    );
    assert!(stderr.contains("\\u{1b}"), "escaped ESC missing: {stderr}");

    // 5. Live HTTP 302 redirect -> rejected cleanly (redirects disabled).
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let redir_addr = redir_listener.local_addr().expect("local_addr");
    let redir_srv = tokio::spawn(async move {
        let (mut sock, _) = redir_listener.accept().await.expect("accept");
        let mut req_buf = vec![0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });
    let redir_url = format!("http://{redir_addr}");
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&["topology", "recommend-schedule", "--url", &redir_url])
    })
    .await
    .unwrap();
    redir_srv.await.unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("302"), "stderr: {stderr}");

    // 6. Live HTTP chunked oversized body (no Content-Length) -> rejected while streaming.
    let chunked_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let chunked_addr = chunked_listener.local_addr().expect("local_addr");
    let chunked_srv = tokio::spawn(async move {
        let (mut sock, _) = chunked_listener.accept().await.expect("accept");
        let mut req_buf = vec![0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        if sock.write_all(header.as_bytes()).await.is_err() {
            return;
        }
        let chunk_payload = vec![b'a'; 64 * 1024];
        let chunk_hdr = format!("{:x}\r\n", chunk_payload.len());
        // Stream 65 chunks of 64 KiB = 4,259,840 bytes (> 4 MiB ceiling) with no Content-Length.
        for _ in 0..65 {
            if sock.write_all(chunk_hdr.as_bytes()).await.is_err()
                || sock.write_all(&chunk_payload).await.is_err()
                || sock.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = sock.write_all(b"0\r\n\r\n").await;
        let _ = sock.shutdown().await;
    });
    let chunked_url = format!("http://{chunked_addr}");
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&["topology", "recommend-schedule", "--url", &chunked_url])
    })
    .await
    .unwrap();
    let _ = chunked_srv.await;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("byte limit"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 7. Unreachable local port -> clean connection error.
    let unused_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = unused_listener.local_addr().expect("local_addr");
    drop(unused_listener);
    let dead_url = format!("http://{dead_addr}");
    let out = tokio::task::spawn_blocking(move || {
        run_cli(&[
            "topology",
            "recommend-schedule",
            "--url",
            &dead_url,
            "--timeout-secs",
            "2",
        ])
    })
    .await
    .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("failed"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
