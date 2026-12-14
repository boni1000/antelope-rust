//! A preference for initial dials, never a source of addresses or trust.
//! A low score cannot bypass pinned peers, credential checks or address policy.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::Name;

use super::PeeringConfig;
use crate::topology::graph::{Evidence, TopologyMap};

/// Rank only fresh bilateral links between producers in the active graph.
/// Missing propagation samples must not win by being scored as zero.
pub(super) fn preferred(
    map: &TopologyMap,
    local: Name,
    available: &BTreeSet<Name>,
    pinned: &BTreeSet<Name>,
    cfg: &PeeringConfig,
) -> Vec<Name> {
    let pair = |a: Name, b: Name| (a.min(b), a.max(b));
    let links = map
        .edges
        .iter()
        .filter(|e| {
            e.status == Evidence::Corroborated
                && e.last_observed_epoch == Some(map.epoch_id)
                && e.loss_bps.is_some_and(|loss| loss < 200)
        })
        .map(|e| (pair(e.a, e.b), e))
        .collect::<BTreeMap<_, _>>();
    let mut candidates: Vec<_> = map
        .nodes
        .iter()
        .filter_map(|n| {
            let peer = n.producer;
            if peer == local
                || !available.contains(&peer)
                || pinned.contains(&peer)
                || n.triangle_anomaly
                || n.last_report_epoch != Some(map.epoch_id)
                || !matches!(n.head_lag_blocks, Some(0..=2))
            {
                return None;
            }
            let link = links.get(&pair(local, peer))?;
            let cost = u32::from(link.rtt_p50_ms)
                + u32::from(link.rtt_p95_ms.saturating_sub(link.rtt_p50_ms)) / 2
                + u32::from(link.block_prop_p50_ms?) / 2
                + u32::from(link.loss_bps?);
            Some((cost, peer, link.rtt_p50_ms))
        })
        .collect();
    candidates.sort_unstable();
    let mut selected: Vec<_> = candidates
        .iter()
        .take(cfg.fast_peers.min(cfg.max_dynamic_peers))
        .map(|&(_, n, _)| n)
        .collect();
    let mut anchors = pinned.clone();
    anchors.extend(&selected);
    // Farthest first. Require a measured path to every anchor, including
    // pinned producers. A missing link cannot prove geographic separation.
    for _ in 0..cfg
        .diversity_peers
        .min(cfg.max_dynamic_peers - selected.len())
    {
        let Some((_, _, next)) = candidates
            .iter()
            .filter_map(|&(cost, peer, rtt)| {
                if anchors.contains(&peer) || rtt > cfg.max_diversity_rtt_ms || anchors.is_empty() {
                    return None;
                }
                let distance = anchors.iter().try_fold(u16::MAX, |min, &anchor| {
                    Some(min.min(links.get(&pair(anchor, peer))?.rtt_p50_ms))
                })?;
                Some((Reverse(distance), cost, peer))
            })
            .min()
        else {
            break;
        };
        anchors.insert(next);
        selected.push(next);
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::wire::{NodeSelfMetrics, PeerEdgeMetric, TopologyReportBody};
    use antelope_primitives::Checksum256;

    fn mesh() -> TopologyMap {
        let peers = [Name(1), Name(2), Name(3), Name(4), Name(5)];
        let reports = peers.map(|reporter| TopologyReportBody {
            reporter,
            version: 1,
            epoch_id: 15,
            seq: 1,
            timestamp_ms: 1_800_000,
            chain_id_prefix: [7; 8],
            schedule_version: 99,
            self_metrics: NodeSelfMetrics {
                head_lag_blocks: 0,
                ..Default::default()
            },
            edges: peers
                .into_iter()
                .filter(|&n| n != reporter)
                .map(|peer_producer| {
                    // 2 and 3 are equally fast. 4 has a longer path to the
                    // selected fast peer than 3, but stays within the RTT cap.
                    let ms = match (
                        reporter.0.min(peer_producer.0),
                        reporter.0.max(peer_producer.0),
                    ) {
                        (1, 2 | 3) => 30,
                        (1, 4) => 45,
                        (1, 5) => 301,
                        (2, 3) => 20,
                        (2, 4) => 58,
                        (3, 4) => 55,
                        _ => 310,
                    };
                    PeerEdgeMetric {
                        peer_producer,
                        rtt_p50_ms: ms,
                        rtt_p95_ms: ms + 4,
                        block_prop_p50_ms: 10,
                        flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 3,
                        ..Default::default()
                    }
                })
                .collect(),
        });
        TopologyMap::build(Checksum256([7; 32]), 15, 99, &peers, reports.iter()).unwrap()
    }

    fn policy() -> PeeringConfig {
        PeeringConfig {
            rank_by_topology: true,
            fast_peers: 1,
            diversity_peers: 1,
            ..Default::default()
        }
    }

    #[test]
    fn deterministic_fast_then_farthest_first_and_hard_cap() {
        let mut map = mesh();
        let all = (1..=5).map(Name).collect();
        let mut cfg = policy();
        let order = |m: &TopologyMap, cfg: &PeeringConfig| {
            preferred(m, Name(1), &all, &BTreeSet::new(), cfg)
        };
        assert_eq!(order(&map, &cfg), [Name(2), Name(4)]);
        map.nodes.reverse();
        map.edges.reverse();
        assert_eq!(order(&map, &cfg), [Name(2), Name(4)]);
        cfg.max_diversity_rtt_ms = 40;
        assert_eq!(order(&map, &cfg), [Name(2), Name(3)]);
        cfg.max_dynamic_peers = 1;
        assert_eq!(order(&map, &cfg), [Name(2)]);
        map.edges
            .iter_mut()
            .find(|e| e.a == Name(1) && e.b == Name(2))
            .unwrap()
            .loss_bps = Some(3);
        assert_eq!(order(&map, &cfg), [Name(3)]);
    }

    #[test]
    fn excludes_missing_stale_one_sided_lossy_lagging_and_anomalous_paths_from_preference() {
        let all = [Name(2)].into_iter().collect();
        let mut map = mesh();
        let order = |m: &TopologyMap| preferred(m, Name(1), &all, &BTreeSet::new(), &policy());
        assert_eq!(order(&map), [Name(2)]);
        map.nodes[1].triangle_anomaly = true;
        assert!(order(&map).is_empty());
        map.nodes[1].triangle_anomaly = false;
        map.nodes[1].head_lag_blocks = Some(3);
        assert!(order(&map).is_empty());
        map.nodes[1].head_lag_blocks = Some(0);
        map.edges[0].status = Evidence::Unilateral;
        assert!(order(&map).is_empty());
        map.edges[0].status = Evidence::Corroborated;
        map.edges[0].last_observed_epoch = Some(14);
        assert!(order(&map).is_empty());
        map.edges[0].last_observed_epoch = Some(15);
        map.edges[0].loss_bps = Some(200);
        assert!(order(&map).is_empty());
        map.edges[0].loss_bps = Some(0);
        map.edges[0].block_prop_p50_ms = None;
        assert!(order(&map).is_empty());
    }

    #[test]
    fn pinned_producer_anchors_distance_and_missing_links_never_prove_diversity() {
        let mut map = mesh();
        let pinned = BTreeSet::from([Name(2)]);
        let active = BTreeSet::from([Name(2), Name(3), Name(4)]);
        let order = |m: &TopologyMap| preferred(m, Name(1), &active, &pinned, &policy());
        assert_eq!(order(&map), [Name(3), Name(4)]);
        map.edges.retain(|e| !(e.a == Name(2) && e.b == Name(4)));
        assert_eq!(order(&map), [Name(3)]);
    }
}
