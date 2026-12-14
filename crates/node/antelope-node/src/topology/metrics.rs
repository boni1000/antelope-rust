//! Derived series for the read-only monitor. Work on the published snapshot
//! after releasing its lock, without touching the signer or sampling mutex.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use antelope_primitives::Name;
use serde_json::Value;

fn name(value: &Value) -> Option<Name> {
    let account: Name = value.as_str()?.parse().ok()?;
    (account != Name::EMPTY).then_some(account)
}

fn known_ms(value: &Value) -> Option<u64> {
    value.as_u64().filter(|v| *v < u64::from(u16::MAX))
}

fn gauge(out: &mut String, metric: &str, value: impl std::fmt::Display) {
    let _ = writeln!(
        out,
        "# TYPE antelope_topology_{metric} gauge\nantelope_topology_{metric} {value}"
    );
}

fn labelled(out: &mut String, metric: &str, key: &str, series: impl Iterator<Item = (Name, u64)>) {
    for (i, (producer, value)) in series.enumerate() {
        if i == 0 {
            let _ = writeln!(out, "# TYPE antelope_topology_{metric} gauge");
        }
        let _ = writeln!(
            out,
            "antelope_topology_{metric}{{{key}=\"{producer}\"}} {value}"
        );
    }
}

pub(super) fn write_graph(out: &mut String, view: &Value, export_edges: bool) {
    let graph = &view["graph"];
    let Some(nodes) = graph["nodes"].as_array() else {
        return;
    };
    if let Some(fresh) = graph["fresh_coverage_bps"].as_u64() {
        gauge(out, "fresh_coverage_bps", fresh);
    }
    let anomalies = nodes
        .iter()
        .filter(|n| n["triangle_anomaly"] == true)
        .count();
    let _ = writeln!(
        out,
        "# TYPE antelope_topology_anomalies_active gauge\nantelope_topology_anomalies_active{{kind=\"triangle\"}} {anomalies}"
    );
    let advisor = &view["schedule_advisor"];
    if let (Some(cost), Some(saving)) = (
        advisor["current"]["total_cost"].as_u64(),
        advisor["savings"]["total_cost"].as_i64(),
    ) && cost != 0
    {
        gauge(
            out,
            "schedule_improvement_bps",
            i128::from(saving) * 10_000 / i128::from(cost),
        );
    }
    for (field, metric, label) in [
        ("apply_p99_us", "apply_p99_us", "producer"),
        ("peak_cpu_skew_x100", "cpu_skew_x100", "producer"),
        (
            "vote_participation_bps",
            "vote_participation_bps",
            "finalizer",
        ),
    ] {
        labelled(
            out,
            metric,
            label,
            nodes
                .iter()
                .filter_map(|n| Some((name(&n["producer"])?, n[field].as_u64()?))),
        );
    }

    // The graph combines both directions. Use each reporter's most recent signed
    // directed samples for attribution, keeping at most one vote per reporter.
    let active: BTreeSet<_> = nodes.iter().filter_map(|n| name(&n["producer"])).collect();
    for (field, label) in [
        ("vote_latency_p50_ms", "finalizer"),
        ("block_prop_p95_ms", "producer"),
    ] {
        let mut values = BTreeMap::<Name, Vec<u64>>::new();
        for report in view["latest_reports"].as_array().into_iter().flatten() {
            let Some(reporter) = name(&report["reporter"]).filter(|n| active.contains(n)) else {
                continue;
            };
            for edge in report["edges"].as_array().into_iter().flatten() {
                let Some(peer) =
                    name(&edge["peer_producer"]).filter(|p| *p != reporter && active.contains(p))
                else {
                    continue;
                };
                if let Some(v) = known_ms(&edge[field])
                    && edge["flags_and_samples"].as_u64().unwrap_or(0)
                        & u64::from(super::wire::PeerEdgeMetric::SAMPLE_MASK)
                        != 0
                {
                    values.entry(peer).or_default().push(v);
                }
            }
        }
        labelled(
            out,
            field,
            label,
            values.into_iter().map(|(peer, mut samples)| {
                samples.sort_unstable();
                (peer, samples[(samples.len() - 1) / 2])
            }),
        );
    }
    if !export_edges {
        return;
    }
    for field in ["rtt_p50_ms", "rtt_p95_ms"] {
        let mut header = false;
        for edge in graph["edges"].as_array().into_iter().flatten() {
            if edge["status"] != "corroborated" {
                continue;
            }
            let (Some(a), Some(b), Some(ms)) =
                (name(&edge["a"]), name(&edge["b"]), known_ms(&edge[field]))
            else {
                continue;
            };
            if !header {
                let _ = writeln!(out, "# TYPE antelope_topology_edge_{field} gauge");
                header = true;
            }
            let _ = writeln!(
                out,
                "antelope_topology_edge_{field}{{src=\"{a}\",dst=\"{b}\"}} {ms}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn reports_directional_samples_without_leaking_unknown_values_or_synthetic_edges() {
        let report = |reporter, latency| {
            json!({"reporter":reporter, "edges":[
                {"peer_producer":"alice","flags_and_samples":1,"vote_latency_p50_ms":latency,"block_prop_p95_ms":65535},
                {"peer_producer":"outsider","flags_and_samples":1,"vote_latency_p50_ms":22},
                {"peer_producer":"carol","flags_and_samples":32768,"vote_latency_p50_ms":1},
            ]})
        };
        let view = json!({
            "graph":{"nodes":[{"producer":"alice","apply_p99_us":0,"triangle_anomaly":true},
                {"producer":"bob","peak_cpu_skew_x100":225},{"producer":"carol"},{"producer":"dan"}],
                "fresh_coverage_bps":7500,
                "edges":[{"a":"alice","b":"bob","rtt_p50_ms":11,"rtt_p95_ms":31,"status":"corroborated"},
                         {"a":"alice","b":"dan","rtt_p50_ms":99,"status":"imputed"}]},
            "schedule_advisor":{"current":{"total_cost":200},"savings":{"total_cost":-3}},
            "latest_reports":[report("bob",16),report("carol",40),report("dan",21),report("outsider",1)]
        });
        let mut out = String::new();
        write_graph(&mut out, &view, false);
        assert!(out.contains("antelope_topology_apply_p99_us{producer=\"alice\"} 0\n"));
        assert!(out.contains("antelope_topology_vote_latency_p50_ms{finalizer=\"alice\"} 21\n"));
        assert!(out.contains("antelope_topology_schedule_improvement_bps -150\n"));
        assert!(out.contains("antelope_topology_anomalies_active{kind=\"triangle\"} 1\n"));
        for absent in [
            "outsider",
            "finalizer=\"carol\"",
            "edge_rtt",
            "block_prop_p95",
            "vote_participation",
        ] {
            assert!(!out.contains(absent), "{absent}: {out}");
        }
        out.clear();
        write_graph(&mut out, &view, true);
        assert!(out.contains("antelope_topology_edge_rtt_p95_ms{src=\"alice\",dst=\"bob\"} 31\n"));
        assert!(!out.contains("dst=\"dan\""));
    }

    #[test]
    fn no_graph_or_zero_baseline_never_invents_an_improvement() {
        let mut out = String::new();
        write_graph(&mut out, &json!({"status":"awaiting_schedule"}), true);
        assert!(out.is_empty());
        write_graph(
            &mut out,
            &json!({"graph":{"nodes":[]},"schedule_advisor":{"current":{"total_cost":0},"savings":{"total_cost":2}}}),
            false,
        );
        assert!(!out.contains("improvement"));
    }
}
