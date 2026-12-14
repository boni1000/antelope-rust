//! Reconcile authenticated announcements against operator-owned pinned peers and tracked dial tasks.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::Name;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::Service;
use super::envelope::{BpEndpoint, BpEndpointAddr, BpEndpointAnnouncement};
use super::policy::{AddressPolicy, PeeringConfig};

/// A coherent view of the current membership and the authenticated session/announcement cache.
#[derive(Default)]
pub(super) struct View {
    pub active: BTreeSet<Name>,
    pub announcements: BTreeMap<Name, BpEndpointAnnouncement>,
    /// Last locally opened endpoint lease is unexpired and still has a current issuer authority.
    pub refresh_leases: BTreeSet<Name>,
    /// Outgoing transport has verified exactly this producer and endpoint and passed the health gate.
    pub healthy: BTreeSet<(Name, String)>,
}

struct Connection {
    endpoint: BpEndpointAddr,
    addr: SocketAddr,
    endpoint_blocks_only: bool,
    cancel: watch::Sender<bool>,
    task: JoinHandle<()>,
}
impl Connection {
    fn enforce_policy(&self, announcement: &BpEndpointAnnouncement) {
        if !self.endpoint_blocks_only
            && announcement
                .endpoints
                .iter()
                .any(|e| e.addr == self.endpoint && e.transport_flags & 5 == 5)
        {
            self.cancel.send_replace(true);
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}

struct Probe {
    conn: Connection,
    deadline: Instant,
    // Don't promote a connection requested for an announcement that has since withdrawn it.
    drain: Duration,
}

#[derive(Default)]
struct Connections {
    primary: Option<Connection>,
    probe: Option<Probe>,
    retiring: Option<(Connection, Instant)>,
    refresh_since: Option<Instant>,
    next_check: Option<Instant>,
    retry_order: VecDeque<usize>,
    address_index: usize,
    last_announcement: Option<BpEndpointAnnouncement>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn announcement(view: &View, producer: Name, now_ms: u64) -> Option<&BpEndpointAnnouncement> {
    view.announcements.get(&producer).filter(|ann| {
        ann.producer == producer
            && ann
                .issued_at_ms
                .checked_add(ann.ttl_ms)
                .is_some_and(|expires| expires > now_ms)
    })
}

fn endpoint_string(addr: &BpEndpointAddr) -> String {
    match addr {
        BpEndpointAddr::Ipv4 { ip, port } => SocketAddr::new((*ip).into(), *port).to_string(),
        BpEndpointAddr::Ipv6 { ip, port } => SocketAddr::new((*ip).into(), *port).to_string(),
        BpEndpointAddr::DnsName { host, port } => format!("{host}:{port}"),
    }
}

impl Connections {
    fn new(ann: &BpEndpointAnnouncement) -> Self {
        // The first dial happens before the first observe. Preserve its progress
        // when the same announcement is observed on the following tick.
        Self {
            last_announcement: Some(ann.clone()),
            ..Self::default()
        }
    }

    fn select_endpoint<'a>(
        &mut self,
        ann: &'a BpEndpointAnnouncement,
        ranked: bool,
        pinned: &BTreeSet<String>,
        used: &BTreeSet<[u8; 8]>,
    ) -> Option<&'a BpEndpoint> {
        // Freeze only signed endpoint positions (at most eight) for one pass.
        // DNS resolution, policy and membership checks still run on every try.
        if self.retry_order.is_empty() {
            self.retry_order.extend(
                ann.endpoints
                    .iter()
                    .enumerate()
                    .filter(|(_, ep)| ep.transport_flags & 1 != 0)
                    .map(|(i, _)| i),
            );
            if ranked
                && !self
                    .retry_order
                    .iter()
                    .any(|&i| pinned.contains(&endpoint_string(&ann.endpoints[i].addr)))
            {
                prefer_regions(
                    self.retry_order.make_contiguous(),
                    &ann.endpoints,
                    self.primary.as_ref().map(|c| &c.endpoint),
                    used,
                );
            }
        }
        ann.endpoints.get(*self.retry_order.front()?)
    }

    fn advance_endpoint(&mut self) {
        self.retry_order.pop_front();
        self.address_index = 0;
    }

    fn reset_endpoints(&mut self) {
        self.retry_order.clear();
        self.address_index = 0;
    }

    fn count(&self) -> usize {
        usize::from(self.primary.is_some())
            + usize::from(self.probe.is_some())
            + usize::from(self.retiring.is_some())
    }

    fn observe(
        &mut self,
        view: &View,
        producer: Name,
        cfg: &PeeringConfig,
        now: Instant,
        wall: u64,
    ) -> bool {
        // The transport closes a required connection as soon as its issuer exits.
        // Release the slot immediately, including after a local authority withdrawal.
        if !view.active.contains(&producer) {
            return false;
        }
        let Some(ann) = announcement(view, producer, wall) else {
            self.probe = None;
            self.retiring = None;
            let since = self.refresh_since.get_or_insert(now);
            return now.duration_since(*since)
                < Duration::from_secs(cfg.endpoint_refresh_grace_secs)
                && view.refresh_leases.contains(&producer)
                && self.primary.as_ref().is_some_and(|c| {
                    !c.task.is_finished()
                        && !*c.cancel.borrow()
                        && view.healthy.contains(&(producer, c.addr.to_string()))
                });
        };
        self.refresh_since = None;
        // A verified, locally decrypted withdrawal is authoritative immediately.
        if !ann.endpoints.iter().any(|ep| ep.transport_flags & 1 != 0) {
            return false;
        }
        if self.last_announcement.as_ref() != Some(ann) {
            self.last_announcement = Some(ann.clone());
            self.next_check = None;
            self.reset_endpoints();
            for conn in self
                .primary
                .iter()
                .chain(self.probe.iter().map(|p| &p.conn))
                .chain(self.retiring.iter().map(|(c, _)| c))
            {
                conn.enforce_policy(ann);
            }
        }

        if self.primary.as_ref().is_some_and(|p| p.task.is_finished()) {
            self.next_check = None;
            self.primary = None;
            // Once a healthy replacement was promoted, the retiring queue no longer accepts
            // new broadcasts. Any later recovery needs a fresh authenticated connection.
            self.retiring = None;
        }
        if self
            .retiring
            .as_ref()
            .is_some_and(|(old, deadline)| old.task.is_finished() || now >= *deadline)
        {
            self.retiring = None;
        }
        if let Some(probe) = &self.probe {
            if probe.conn.task.is_finished()
                || now >= probe.deadline
                || !ann
                    .endpoints
                    .iter()
                    .any(|ep| ep.addr == probe.conn.endpoint && ep.transport_flags & 1 != 0)
            {
                self.probe = None;
                self.next_check = Some(now + Duration::from_secs(1));
                tracing::info!(%producer, "BP endpoint failed migration health check");
            } else if !*probe.conn.cancel.borrow()
                && view
                    .healthy
                    .contains(&(producer, probe.conn.addr.to_string()))
            {
                let ready = self.probe.take().unwrap();
                let old = self.primary.replace(ready.conn);
                self.retiring = old.map(|c| (c, now + ready.drain));
                self.next_check = Some(now + Duration::from_secs(cfg.dns_recheck_interval_secs));
                self.reset_endpoints();
                tracing::info!(%producer, "verified healthy outbound BP endpoint");
            }
        }
        true
    }
}

fn start_drain(service: &Service, producer: Name, state: &Connections) {
    let Some((old, deadline)) = &state.retiring else {
        return;
    };
    let Some(queue) = service.begin_drain(producer, &old.addr.to_string()) else {
        return;
    };
    let cancel = old.cancel.clone();
    let mut externally_cancelled = cancel.subscribe();
    let deadline = tokio::time::Instant::from_std(*deadline);
    tokio::spawn(async move {
        tokio::select! {
            _ = externally_cancelled.changed() => {}
            _ = tokio::time::timeout_at(deadline, queue.drained()) => {cancel.send_replace(true);}
        }
    });
}

/// Preserve round-robin retries within a stable ordering. A ranked host
/// that fails DNS or the probation gate must not monopolize all future dials.
fn dial_order(active: &BTreeSet<Name>, preferred: &[Name], last: Name) -> Vec<Name> {
    let mut ordered: Vec<_> = active.iter().copied().collect();
    if preferred.is_empty() {
        let split = ordered.partition_point(|name| *name <= last);
        ordered.rotate_left(split);
    } else {
        ordered.sort_by_cached_key(|n| preferred.iter().position(|p| p == n).unwrap_or(usize::MAX));
        if let Some(i) = ordered.iter().position(|name| *name == last) {
            ordered.rotate_left(i + 1);
        }
    }
    ordered
}

fn preferred_producers(
    view: &View,
    pinned: &BTreeSet<String>,
    cfg: &PeeringConfig,
    wall: u64,
    local: Name,
    graph: &crate::topology::graph::TopologyMap,
) -> Vec<Name> {
    let covered = view
        .healthy
        .iter()
        .filter_map(|(n, addr)| pinned.contains(addr).then_some(*n))
        .collect();
    let candidates = view
        .active
        .iter()
        .copied()
        .filter(|n| {
            announcement(view, *n, wall).is_some_and(|a| {
                a.endpoints.iter().any(|ep| {
                    ep.transport_flags & 1 != 0 && !pinned.contains(&endpoint_string(&ep.addr))
                })
            })
        })
        .collect();
    super::ranking::preferred(graph, local, &candidates, &covered, cfg)
}

/// Use private region hints only to break ties within an advertised
/// priority and role. Keep a working equal-priority endpoint across refreshes.
fn prefer_regions(
    eligible: &mut [usize],
    endpoints: &[BpEndpoint],
    current: Option<&BpEndpointAddr>,
    used: &BTreeSet<[u8; 8]>,
) {
    // Stable sort retains signed order within ties.
    eligible.sort_by_key(|&i| {
        let e = &endpoints[i];
        let preference = if let Some(endpoint) = current {
            e.addr != *endpoint
        } else {
            e.region_hint == [0; 8] || used.contains(&e.region_hint)
        };
        (e.priority, e.role, preference)
    });
}

pub(crate) async fn reconcile(
    service: Arc<Service>,
    topology: Option<Arc<crate::topology::TopologyService>>,
    pinned: Vec<String>,
    mut shutdown: watch::Receiver<bool>,
    spawn: impl Fn(String, Option<Name>, bool, watch::Receiver<bool>) -> JoinHandle<()>
    + Send
    + Sync
    + 'static,
) {
    let cfg = &service.options().peering;
    if !cfg.enabled {
        return;
    }
    let Ok(policy) = AddressPolicy::new(cfg) else {
        return;
    };
    let pinned: BTreeSet<_> = pinned.into_iter().collect();
    let mut sessions: BTreeMap<Name, Connections> = BTreeMap::new();
    let mut last_selected = Name::EMPTY;
    let mut next_rotation = Instant::now();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    'ticks: while !*shutdown.borrow() {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {if changed.is_err() || *shutdown.borrow() {break;} continue;}
            _ = interval.tick() => {}
        }
        let now = Instant::now();
        let wall = now_ms();
        let Some(view) = service.reconcile_view_if_ready() else {
            // A short writer-owned hold protects existing primaries until the fork is settled.
            continue;
        };
        sessions.retain(|name, state| {
            if service.fork_hold() {
                return true;
            }
            let migrating = state.primary.is_some() && state.probe.is_some();
            let retain = !policy.denied_producers.contains(name)
                && state.observe(&view, *name, cfg, now, wall);
            if migrating && state.retiring.is_some() {
                start_drain(&service, *name, state);
                next_rotation = now + Duration::from_secs(cfg.churn_cooldown_secs);
            }
            retain
        });
        // Bound DNS work and concurrent probation, even if many announcements arrive together.
        if sessions.values().any(|s| s.probe.is_some()) {
            continue;
        }
        let owned = sessions.values().filter(|s| s.count() > 0).count();
        let has_overlap = sessions.values().any(|s| s.retiring.is_some());
        let preferred = topology
            .as_ref()
            .filter(|_| cfg.rank_by_topology && owned < cfg.max_dynamic_peers)
            .and_then(|t| service.ranking_context(t, wall))
            .map(|(local, graph)| preferred_producers(&view, &pinned, cfg, wall, local, &graph))
            .unwrap_or_default();
        let mut regions = BTreeSet::new();
        if !preferred.is_empty() {
            for (&name, state) in &sessions {
                if let Some(primary) = &state.primary
                    && let Some(ann) = announcement(&view, name, wall)
                    && let Some(e) = ann.endpoints.iter().find(|e| e.addr == primary.endpoint)
                {
                    regions.insert(e.region_hint);
                }
            }
        }
        for producer in dial_order(&view.active, &preferred, last_selected) {
            if service.fork_hold() {
                continue 'ticks;
            }
            if policy.denied_producers.contains(&producer) {
                continue;
            }
            let Some(ann) = announcement(&view, producer, wall) else {
                continue;
            };
            let state = sessions
                .entry(producer)
                .or_insert_with(|| Connections::new(ann));
            if (owned >= cfg.max_dynamic_peers && state.primary.is_none())
                || (has_overlap && state.primary.is_some())
                || state.retiring.is_some()
                || state.primary.as_ref().is_some_and(|c| *c.cancel.borrow())
                || state.next_check.is_some_and(|next| next > now)
            {
                continue;
            }
            let ranked =
                cfg.rank_by_topology && (state.primary.is_some() || preferred.contains(&producer));
            let Some(selected) = state.select_endpoint(ann, ranked, &pinned, &regions) else {
                continue;
            };
            let endpoint = &selected.addr;
            let endpoint_blocks_only = selected.transport_flags & 4 != 0;
            let configured = endpoint_string(endpoint);
            if pinned.contains(&configured)
                && view.healthy.contains(&(producer, configured.clone()))
            {
                // A healthy operator-owned link already covers this preferred destination.
                // Its lifetime is managed entirely outside this reconciler.
                if now >= next_rotation
                    && let Some(old) = state.primary.take()
                {
                    let drain = Duration::from_millis(u64::from(ann.drain_old_after_ms))
                        .min(Duration::from_secs(cfg.drain_timeout_secs));
                    state.retiring = Some((old, now + drain));
                    start_drain(&service, producer, state);
                    next_rotation = now + Duration::from_secs(cfg.churn_cooldown_secs);
                }
                state.next_check = Some(now + Duration::from_secs(cfg.dns_recheck_interval_secs));
                continue;
            }
            last_selected = producer;
            let resolved = tokio::select! {
                biased;
                _ = shutdown.changed() => return,
                resolved = policy.resolve(endpoint) => resolved,
            };
            // DNS can outlive the old canonical head. Recheck before changing a primary,
            // advancing the endpoint cursor, or handing a concrete address to a dial task.
            let Some(fresh) = service.reconcile_view_if_ready() else {
                continue 'ticks;
            };
            if *shutdown.borrow()
                || !fresh.active.contains(&producer)
                || announcement(&fresh, producer, now_ms()) != Some(ann)
            {
                continue 'ticks;
            }
            state.next_check = Some(now + Duration::from_secs(1));
            let Ok(addrs) = resolved else {
                state.advance_endpoint();
                break;
            };
            // A live socket to a still-approved address need not be replaced because DNS order changed.
            if let Some(existing) = &mut state.primary
                && addrs.contains(&existing.addr)
            {
                if endpoint_blocks_only && !existing.endpoint_blocks_only {
                    existing.cancel.send_replace(true);
                    break;
                }
                existing.endpoint = endpoint.clone();
                state.next_check = Some(now + Duration::from_secs(cfg.dns_recheck_interval_secs));
                state.reset_endpoints();
                break;
            }
            if state.primary.is_some() && now < next_rotation {
                state.next_check = Some(next_rotation);
                break;
            }
            let concrete = addrs[state.address_index % addrs.len()];
            state.address_index += 1;
            if state.address_index >= addrs.len() {
                state.advance_endpoint();
            }
            if pinned.contains(&configured)
                || pinned.contains(&concrete.to_string())
                || sessions.values().any(|s| {
                    s.primary
                        .iter()
                        .chain(s.retiring.iter().map(|(c, _)| c))
                        .any(|c| c.addr == concrete)
                })
            {
                break;
            }
            if service.fork_hold() {
                continue 'ticks;
            }
            let (cancel, rx) = watch::channel(false);
            let task = spawn(
                concrete.to_string(),
                Some(producer),
                endpoint_blocks_only,
                rx,
            );
            let conn = Connection {
                endpoint: endpoint.clone(),
                addr: concrete,
                endpoint_blocks_only,
                cancel,
                task,
            };
            let deadline = Instant::now() + Duration::from_secs(cfg.migration_verify_timeout_secs);
            let drain = Duration::from_millis(u64::from(ann.drain_old_after_ms))
                .min(Duration::from_secs(cfg.drain_timeout_secs));
            sessions.get_mut(&producer).unwrap().probe = Some(Probe {
                conn,
                deadline,
                drain,
            });
            break;
        }
    }
    // Runtime tasks observe true even if this task exits before their next poll. Only handles
    // created by this reconciler are cancelled. Operator-pinned peers remain owned by runtime.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bp_peering::envelope::BpEndpointRole;

    fn addr(port: u16) -> BpEndpointAddr {
        BpEndpointAddr::Ipv4 {
            ip: [127, 0, 0, 1],
            port,
        }
    }
    fn link(port: u16) -> (Connection, watch::Receiver<bool>) {
        let (cancel, rx) = watch::channel(false);
        let mut guard = rx.clone();
        let task = tokio::spawn(async move {
            let _ = guard.changed().await;
        });
        (
            Connection {
                endpoint: addr(port),
                addr: format!("127.0.0.1:{port}").parse().unwrap(),
                endpoint_blocks_only: false,
                cancel,
                task,
            },
            rx,
        )
    }

    #[test]
    fn preferred_order_rotates_after_failure_and_preserves_unranked_fallback() {
        let names = BTreeSet::from([Name(1), Name(2), Name(3), Name(4)]);
        let preferred = [Name(3), Name(2)];
        assert_eq!(
            dial_order(&names, &preferred, Name::EMPTY),
            [Name(3), Name(2), Name(1), Name(4)]
        );
        assert_eq!(
            dial_order(&names, &preferred, Name(3)),
            [Name(2), Name(1), Name(4), Name(3)]
        );
        assert_eq!(
            dial_order(&names, &[], Name(1)),
            [Name(2), Name(3), Name(4), Name(1)]
        );
    }

    fn retry_view() -> View {
        let producer = Name(1);
        let mut view = View::default();
        view.active.insert(producer);
        view.announcements.insert(
            producer,
            BpEndpointAnnouncement {
                version: 1,
                producer,
                seq: 1,
                issued_at_ms: 1,
                ttl_ms: 5000,
                membership_epoch: 1,
                drain_old_after_ms: 1000,
                endpoints: [(9010, *b"region-A"), (9011, *b"region-B")]
                    .into_iter()
                    .map(|(port, region_hint)| BpEndpoint {
                        addr: addr(port),
                        role: BpEndpointRole::Sentry,
                        priority: 0,
                        region_hint,
                        transport_flags: 1,
                    })
                    .collect(),
            },
        );
        view
    }

    #[test]
    fn endpoint_retry_keeps_order_when_regions_change() {
        let view = retry_view();
        let ann = &view.announcements[&Name(1)];
        let mut state = Connections::new(ann);
        let next = |state: &mut Connections, region| {
            let used = BTreeSet::from([region]);
            let selected = state
                .select_endpoint(ann, true, &BTreeSet::new(), &used)
                .unwrap();
            state.advance_endpoint();
            selected.addr.clone()
        };
        assert_eq!(next(&mut state, *b"region-A"), addr(9011));
        assert_eq!(next(&mut state, *b"region-B"), addr(9010));
        // A new pass considers the new regions.
        assert_eq!(next(&mut state, *b"region-B"), addr(9010));
        assert_eq!(next(&mut state, *b"region-A"), addr(9011));
    }

    #[test]
    fn endpoint_retry_survives_first_observation() {
        let view = retry_view();
        let ann = &view.announcements[&Name(1)];
        let mut state = Connections::new(ann);
        let pinned = BTreeSet::new();
        let used = BTreeSet::new();
        let first = state.select_endpoint(ann, false, &pinned, &used).unwrap();
        state.advance_endpoint();
        assert!(state.observe(
            &view,
            Name(1),
            &PeeringConfig::default(),
            Instant::now(),
            1000
        ));
        assert_ne!(
            state
                .select_endpoint(ann, false, &pinned, &used)
                .unwrap()
                .addr,
            first.addr
        );
    }

    #[test]
    fn endpoint_retry_refresh_discards_old_order_and_dns_position() {
        let mut view = retry_view();
        let ann = &view.announcements[&Name(1)];
        let mut state = Connections::new(ann);
        let pinned = BTreeSet::from([endpoint_string(&addr(9010))]);
        let used = BTreeSet::from([*b"region-A"]);
        // A pin keeps the signed order, regardless of the occupied region.
        assert_eq!(
            state
                .select_endpoint(ann, true, &pinned, &used)
                .unwrap()
                .addr,
            addr(9010)
        );
        state.advance_endpoint();
        state.address_index = 1;
        let ann = view.announcements.get_mut(&Name(1)).unwrap();
        ann.seq += 1;
        ann.endpoints.truncate(1);
        ann.endpoints[0].addr = addr(9020);
        assert!(state.observe(
            &view,
            Name(1),
            &PeeringConfig::default(),
            Instant::now(),
            1000
        ));
        assert_eq!(state.address_index, 0);
        let ann = &view.announcements[&Name(1)];
        assert_eq!(
            state
                .select_endpoint(ann, true, &pinned, &used)
                .unwrap()
                .addr,
            addr(9020)
        );
    }

    #[test]
    fn region_tiebreak_preserves_author_priority_and_current_primary() {
        let a = BpEndpoint {
            addr: addr(9010),
            role: BpEndpointRole::Sentry,
            priority: 0,
            region_hint: *b"region-A",
            transport_flags: 1,
        };
        let b = BpEndpoint {
            addr: addr(9011),
            region_hint: *b"region-B",
            ..a.clone()
        };
        let backup = BpEndpoint {
            addr: addr(9012),
            priority: 1,
            region_hint: *b"region-C",
            ..a.clone()
        };
        let used = BTreeSet::from([a.region_hint]);
        let endpoints = [a, b, backup];
        let mut eligible = [0, 1, 2];
        prefer_regions(&mut eligible, &endpoints, None, &used);
        assert_eq!(eligible, [1, 0, 2]);
        prefer_regions(&mut eligible, &endpoints, Some(&endpoints[0].addr), &used);
        assert_eq!(eligible, [0, 1, 2]);
        prefer_regions(&mut eligible, &endpoints, Some(&endpoints[2].addr), &used);
        assert_eq!(eligible, [0, 1, 2]);
    }

    #[tokio::test]
    async fn make_before_break_checks_exact_target_and_preserves_old_on_failure() {
        let producer = Name(1);
        let cfg = PeeringConfig::default();
        let now = Instant::now();
        let mut view = View::default();
        view.active.insert(producer);
        let endpoint = BpEndpoint {
            addr: addr(9002),
            role: BpEndpointRole::Sentry,
            priority: 0,
            region_hint: [0; 8],
            transport_flags: 1,
        };
        view.announcements.insert(
            producer,
            BpEndpointAnnouncement {
                version: 1,
                producer,
                seq: 1,
                issued_at_ms: 1,
                ttl_ms: 5000,
                membership_epoch: 1,
                drain_old_after_ms: 1000,
                endpoints: vec![endpoint],
            },
        );
        let (old, old_rx) = link(9001);
        let (new, new_rx) = link(9002);
        let mut s = Connections {
            primary: Some(old),
            probe: Some(Probe {
                conn: new,
                deadline: now + Duration::from_secs(1),
                drain: Duration::from_secs(1),
            }),
            ..Default::default()
        };
        view.healthy.insert((producer, "127.0.0.1:9001".into()));
        s.observe(&view, producer, &cfg, now, 1000);
        assert!(s.probe.is_some() && !*old_rx.borrow());
        s.observe(&view, producer, &cfg, now + Duration::from_secs(2), 1000);
        assert!(*new_rx.borrow() && !*old_rx.borrow());
        let (replacement, _) = link(9002);
        s.probe = Some(Probe {
            conn: replacement,
            deadline: now + Duration::from_secs(5),
            drain: Duration::from_secs(1),
        });
        view.healthy.insert((producer, "127.0.0.1:9002".into()));
        s.observe(&view, producer, &cfg, now, 1000);
        assert_eq!(s.primary.as_ref().unwrap().addr.port(), 9002);
        assert!(!*old_rx.borrow());
        s.observe(&view, producer, &cfg, now + Duration::from_secs(2), 1000);
        assert!(*old_rx.borrow());
        assert!(announcement(&view, producer, 5001).is_none());
        let ann = view.announcements.get_mut(&producer).unwrap();
        ann.seq += 1;
        ann.endpoints[0].transport_flags |= 4;
        assert!(s.observe(&view, producer, &cfg, now, 1000));
        assert!(
            *s.primary.as_ref().unwrap().cancel.borrow(),
            "tightening retires the exact managed session"
        );
        view.active.remove(&producer);
        assert!(!s.observe(&view, producer, &cfg, now, 1000));
        view.active.insert(producer);
        view.announcements
            .get_mut(&producer)
            .unwrap()
            .endpoints
            .clear();
        assert!(!s.observe(&view, producer, &cfg, now, 1000));
    }
    #[tokio::test]
    async fn recipient_refresh_keeps_only_authorized_healthy_primary_within_lease_and_deadline() {
        let producer = Name(4);
        let now = Instant::now();
        let cfg = PeeringConfig {
            endpoint_refresh_grace_secs: 2,
            ..Default::default()
        };
        let (old, _) = link(9001);
        let (unverified, stop) = link(9002);
        let mut s = Connections {
            primary: Some(old),
            probe: Some(Probe {
                conn: unverified,
                deadline: now + Duration::from_secs(10),
                drain: Duration::ZERO,
            }),
            ..Default::default()
        };
        let mut view = View::default();
        view.active.insert(producer);
        view.healthy.insert((producer, "127.0.0.1:9001".into()));
        view.refresh_leases.insert(producer);
        assert!(s.observe(&view, producer, &cfg, now, 1000));
        assert!(*stop.borrow() && s.probe.is_none());
        assert!(s.observe(&view, producer, &cfg, now + Duration::from_secs(1), 2000));
        assert!(!s.observe(&view, producer, &cfg, now + Duration::from_secs(2), 3000));
        view.refresh_leases.clear();
        assert!(!s.observe(&view, producer, &cfg, now, 1000));
        view.refresh_leases.insert(producer);
        view.healthy.clear();
        assert!(!s.observe(&view, producer, &cfg, now, 1000));
    }
}
