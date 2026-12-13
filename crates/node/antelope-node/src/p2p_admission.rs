//! Per-host admission for inbound P2P connections.
//!
//! Every penalty the listener applies to a peer ends in closing its connection. Without a
//! memory of who was closed, the penalty costs the peer one TCP connect and one handshake,
//! and a single host can also hold every one of the listener's `max_peers` slots. This module
//! adds both missing limits:
//!
//! - a cap on simultaneous inbound connections per host, and
//! - a cooldown after a connection is closed for misbehavior, during which new connections
//!   from that host are refused at accept time, before any frame is read. The cooldown
//!   doubles with each further strike up to a maximum, and strikes are forgotten after a
//!   quiet period.
//!
//! A "host" is an IPv4 address or an IPv6 `/64`, since one IPv6 subscriber controls a whole
//! `/64`. Loopback is exempt by default: a remote party cannot originate from it, and local
//! multi-node test networks and same-host proxies connect many peers from it.
//!
//! Outbound sessions to configured peers are not affected.
//!
//! It also limits what a host's transactions may cost: see [`FailedTrxBudget`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default cap on simultaneous inbound connections from one host.
pub const DEFAULT_MAX_PEERS_PER_HOST: usize = 8;
/// Default cooldown after the first strike.
pub const DEFAULT_MISBEHAVIOR_COOLDOWN: Duration = Duration::from_secs(10);
/// Default upper bound of the cooldown. Strikes are forgotten once a host has gone twice this
/// long without a new one.
pub const DEFAULT_MISBEHAVIOR_COOLDOWN_MAX: Duration = Duration::from_secs(600);
/// Longest cooldown the limiter applies. Larger values are clamped, which also keeps every
/// deadline computed from them representable.
pub const MAX_MISBEHAVIOR_COOLDOWN: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Hosts remembered at once. Each entry is a few dozen bytes.
const MAX_TRACKED_HOSTS: usize = 4096;
/// Default chain-writer time one host's failing transactions may use in a burst.
pub const DEFAULT_FAILED_TRX_BURST: Duration = Duration::from_millis(250);
/// Default amount of that budget returned per second: 5% of the chain writer's time.
pub const DEFAULT_FAILED_TRX_REFILL_PER_SEC: Duration = Duration::from_millis(50);
/// Largest burst or refill accepted. Larger values are clamped, which keeps the bucket
/// arithmetic in range.
pub const MAX_FAILED_TRX_BUDGET: Duration = Duration::from_secs(3600);

/// Limits applied by [`InboundAdmission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundAdmissionConfig {
    /// Simultaneous inbound connections allowed from one host (`0` = no cap).
    pub max_peers_per_host: usize,
    /// Cooldown after the first strike (`0` = no cooldown).
    pub cooldown: Duration,
    /// Upper bound of the doubling cooldown. A host's strikes are cleared once it has gone
    /// twice this long without a new one, so the longest cooldown is always followed by an
    /// equally long period on probation.
    pub cooldown_max: Duration,
    /// Apply the limits to loopback addresses too.
    pub limit_loopback: bool,
    /// Chain-writer time one host's gossiped transactions may use in a burst without being
    /// queued (`0` = no limit). Hosts with no queued transaction share four times this
    /// between them. See [`FailedTrxBudget`].
    pub failed_trx_burst: Duration,
    /// How much of [`Self::failed_trx_burst`] returns per second. The shared budget gets
    /// five times this.
    pub failed_trx_refill_per_sec: Duration,
}

impl Default for InboundAdmissionConfig {
    fn default() -> Self {
        Self {
            max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
            cooldown: DEFAULT_MISBEHAVIOR_COOLDOWN,
            cooldown_max: DEFAULT_MISBEHAVIOR_COOLDOWN_MAX,
            limit_loopback: false,
            failed_trx_burst: DEFAULT_FAILED_TRX_BURST,
            failed_trx_refill_per_sec: DEFAULT_FAILED_TRX_REFILL_PER_SEC,
        }
    }
}

/// Why an inbound connection was refused at accept time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The host already holds `max_peers_per_host` connections.
    HostLimit,
    /// The host was recently closed for misbehavior.
    CoolingDown,
}

/// The unit the limits are keyed on: an IPv4 address or an IPv6 `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct HostKey(IpAddr);

impl HostKey {
    pub(crate) fn new(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self(IpAddr::V6(Ipv6Addr::new(
                    s[0], s[1], s[2], s[3], 0, 0, 0, 0,
                )))
            }
            v4 @ IpAddr::V4(_) => Self(v4),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Strikes {
    count: u32,
    /// Start of the current cooldown, i.e. the time of the last strike.
    last: Instant,
    /// New connections are refused until this instant.
    until: Instant,
}

#[derive(Default)]
struct State {
    active: HashMap<HostKey, usize>,
    strikes: HashMap<HostKey, Strikes>,
}

/// Shared per-listener admission state. Each listener has its own: a host cooling down on
/// one listener of a node is not refused by another.
pub(crate) struct InboundAdmission {
    cfg: InboundAdmissionConfig,
    state: Mutex<State>,
}

/// One admitted inbound connection. Dropping it frees the host's slot.
pub(crate) struct HostSlot {
    admission: Arc<InboundAdmission>,
    /// `None` for an exempt address.
    key: Option<HostKey>,
    /// Set by the first strike, so a connection is struck at most once.
    struck: Arc<AtomicBool>,
}

/// Starts the cooldown of the host a connection came from. Unlike [`HostSlot`] it can be
/// cloned and outlives the connection: whoever reaches a verdict on the connection records
/// the strike, whether or not the connection is still open by then. The peer chooses when
/// its socket closes, so the strike must not depend on the connection task noticing.
#[derive(Clone)]
pub(crate) struct HostPenalty {
    admission: Arc<InboundAdmission>,
    key: Option<HostKey>,
    struck: Arc<AtomicBool>,
}

impl std::fmt::Debug for HostPenalty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostPenalty")
            .field("exempt", &self.key.is_none())
            .field("struck", &self.struck.load(Ordering::Acquire))
            .finish()
    }
}

impl InboundAdmission {
    pub(crate) fn new(mut cfg: InboundAdmissionConfig) -> Arc<Self> {
        cfg.cooldown = cfg.cooldown.min(MAX_MISBEHAVIOR_COOLDOWN);
        cfg.cooldown_max = cfg.cooldown_max.min(MAX_MISBEHAVIOR_COOLDOWN);
        Arc::new(Self {
            cfg,
            state: Mutex::new(State::default()),
        })
    }

    fn key(&self, ip: IpAddr) -> Option<HostKey> {
        (self.cfg.limit_loopback || !ip.to_canonical().is_loopback()).then(|| HostKey::new(ip))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Admits or refuses a connection that was just accepted from `ip`.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<HostSlot, Refusal> {
        self.admit_at(ip, Instant::now())
    }

    fn admit_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<HostSlot, Refusal> {
        let Some(key) = self.key(ip) else {
            return Ok(HostSlot {
                admission: Arc::clone(self),
                key: None,
                struck: Arc::default(),
            });
        };
        let mut state = self.lock();
        if state.strikes.get(&key).is_some_and(|s| now < s.until) {
            return Err(Refusal::CoolingDown);
        }
        let open = state.active.get(&key).copied().unwrap_or(0);
        if self.cfg.max_peers_per_host != 0 && open >= self.cfg.max_peers_per_host {
            return Err(Refusal::HostLimit);
        }
        *state.active.entry(key).or_insert(0) += 1;
        Ok(HostSlot {
            admission: Arc::clone(self),
            key: Some(key),
            struck: Arc::default(),
        })
    }

    fn strike_at(&self, key: HostKey, now: Instant) {
        if self.cfg.cooldown.is_zero() {
            return;
        }
        let max = self.cfg.cooldown_max.max(self.cfg.cooldown);
        let forget_after = max.saturating_mul(2);
        let mut state = self.lock();
        if !state.strikes.contains_key(&key) && state.strikes.len() >= MAX_TRACKED_HOSTS {
            // Forget hosts whose strikes have lapsed; failing that, the one whose cooldown
            // ends soonest. A party with thousands of hosts is not slowed by this table anyway.
            state
                .strikes
                .retain(|_, s| now.saturating_duration_since(s.last) < forget_after);
            if state.strikes.len() >= MAX_TRACKED_HOSTS
                && let Some(oldest) = state
                    .strikes
                    .iter()
                    .min_by_key(|(_, s)| s.until)
                    .map(|(k, _)| *k)
            {
                state.strikes.remove(&oldest);
            }
        }
        let entry = state.strikes.entry(key).or_insert(Strikes {
            count: 0,
            last: now,
            until: now,
        });
        if now.saturating_duration_since(entry.last) >= forget_after {
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        // base * 2^(count-1), saturating at `max`.
        let shift = entry.count.saturating_sub(1).min(31);
        let cooldown = self
            .cfg
            .cooldown
            .checked_mul(1u32 << shift)
            .map_or(max, |d| d.min(max));
        entry.last = now;
        // `cooldown` is at most [`MAX_MISBEHAVIOR_COOLDOWN`]; a clock that still cannot
        // represent the deadline keeps the previous one.
        entry.until = now.checked_add(cooldown).unwrap_or(entry.until);
    }

    #[cfg(test)]
    fn tracked_hosts(&self) -> (usize, usize) {
        let state = self.lock();
        (state.active.len(), state.strikes.len())
    }
}

impl HostSlot {
    /// Records that this connection is being closed for misbehavior. New connections from its
    /// host are refused for the cooldown. Connections already open are not touched.
    pub(crate) fn penalize(&self) {
        self.penalize_at(Instant::now());
    }

    fn penalize_at(&self, now: Instant) {
        self.penalty().penalize_at(now);
    }

    /// A handle that can record this connection's strike from elsewhere, and after the
    /// connection is gone.
    pub(crate) fn penalty(&self) -> HostPenalty {
        HostPenalty {
            admission: Arc::clone(&self.admission),
            key: self.key,
            struck: Arc::clone(&self.struck),
        }
    }
}

impl HostPenalty {
    /// Records the connection's strike. Later calls for the same connection, through this or
    /// any other handle, do nothing.
    pub(crate) fn penalize(&self) {
        self.penalize_at(Instant::now());
    }

    fn penalize_at(&self, now: Instant) {
        if let Some(key) = self.key
            && !self.struck.swap(true, Ordering::AcqRel)
        {
            self.admission.strike_at(key, now);
        }
    }
}

impl Drop for HostSlot {
    fn drop(&mut self) {
        let Some(key) = self.key else {
            return;
        };
        let mut state = self.admission.lock();
        if let Some(active) = state.active.get_mut(&key) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                state.active.remove(&key);
            }
        }
    }
}

/// Limits the chain-writer time that gossiped transactions can use without anyone being
/// billed for it.
///
/// A gossiped transaction is executed on the chain writer before it is queued or relayed. One
/// that fails, or that executes and is then not queued, is billed to nobody, so without a
/// limit a peer can keep the writer busy with transactions built to run for their whole time
/// budget and then fail, at no cost to itself.
///
/// Each host has a token bucket of writer time. A transaction that is not queued takes the
/// time it ran out of it; one that is queued, and a duplicate, take nothing. While a host's
/// bucket is empty its transactions are dropped before signature recovery and execution. A
/// transaction that is admitted gets what its sender has left as its hard deadline. That
/// deadline is checked before each action and before a contract is compiled, and enforced
/// inside contract execution. Waiting for the out-of-process compiler stops at it too. A
/// compilation on the writer thread itself (every engine but `cranelift`) is not
/// interrupted once started, so a sender can overdraw by one of those. What it overdraws
/// stays as debt in its bucket. The buckets refill at a fixed rate.
///
/// The charge is the time spent, not a count, because an honest peer does relay
/// transactions that fail here: one that depends on a transaction this node has not seen
/// yet, or any transaction while this node is behind. Those fail early and cost little. A
/// transaction built to waste time costs a lot.
///
/// A sender that keeps changing address would get a full bucket each time, so hosts with no
/// record also share one node-wide bucket, and are refused while it is empty. A host gets a
/// record by delivering transactions that are queued: the time those ran is its credit. Its
/// unqueued time is set against that credit before it touches the node-wide bucket, and
/// while that bucket is empty the host is admitted for as much as its credit and no more.
/// A peer whose transactions are mostly good is therefore not refused because of what
/// other hosts send.
///
/// Credit says that a host delivered useful transactions, not that it paid for them:
/// relaying other people's transactions first earns it too. So a host's credit is at most
/// one burst, and unused credit halves every [`CREDIT_HALF_LIFE`], which keeps the credit
/// that can be held at one time in proportion to what the node queued lately.
///
/// While the node-wide bucket is empty, a host with no credit has to wait for it.
/// Transactions from configured outbound peers and from the HTTP API are not limited here.
///
/// Hosts are keyed as in [`InboundAdmission`], and loopback is exempt unless configured.
/// A node has one limiter for all its listeners, since they feed the same chain writer.
#[derive(Debug)]
pub(crate) struct FailedTrxBudget {
    host: BucketLimits,
    total: BucketLimits,
    limit_loopback: bool,
    /// Only hosts whose bucket is not full. A host absent from the map has a full bucket.
    hosts: HashMap<HostKey, TrxBucket>,
    /// The bucket shared by the hosts that have no credit.
    shared: TrxBucket,
    /// Per host, the writer time of its queued transactions that has neither been set
    /// against its unqueued ones nor decayed yet. Only hosts with some.
    credits: HashMap<HostKey, Credit>,
}

/// The node-wide burst, as a multiple of one host's.
const FAILED_TRX_TOTAL_BURST_FACTOR: i64 = 4;
/// The node-wide refill, as a multiple of one host's: with the default 5% per host, a
/// quarter of the chain writer for all hosts together.
const FAILED_TRX_TOTAL_REFILL_FACTOR: i64 = 5;

#[derive(Debug, Clone, Copy)]
struct BucketLimits {
    burst_us: i64,
    refill_us_per_sec: i64,
}

#[derive(Debug, Clone, Copy)]
struct TrxBucket {
    /// Writer time left, in microseconds. Negative after a transaction that cost more than
    /// was left.
    tokens_us: i64,
    /// Instant up to which the refill has been credited.
    refilled_at: Instant,
    /// The part of a token earned up to `refilled_at` and not credited yet, in billionths.
    carry: u32,
}

impl TrxBucket {
    /// Credits the refill for the time since the bucket was last refilled. The fraction of
    /// a token that an interval earns is carried to the next one, so many short intervals
    /// refill exactly as much as one long one, whatever the rate.
    fn refill(&mut self, limits: BucketLimits, now: Instant) {
        let elapsed_ns = now.saturating_duration_since(self.refilled_at).as_nanos();
        if elapsed_ns == 0 {
            return;
        }
        self.refilled_at = now;
        let earned = elapsed_ns
            .saturating_mul(limits.refill_us_per_sec as u128)
            .saturating_add(u128::from(self.carry));
        let added = i64::try_from(earned / 1_000_000_000).unwrap_or(i64::MAX);
        self.carry = (earned % 1_000_000_000) as u32;
        self.tokens_us = self.tokens_us.saturating_add(added);
        if self.tokens_us >= limits.burst_us {
            self.tokens_us = limits.burst_us;
            self.carry = 0;
        }
    }

    /// Takes `spent_us` out. One transaction is bounded by its hard deadline, so the debt is
    /// too; the floor only keeps the arithmetic in range.
    fn take(&mut self, spent_us: i64) {
        self.tokens_us = self
            .tokens_us
            .saturating_sub(spent_us)
            .max(-(MAX_FAILED_TRX_BUDGET.as_micros() as i64));
    }
}

/// Time after which a host's unused credit halves.
const CREDIT_HALF_LIFE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct Credit {
    /// Microseconds of writer time.
    us: i64,
    /// Instant up to which the decay has been applied.
    halved_at: Instant,
}

impl Credit {
    fn decay(&mut self, now: Instant) {
        let half_life = CREDIT_HALF_LIFE.as_secs();
        let halvings = now.saturating_duration_since(self.halved_at).as_secs() / half_life;
        if halvings >= 63 {
            self.us = 0;
            self.halved_at = now;
        } else if halvings > 0 {
            self.us >>= halvings;
            self.halved_at += Duration::from_secs(halvings * half_life);
        }
    }
}

/// What [`FailedTrxBudget::admit`] decided for one transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrxAdmission {
    /// The sender is exempt or the limit is off.
    Unlimited,
    /// Execute it, for no longer than this: what its sender has left.
    Within(Duration),
    /// Drop it: the host's budget, or the node's, is used up.
    Refused,
}

impl FailedTrxBudget {
    pub(crate) fn new(cfg: InboundAdmissionConfig) -> Self {
        let micros = |d: Duration| {
            i64::try_from(d.min(MAX_FAILED_TRX_BUDGET).as_micros()).unwrap_or(i64::MAX)
        };
        let host = BucketLimits {
            burst_us: micros(cfg.failed_trx_burst),
            // A zero refill would lock a host out for good; the smallest step is used instead.
            refill_us_per_sec: micros(cfg.failed_trx_refill_per_sec).max(1),
        };
        let total = BucketLimits {
            burst_us: host.burst_us.saturating_mul(FAILED_TRX_TOTAL_BURST_FACTOR),
            refill_us_per_sec: host
                .refill_us_per_sec
                .saturating_mul(FAILED_TRX_TOTAL_REFILL_FACTOR),
        };
        Self {
            host,
            total,
            limit_loopback: cfg.limit_loopback,
            hosts: HashMap::new(),
            shared: TrxBucket {
                tokens_us: total.burst_us,
                refilled_at: Instant::now(),
                carry: 0,
            },
            credits: HashMap::new(),
        }
    }

    fn key(&self, ip: IpAddr) -> Option<HostKey> {
        (self.host.burst_us > 0 && (self.limit_loopback || !ip.to_canonical().is_loopback()))
            .then(|| HostKey::new(ip))
    }

    /// Decides whether a transaction from `ip` may be executed now.
    pub(crate) fn admit(&mut self, ip: IpAddr) -> TrxAdmission {
        self.admit_at(ip, Instant::now())
    }

    fn admit_at(&mut self, ip: IpAddr, now: Instant) -> TrxAdmission {
        let Some(key) = self.key(ip) else {
            return TrxAdmission::Unlimited;
        };
        let host_left = match self.hosts.get(&key).copied() {
            None => self.host.burst_us,
            Some(mut bucket) => {
                bucket.refill(self.host, now);
                if bucket.tokens_us >= self.host.burst_us {
                    self.hosts.remove(&key);
                } else {
                    self.hosts.insert(key, bucket);
                }
                bucket.tokens_us
            }
        };
        // Hosts with no credit share the node-wide bucket. A host with credit may go beyond
        // that bucket by its credit, and by no more.
        let credit = self.credit_left(&key, now);
        self.shared.refill(self.total, now);
        let left = host_left.min(self.shared.tokens_us.max(0).saturating_add(credit));
        match u64::try_from(left) {
            Ok(left @ 1..) => TrxAdmission::Within(Duration::from_micros(left)),
            _ => TrxAdmission::Refused,
        }
    }

    /// Records `ran`, the chain-writer time of a transaction from `ip` that was queued, as
    /// credit of that host. A host's credit is at most one burst.
    pub(crate) fn credit(&mut self, ip: IpAddr, ran: Duration) {
        self.credit_at(ip, ran, Instant::now());
    }

    fn credit_at(&mut self, ip: IpAddr, ran: Duration, now: Instant) {
        let Some(key) = self.key(ip) else {
            return;
        };
        let ran_us = Self::whole_micros(ran);
        if ran_us == 0 {
            return;
        }
        let held = self.credit_left(&key, now);
        if held == 0 && self.credits.len() >= MAX_TRACKED_HOSTS {
            // Full. Credit that has decayed away goes first; if every host still has some,
            // the one with the least gives way, so that hosts with a long record cannot be
            // pushed out by ones that have barely any.
            self.credits.retain(|_, credit| {
                credit.decay(now);
                credit.us > 0
            });
            if self.credits.len() >= MAX_TRACKED_HOSTS {
                let least = self.credits.iter().min_by_key(|(_, credit)| credit.us);
                if let Some((&least, _)) = least {
                    self.credits.remove(&least);
                }
            }
        }
        let credit = self.credits.entry(key).or_insert(Credit {
            us: 0,
            halved_at: now,
        });
        credit.us = held.saturating_add(ran_us).min(self.host.burst_us);
    }

    /// The credit a host has at `now`, after decay. Forgets a host whose credit is gone.
    fn credit_left(&mut self, key: &HostKey, now: Instant) -> i64 {
        let Some(credit) = self.credits.get_mut(key) else {
            return 0;
        };
        credit.decay(now);
        let left = credit.us;
        if left <= 0 {
            self.credits.remove(key);
        }
        left.max(0)
    }

    /// A duration in microseconds, rounded up so that any time at all counts.
    fn whole_micros(d: Duration) -> i64 {
        let us = d.min(MAX_FAILED_TRX_BUDGET).as_nanos().div_ceil(1_000);
        i64::try_from(us).unwrap_or(i64::MAX)
    }

    /// Takes `spent`, the chain-writer time used by a transaction from `ip` that was not
    /// queued, out of the host's bucket, and out of its credit or else the node's bucket.
    pub(crate) fn charge(&mut self, ip: IpAddr, spent: Duration) {
        self.charge_at(ip, spent, Instant::now());
    }

    fn charge_at(&mut self, ip: IpAddr, spent: Duration, now: Instant) {
        let Some(key) = self.key(ip) else {
            return;
        };
        let spent_us = Self::whole_micros(spent);
        if spent_us == 0 {
            return;
        }
        let held = self.credit_left(&key, now);
        let covered = held.min(spent_us);
        if covered == held {
            self.credits.remove(&key);
        } else if let Some(credit) = self.credits.get_mut(&key) {
            credit.us -= covered;
        }
        if spent_us > covered {
            self.shared.refill(self.total, now);
            self.shared.take(spent_us - covered);
        }
        let mut bucket = match self.hosts.get(&key).copied() {
            Some(mut bucket) => {
                bucket.refill(self.host, now);
                bucket
            }
            None => {
                self.make_room(now);
                TrxBucket {
                    tokens_us: self.host.burst_us,
                    refilled_at: now,
                    carry: 0,
                }
            }
        };
        bucket.take(spent_us);
        self.hosts.insert(key, bucket);
    }

    /// Keeps the table bounded before a new host is added: forgets hosts whose bucket has
    /// refilled, and if it is still full, the host closest to that. What a forgotten host
    /// used stays charged to its credit or the node-wide bucket.
    fn make_room(&mut self, now: Instant) {
        if self.hosts.len() < MAX_TRACKED_HOSTS {
            return;
        }
        let limits = self.host;
        let mut refilled: Vec<(HostKey, TrxBucket)> = self
            .hosts
            .drain()
            .map(|(key, mut bucket)| {
                bucket.refill(limits, now);
                (key, bucket)
            })
            .filter(|(_, bucket)| bucket.tokens_us < limits.burst_us)
            .collect();
        if refilled.len() >= MAX_TRACKED_HOSTS {
            refilled.sort_by_key(|(_, bucket)| bucket.tokens_us);
            refilled.truncate(MAX_TRACKED_HOSTS - 1);
        }
        self.hosts.extend(refilled);
    }

    #[cfg(test)]
    fn admits_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.admit_at(ip, now) != TrxAdmission::Refused
    }

    #[cfg(test)]
    fn tracked_hosts(&self) -> usize {
        self.hosts.len()
    }

    #[cfg(test)]
    fn is_tracked(&self, ip: IpAddr) -> bool {
        self.hosts.contains_key(&HostKey::new(ip))
    }

    #[cfg(test)]
    fn credit_of(&self, ip: IpAddr) -> Duration {
        let credit = self.credits.get(&HostKey::new(ip)).map_or(0, |c| c.us);
        Duration::from_micros(credit as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> InboundAdmissionConfig {
        InboundAdmissionConfig {
            max_peers_per_host: 2,
            cooldown: Duration::from_secs(10),
            cooldown_max: Duration::from_secs(80),
            limit_loopback: false,
            failed_trx_burst: Duration::from_millis(100),
            failed_trx_refill_per_sec: Duration::from_millis(10),
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn host_cap_counts_open_connections_and_frees_on_drop() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let first = a.admit(host).unwrap();
        let _second = a.admit(host).unwrap();
        assert_eq!(a.admit(host).err(), Some(Refusal::HostLimit));
        // Another host is unaffected.
        let _other = a.admit(ip("203.0.113.8")).unwrap();
        drop(first);
        assert!(a.admit(host).is_ok());
    }

    #[test]
    fn zero_cap_means_no_cap() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            max_peers_per_host: 0,
            ..cfg()
        });
        let slots: Vec<_> = (0..100)
            .map(|_| a.admit(ip("203.0.113.7")).unwrap())
            .collect();
        assert_eq!(slots.len(), 100);
    }

    #[test]
    fn ipv6_hosts_share_a_slash_64_and_v4_mapped_is_v4() {
        let a = InboundAdmission::new(cfg());
        let _one = a.admit(ip("2001:db8:1:2::1")).unwrap();
        let _two = a.admit(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")).unwrap();
        assert_eq!(
            a.admit(ip("2001:db8:1:2:aaaa::9")).err(),
            Some(Refusal::HostLimit)
        );
        assert!(a.admit(ip("2001:db8:1:3::1")).is_ok());

        let _m1 = a.admit(ip("::ffff:198.51.100.4")).unwrap();
        let _m2 = a.admit(ip("198.51.100.4")).unwrap();
        assert_eq!(
            a.admit(ip("::ffff:198.51.100.4")).err(),
            Some(Refusal::HostLimit)
        );
    }

    #[test]
    fn loopback_is_exempt_unless_configured() {
        let a = InboundAdmission::new(cfg());
        let slots: Vec<_> = (0..10).map(|_| a.admit(ip("127.0.0.1")).unwrap()).collect();
        slots[0].penalize();
        assert!(a.admit(ip("::1")).is_ok());
        assert!(a.admit(ip("127.0.0.1")).is_ok());
        assert_eq!(a.tracked_hosts(), (0, 0));

        let strict = InboundAdmission::new(InboundAdmissionConfig {
            limit_loopback: true,
            ..cfg()
        });
        let slot = strict.admit(ip("127.0.0.1")).unwrap();
        slot.penalize();
        assert_eq!(
            strict.admit(ip("127.0.0.1")).err(),
            Some(Refusal::CoolingDown)
        );
    }

    #[test]
    fn cooldown_doubles_to_the_maximum_and_lapses_after_a_quiet_period() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        let secs = Duration::from_secs;

        // Strike 1: 10 s.
        a.admit_at(host, t0).unwrap().penalize_at(t0);
        assert_eq!(
            a.admit_at(host, t0 + secs(9)).err(),
            Some(Refusal::CoolingDown)
        );
        // Strike 2 on the first reconnect: 20 s.
        let t1 = t0 + secs(10);
        a.admit_at(host, t1).unwrap().penalize_at(t1);
        assert_eq!(
            a.admit_at(host, t1 + secs(19)).err(),
            Some(Refusal::CoolingDown)
        );
        // Strikes 3, 4, 5: 40 s, 80 s, then capped at 80 s.
        let mut t = t1 + secs(20);
        for expected in [40, 80, 80] {
            a.admit_at(host, t).unwrap().penalize_at(t);
            assert_eq!(
                a.admit_at(host, t + secs(expected - 1)).err(),
                Some(Refusal::CoolingDown)
            );
            t += secs(expected);
            assert!(a.admit_at(host, t).is_ok());
        }
        // A strike once the host has been quiet for twice the maximum starts again at 10 s.
        let later = t + secs(80);
        a.admit_at(host, later).unwrap().penalize_at(later);
        assert_eq!(
            a.admit_at(host, later + secs(9)).err(),
            Some(Refusal::CoolingDown)
        );
        assert!(a.admit_at(host, later + secs(10)).is_ok());
    }

    #[test]
    fn a_cooling_host_is_refused_before_the_cap_is_considered_and_others_are_not() {
        let a = InboundAdmission::new(cfg());
        let (bad, good) = (ip("203.0.113.7"), ip("203.0.113.8"));
        let open = a.admit(bad).unwrap();
        a.admit(bad).unwrap().penalize();
        // The connection that is still open stays; only new ones are refused.
        assert_eq!(a.admit(bad).err(), Some(Refusal::CoolingDown));
        assert!(a.admit(good).is_ok());
        drop(open);
        assert_eq!(a.admit(bad).err(), Some(Refusal::CoolingDown));
    }

    #[test]
    fn zero_cooldown_disables_strikes() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            cooldown: Duration::ZERO,
            ..cfg()
        });
        a.admit(ip("203.0.113.7")).unwrap().penalize();
        assert!(a.admit(ip("203.0.113.7")).is_ok());
    }

    #[test]
    fn a_strike_recorded_after_the_connection_closed_still_cools_the_host() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let slot = a.admit(host).unwrap();
        let penalty = slot.penalty();
        drop(slot);
        assert_eq!(a.tracked_hosts(), (0, 0));
        penalty.penalize();
        assert_eq!(a.admit(host).err(), Some(Refusal::CoolingDown));
    }

    #[test]
    fn a_connection_is_struck_once_however_many_handles_report_it() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        let slot = a.admit_at(host, t0).unwrap();
        let penalty = slot.penalty();
        slot.penalize_at(t0);
        penalty.penalize_at(t0);
        penalty.clone().penalize_at(t0);
        drop(slot);
        // One strike: the base cooldown, not a doubled one.
        let after_base = t0 + Duration::from_secs(10);
        assert!(a.admit_at(host, after_base).is_ok());
    }

    #[test]
    fn extreme_cooldowns_are_clamped_and_do_not_overflow() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            max_peers_per_host: 0,
            cooldown: Duration::MAX,
            cooldown_max: Duration::MAX,
            limit_loopback: false,
            ..cfg()
        });
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        for _ in 0..40 {
            a.admit_at(host, t0).map(|s| s.penalize_at(t0)).ok();
        }
        a.strike_at(HostKey::new(host), t0);
        assert_eq!(a.admit_at(host, t0).err(), Some(Refusal::CoolingDown));
        let lapsed = t0 + MAX_MISBEHAVIOR_COOLDOWN;
        assert!(a.admit_at(host, lapsed).is_ok());
        // Fill the table so the eviction path runs with the same limits.
        for i in 0..(MAX_TRACKED_HOSTS as u32 + 2) {
            let other = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            a.strike_at(HostKey::new(other), t0);
        }
        assert!(a.tracked_hosts().1 <= MAX_TRACKED_HOSTS);
    }

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn failed_transactions_use_up_a_host_budget_which_then_refills() {
        // 100 ms burst, 10 ms returned per second.
        let mut b = FailedTrxBudget::new(cfg());
        let host = ip("203.0.113.7");
        let other = ip("203.0.113.8");
        let t0 = Instant::now();
        assert!(b.admits_at(host, t0), "a host never charged is admitted");

        b.charge_at(host, 60 * MS, t0);
        assert!(b.admits_at(host, t0), "40 ms left");
        b.charge_at(host, 60 * MS, t0);
        assert!(!b.admits_at(host, t0), "20 ms over");
        assert!(b.admits_at(other, t0), "another host is unaffected");

        assert!(
            !b.admits_at(host, t0 + Duration::from_secs(1)),
            "10 ms over"
        );
        assert!(
            !b.admits_at(host, t0 + Duration::from_secs(2)),
            "exactly empty is not admitted"
        );
        assert!(
            b.admits_at(host, t0 + Duration::from_millis(2_100)),
            "1 ms left"
        );

        // A further failure is charged against what has refilled, not against a full bucket.
        b.charge_at(host, 5 * MS, t0 + Duration::from_millis(2_100));
        assert!(!b.admits_at(host, t0 + Duration::from_millis(2_100)));

        // Left alone it refills to the burst and no further, and is then forgotten.
        assert!(b.admits_at(host, t0 + Duration::from_secs(3_600)));
        assert_eq!(b.tracked_hosts(), 0);
        b.charge_at(host, 100 * MS, t0 + Duration::from_secs(3_600));
        assert!(
            !b.admits_at(host, t0 + Duration::from_secs(3_600)),
            "an hour idle banks one burst, not an hour of refill"
        );
    }

    #[test]
    fn one_expensive_failure_keeps_a_host_out_for_as_long_as_it_cost() {
        let mut b = FailedTrxBudget::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        // 2 s of writer time against a 100 ms burst refilled at 10 ms per second: 1.9 s of
        // debt, so 190 s until the bucket is back at zero.
        b.charge_at(host, Duration::from_secs(2), t0);
        assert!(!b.admits_at(host, t0 + Duration::from_secs(190)));
        assert!(b.admits_at(host, t0 + Duration::from_secs(191)));
    }

    #[test]
    fn free_outcomes_cost_nothing_and_any_measured_time_costs_something() {
        let mut b = FailedTrxBudget::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        // A duplicate, or a transaction rejected before execution, reports no time.
        for _ in 0..10_000 {
            b.charge_at(host, Duration::ZERO, t0);
        }
        assert_eq!(b.tracked_hosts(), 0);
        assert!(b.admits_at(host, t0));
        // Time below one microsecond is still charged, as one microsecond.
        b.charge_at(host, Duration::from_nanos(1), t0);
        assert_eq!(b.tracked_hosts(), 1);
    }

    #[test]
    fn refill_does_not_depend_on_how_often_the_bucket_is_checked() {
        let mut often = FailedTrxBudget::new(cfg());
        let mut once = FailedTrxBudget::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        often.charge_at(host, 150 * MS, t0);
        once.charge_at(host, 150 * MS, t0);
        // 50 ms of debt needs 5 s. Checked every 37 microseconds, each interval credits less
        // than one microsecond on its own.
        let mut t = t0;
        let end = t0 + Duration::from_millis(5_001);
        while t < end {
            assert!(!often.admits_at(host, t), "still in debt at {:?}", t - t0);
            t += Duration::from_micros(37_000);
        }
        assert!(!once.admits_at(host, t0 + Duration::from_secs(5)));
        assert!(once.admits_at(host, t0 + Duration::from_millis(5_101)));
        assert!(often.admits_at(host, t0 + Duration::from_millis(5_101)));
    }

    #[test]
    fn refill_is_exact_at_a_rate_that_does_not_divide_evenly() {
        // 60 ms per second is one token every 16.67 microseconds.
        let uneven = InboundAdmissionConfig {
            failed_trx_refill_per_sec: 60 * MS,
            ..cfg()
        };
        let mut often = FailedTrxBudget::new(uneven);
        let mut once = FailedTrxBudget::new(uneven);
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        often.charge_at(host, 50 * MS, t0);
        once.charge_at(host, 50 * MS, t0);
        let step = Duration::from_nanos(3_333);
        let mut t = t0;
        for _ in 0..3_000 {
            t += step;
            often.admit_at(host, t);
        }
        // 9.999 ms at 60 ms per second is 599.94 tokens: 599 whole ones on top of 50 ms.
        assert_eq!(
            once.admit_at(host, t),
            TrxAdmission::Within(Duration::from_micros(50_599))
        );
        assert_eq!(often.admit_at(host, t), once.admit_at(host, t));
    }

    #[test]
    fn stale_credit_gives_way_before_an_active_host() {
        let mut b = FailedTrxBudget::new(cfg());
        let t0 = Instant::now();
        // The table is one short of full with hosts that earned a lot and then went quiet.
        for i in 0..(MAX_TRACKED_HOSTS as u32 - 1) {
            let host = IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + i));
            b.credit_at(host, 50 * MS, t0);
        }
        // Half an hour later their credit has decayed away. An active host has a little.
        let later = t0 + Duration::from_secs(1_800);
        let relay = ip("203.0.113.7");
        b.credit_at(relay, MS, later);
        assert_eq!(b.credits.len(), MAX_TRACKED_HOSTS);
        b.credit_at(ip("203.0.113.8"), MS, later);
        assert_eq!(b.credit_of(relay), MS, "the active host keeps its credit");
        assert_eq!(b.credits.len(), 2, "the stale records are the ones dropped");
    }

    #[test]
    fn failed_transaction_budget_keys_hosts_like_admission_and_exempts_loopback() {
        let t0 = Instant::now();
        let mut b = FailedTrxBudget::new(cfg());
        // One IPv6 /64 is one host; a v4-mapped address is its IPv4 host.
        b.charge_at(ip("2001:db8:1:2::1"), 120 * MS, t0);
        assert!(!b.admits_at(ip("2001:db8:1:2:ffff::9"), t0));
        assert!(b.admits_at(ip("2001:db8:1:3::1"), t0));
        b.charge_at(ip("198.51.100.4"), 120 * MS, t0);
        assert!(!b.admits_at(ip("::ffff:198.51.100.4"), t0));

        b.charge_at(ip("127.0.0.1"), Duration::from_secs(60), t0);
        b.charge_at(ip("::1"), Duration::from_secs(60), t0);
        assert!(b.admits_at(ip("127.0.0.1"), t0), "loopback is exempt");
        assert!(b.admits_at(ip("::1"), t0));

        let mut strict = FailedTrxBudget::new(InboundAdmissionConfig {
            limit_loopback: true,
            ..cfg()
        });
        strict.charge_at(ip("127.0.0.1"), 200 * MS, t0);
        assert!(!strict.admits_at(ip("127.0.0.1"), t0));
    }

    #[test]
    fn zero_budget_turns_the_limit_off_and_extreme_settings_do_not_overflow() {
        let t0 = Instant::now();
        let host = ip("203.0.113.7");
        let mut off = FailedTrxBudget::new(InboundAdmissionConfig {
            failed_trx_burst: Duration::ZERO,
            ..cfg()
        });
        off.charge_at(host, Duration::from_secs(3_600), t0);
        assert!(off.admits_at(host, t0));
        assert_eq!(off.tracked_hosts(), 0);

        let mut huge = FailedTrxBudget::new(InboundAdmissionConfig {
            failed_trx_burst: Duration::MAX,
            failed_trx_refill_per_sec: Duration::MAX,
            ..cfg()
        });
        huge.charge_at(host, Duration::MAX, t0);
        huge.charge_at(host, Duration::MAX, t0);
        assert!(!huge.admits_at(host, t0));
        assert!(huge.admits_at(host, t0 + Duration::from_secs(30 * 24 * 3_600)));

        // A zero refill is raised to the smallest step instead of locking a host out for good.
        let mut slow = FailedTrxBudget::new(InboundAdmissionConfig {
            failed_trx_burst: Duration::from_micros(10),
            failed_trx_refill_per_sec: Duration::ZERO,
            ..cfg()
        });
        slow.charge_at(host, Duration::from_micros(10), t0);
        assert!(!slow.admits_at(host, t0));
        assert!(slow.admits_at(host, t0 + Duration::from_secs(1)));
    }

    #[test]
    fn failed_transaction_table_is_bounded_and_keeps_the_hosts_deepest_in_debt() {
        let mut b = FailedTrxBudget::new(cfg());
        let t0 = Instant::now();
        let debtor = ip("203.0.113.7");
        b.charge_at(debtor, Duration::from_secs(5), t0);
        for i in 0..(MAX_TRACKED_HOSTS as u32 + 500) {
            let host = IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + i));
            b.charge_at(host, 101 * MS, t0);
        }
        assert!(b.tracked_hosts() <= MAX_TRACKED_HOSTS);
        assert!(
            b.is_tracked(debtor),
            "the deepest debt is not the one evicted"
        );

        // Hosts whose bucket has refilled are dropped first.
        let later = t0 + Duration::from_secs(60);
        b.charge_at(ip("192.0.2.1"), MS, later);
        assert!(b.tracked_hosts() <= 2, "{}", b.tracked_hosts());
    }

    #[test]
    fn admission_reports_what_the_host_has_left() {
        let mut b = FailedTrxBudget::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        assert_eq!(b.admit_at(host, t0), TrxAdmission::Within(100 * MS));
        b.charge_at(host, 70 * MS, t0);
        assert_eq!(b.admit_at(host, t0), TrxAdmission::Within(30 * MS));
        b.charge_at(host, 30 * MS, t0);
        assert_eq!(b.admit_at(host, t0), TrxAdmission::Refused);
        assert_eq!(b.admit_at(ip("127.0.0.1"), t0), TrxAdmission::Unlimited);
    }

    #[test]
    fn hosts_together_are_bounded_however_many_there_are() {
        // Per host: 100 ms burst, 10 ms per second. For all hosts: 400 ms and 50 ms per second.
        let mut b = FailedTrxBudget::new(cfg());
        let t0 = Instant::now();
        let fresh = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0xC633_6400 + i));
        // Each sender uses a new address, so each has a full bucket of its own. Five of them
        // spending 90 ms each stay within their own budget and use up the shared one.
        for i in 0..5 {
            assert!(b.admits_at(fresh(i), t0), "host {i} is admitted");
            b.charge_at(fresh(i), 90 * MS, t0);
        }
        assert_eq!(
            b.admit_at(fresh(100), t0),
            TrxAdmission::Refused,
            "a host never seen before is refused once the node-wide budget is used up"
        );
        // An exempt host is not affected, and what it uses is not counted.
        assert_eq!(b.admit_at(ip("127.0.0.1"), t0), TrxAdmission::Unlimited);

        // 50 ms of shared debt returns in one second; a new host then gets what the node has
        // left, not its own full burst.
        assert_eq!(
            b.admit_at(fresh(101), t0 + Duration::from_secs(1)),
            TrxAdmission::Refused
        );
        assert_eq!(
            b.admit_at(fresh(101), t0 + Duration::from_millis(1_200)),
            TrxAdmission::Within(10 * MS)
        );
        // Left alone, the shared bucket refills to its burst and no further.
        b.charge_at(fresh(102), 400 * MS, t0 + Duration::from_secs(3_600));
        assert_eq!(
            b.admit_at(fresh(103), t0 + Duration::from_secs(3_600)),
            TrxAdmission::Refused
        );
    }

    #[test]
    fn a_host_with_queued_transactions_goes_beyond_the_node_wide_budget_by_its_credit() {
        // Per host: 100 ms burst. For all hosts without credit: 400 ms.
        let mut b = FailedTrxBudget::new(cfg());
        let t0 = Instant::now();
        let fresh = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0xC633_6400 + i));
        let relay = ip("203.0.113.7");
        let newcomer = ip("203.0.113.8");

        // The relay delivered transactions that were queued and ran for 30 ms in all.
        b.credit_at(relay, 10 * MS, t0);
        b.credit_at(relay, 20 * MS, t0);
        assert_eq!(b.credit_of(relay), 30 * MS);
        // While the node-wide bucket has tokens the relay's own bucket is the bound.
        assert_eq!(b.admit_at(relay, t0), TrxAdmission::Within(100 * MS));

        // Senders on ever-new addresses use up the node-wide budget.
        for i in 0..5 {
            b.charge_at(fresh(i), 90 * MS, t0);
        }
        assert_eq!(b.admit_at(newcomer, t0), TrxAdmission::Refused);
        assert_eq!(
            b.admit_at(relay, t0),
            TrxAdmission::Within(30 * MS),
            "a host with credit is admitted for as much as its credit, and no more"
        );

        // Its unqueued time comes out of its credit first, not out of the node-wide bucket,
        // and always out of its own bucket.
        b.charge_at(relay, 20 * MS, t0);
        assert_eq!(b.credit_of(relay), 10 * MS);
        assert_eq!(b.admit_at(relay, t0), TrxAdmission::Within(10 * MS));
        // Beyond its credit it is a host with no record again.
        b.charge_at(relay, 30 * MS, t0);
        assert_eq!(b.credit_of(relay), Duration::ZERO);
        assert_eq!(b.admit_at(relay, t0), TrxAdmission::Refused);
        // The smallest credit admits it for that much: one microsecond buys one.
        b.credit_at(relay, Duration::from_micros(1), t0);
        assert_eq!(
            b.admit_at(relay, t0),
            TrxAdmission::Within(Duration::from_micros(1))
        );

        // Credit does not lift a host's own budget.
        b.credit_at(relay, 80 * MS, t0);
        b.charge_at(relay, 50 * MS, t0);
        assert!(b.credit_of(relay) > Duration::ZERO);
        assert_eq!(b.admit_at(relay, t0), TrxAdmission::Refused);
    }

    #[test]
    fn unused_credit_halves_every_minute() {
        let mut b = FailedTrxBudget::new(cfg());
        let relay = ip("203.0.113.7");
        let key = HostKey::new(relay);
        let t0 = Instant::now();
        let secs = Duration::from_secs;
        b.credit_at(relay, 80 * MS, t0);
        assert_eq!(b.credit_left(&key, t0 + secs(59)), 80_000);
        assert_eq!(b.credit_left(&key, t0 + secs(60)), 40_000);
        assert_eq!(b.credit_left(&key, t0 + secs(119)), 40_000);
        assert_eq!(b.credit_left(&key, t0 + secs(185)), 10_000);
        // Credit earned later is added to what is left, and decays with it.
        b.credit_at(relay, 30 * MS, t0 + secs(185));
        assert_eq!(b.credit_left(&key, t0 + secs(185)), 40_000);
        assert_eq!(b.credit_left(&key, t0 + secs(240)), 20_000);
        // A host that stops delivering is in time a host with no record again.
        assert_eq!(b.credit_left(&key, t0 + secs(240 + 60 * 20)), 0);
        assert!(b.credits.is_empty());
        b.credit_at(relay, MS, t0);
        assert_eq!(b.credit_left(&key, t0 + secs(86_400 * 365)), 0);
        assert!(b.credits.is_empty());
    }

    #[test]
    fn credit_is_capped_exempts_loopback_and_its_table_is_bounded() {
        let mut b = FailedTrxBudget::new(cfg());
        let relay = ip("203.0.113.7");
        b.credit(relay, Duration::from_secs(60));
        assert_eq!(b.credit_of(relay), 100 * MS, "at most one burst");
        b.credit(relay, Duration::MAX);
        assert_eq!(b.credit_of(relay), 100 * MS);
        b.credit(ip("127.0.0.1"), MS);
        b.credit(ip("203.0.113.9"), Duration::ZERO);
        assert_eq!(
            b.credits.len(),
            1,
            "exempt hosts and zero time are not recorded"
        );

        for i in 0..(MAX_TRACKED_HOSTS as u32 + 50) {
            let host = IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + i));
            b.credit(host, MS);
        }
        assert!(b.credits.len() <= MAX_TRACKED_HOSTS);
        assert_eq!(
            b.credit_of(relay),
            100 * MS,
            "hosts with little credit give way, not the one with most"
        );

        // With the limit off nothing is recorded.
        let mut off = FailedTrxBudget::new(InboundAdmissionConfig {
            failed_trx_burst: Duration::ZERO,
            ..cfg()
        });
        off.credit(relay, MS);
        assert!(off.credits.is_empty());
    }

    #[test]
    fn strike_table_is_bounded() {
        let a = InboundAdmission::new(cfg());
        let now = Instant::now();
        for i in 0..(MAX_TRACKED_HOSTS as u32 + 500) {
            let host = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            a.admit_at(host, now).unwrap().penalize_at(now);
        }
        let (active, strikes) = a.tracked_hosts();
        assert_eq!(active, 0);
        assert_eq!(strikes, MAX_TRACKED_HOSTS);
    }
}
