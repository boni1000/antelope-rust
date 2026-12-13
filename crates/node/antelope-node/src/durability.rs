//! Configurable filesystem `fsync` durability cadence for block log, SHiP, `fork_db.dat`,
//! and finalized state commits (Issue #63).
//!
//! # Safety Invariant (`SB-04`)
//!
//! [`antelope_finality::FileSafetyStore`] (`safety.dat` Savanna equivocation protection) and
//! `[ha_mesh]` epoch fencing (`ha_state.dat`) are **never** controlled or relaxed by this module.
//! Even under `durability = "none"`, every Savanna vote and block signature still performs its
//! strict atomic `write-temp -> fsync -> rename -> parent-dir fsync` barrier before signing.
//!
//! # Modes
//!
//! - [`DurabilityCadence::Strict`] (default; mandatory default for producers and finalizers):
//!   preserves the historical fail-safe durability cadence (every 25 finalized blocks in the node
//!   runtime, strict `PRR-055` chunk-seal `fsync`s before `tip.wal` trims, and strict `PRR-054` /
//!   `PRR-074` ordering between block log, SHiP, and finalized state).
//! - [`DurabilityCadence::Checkpoint`]: zero per-block `fsync` on append paths; coalesces runtime
//!   durable checkpoints to 64-block LIB boundaries (aligned with columnar Zstd chunks), opens
//!   MDBX in crash-safe `SafeNoSync` (`Deferred`) synced at checkpoints, and preserves strict
//!   `PRR-054`, `PRR-055`, `PRR-074`, and stride-rotation durability ordering.
//! - [`DurabilityCadence::Periodic`]: zero `fsync`s on the live hot path between configured
//!   `sync_interval_blocks` / `sync_interval_ms` barriers (defaults: 1,000 blocks / 5,000 ms).
//!   Columnar Zstd stores batch ready chunks and commit them with a single `PRR-055`-ordered
//!   `fsync` barrier per periodic flush (bounded by a `tip.wal` safety cap).
//! - [`DurabilityCadence::None`]: Spring-like live sync relying on the OS page cache with zero
//!   live `fsync`s across block log, SHiP, `fork_db.dat`, and state commits. Clean shutdown and
//!   snapshot exports **always** flush and `sync_all()` every store cleanly; an unclean power loss
//!   recovers via replay, startup `tip.wal` quarantine, or snapshot.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_state::DurabilityMode as StateDurabilityMode;
use anyhow::{Result, bail};
use serde::Deserialize;

/// Finalized-block interval between durable runtime checkpoints in [`DurabilityCadence::Strict`]
/// mode (preserves historical `RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS = 25`).
pub const STRICT_DURABLE_SYNC_INTERVAL_BLOCKS: u32 = 25;

/// Finalized-block interval between durable LIB checkpoints in [`DurabilityCadence::Checkpoint`]
/// mode (and between page-cache LIB commits in [`DurabilityCadence::Periodic`] /
/// [`DurabilityCadence::None`] modes, aligned with `DEFAULT_FRAME_BLOCKS = 64` and
/// `DEFERRED_LIB_COMMIT_MAX_REVERSIBLE_BLOCKS = 64`).
pub const CHECKPOINT_DURABLE_SYNC_INTERVAL_BLOCKS: u32 = 64;

/// Default block-count trigger when `durability = "periodic"` is selected and neither
/// `sync_interval_blocks` nor `sync_interval_ms` is specified.
pub const DEFAULT_PERIODIC_SYNC_INTERVAL_BLOCKS: u32 = 1_000;

/// Default elapsed-time trigger (milliseconds) when `durability = "periodic"` is selected and
/// neither `sync_interval_blocks` nor `sync_interval_ms` is specified.
pub const DEFAULT_PERIODIC_SYNC_INTERVAL_MS: u64 = 5_000;

/// Upper bound on buffered blocks in `ZstdSegmentStore`'s `tip.wal` when using
/// [`ZstdChunkSyncMode::Batched`] before an automatic batched `PRR-055` flush runs.
pub const BATCHED_TIP_WAL_MAX_BLOCKS: usize = 1_024;

/// Upper bound on buffered bytes in `ZstdSegmentStore`'s `tip.wal` when using
/// [`ZstdChunkSyncMode::Batched`] before an automatic batched `PRR-055` flush runs (64 MiB).
pub const BATCHED_TIP_WAL_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Operator-facing durability cadence accepted in `[node].durability`, `[blocks].durability`,
/// `[ship].durability`, and CLI `--durability` / `--blocks-durability` / `--ship-durability`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DurabilityCadence {
    /// Strict crash-durable cadence (default; always the default for producers and finalizers).
    #[default]
    Strict,
    /// Sync only on finalized LIB checkpoints, stride rotations, and clean shutdown; zero
    /// per-append `fsync` while preserving `PRR-054`, `PRR-055`, and `PRR-074`.
    Checkpoint,
    /// Sync at most once every `sync_interval_blocks` finalized blocks or `sync_interval_ms`
    /// milliseconds, plus clean shutdown; batches chunk seals with `PRR-055` ordering.
    Periodic,
    /// Spring-like OS page-cache writes during live sync (zero live `fsync`s); clean shutdown
    /// and snapshot exports still flush and `sync_all()`. Never relaxes `safety.dat` (`SB-04`).
    None,
}

impl DurabilityCadence {
    /// Returns `true` when strict default durability is active.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }

    /// Returns `true` when any durability relaxation (`checkpoint`, `periodic`, or `none`) is active.
    #[must_use]
    pub const fn is_relaxed(self) -> bool {
        !self.is_strict()
    }

    /// Returns `true` when `PRR-055` chunk-before-WAL-trim durability ordering is enforced
    /// (`strict`, `checkpoint`, and `periodic`; only `none` skips live `fsync` on chunk seals).
    #[must_use]
    pub const fn preserves_chunk_wal_ordering(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Maps this cadence to the corresponding [`ZstdChunkSyncMode`] for `ZstdSegmentStore`.
    #[must_use]
    pub const fn zstd_chunk_sync(self) -> ZstdChunkSyncMode {
        match self {
            Self::Strict | Self::Checkpoint => ZstdChunkSyncMode::Strict,
            Self::Periodic => ZstdChunkSyncMode::Batched,
            Self::None => ZstdChunkSyncMode::None,
        }
    }

    /// Returns the runtime finalized-block LIB commit batch interval for this cadence.
    #[must_use]
    pub const fn lib_commit_interval_blocks(self) -> u32 {
        match self {
            Self::Strict => STRICT_DURABLE_SYNC_INTERVAL_BLOCKS,
            Self::Checkpoint | Self::Periodic | Self::None => {
                CHECKPOINT_DURABLE_SYNC_INTERVAL_BLOCKS
            }
        }
    }
}

impl fmt::Display for DurabilityCadence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Strict => f.write_str("strict"),
            Self::Checkpoint => f.write_str("checkpoint"),
            Self::Periodic => f.write_str("periodic"),
            Self::None => f.write_str("none"),
        }
    }
}

impl FromStr for DurabilityCadence {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "checkpoint" => Ok(Self::Checkpoint),
            "periodic" => Ok(Self::Periodic),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid durability mode '{other}': expected one of strict, checkpoint, periodic, none"
            )),
        }
    }
}

/// Chunk-sealing and `tip.wal` trim durability strategy inside `ZstdSegmentStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZstdChunkSyncMode {
    /// Seal each `frame_blocks` chunk immediately with strict `PRR-055` ordering
    /// (`sync active data` -> `sync active zidx` -> `sync wal tmp` -> `rename wal` -> `sync dir`).
    #[default]
    Strict,
    /// Keep appended records in `tip.wal` without per-chunk `fsync`s until an explicit
    /// `flush_irreversible()` barrier (or the bounded `tip.wal` safety cap), then write all
    /// ready chunks in the batch and perform ONE `PRR-055`-ordered `fsync` barrier before
    /// trimming `tip.wal`.
    Batched,
    /// Seal chunks immediately without live `fsync`s (Spring-like page-cache writes). Clean
    /// shutdown calls `sync_all()` to make all active segment files and directory entries durable.
    None,
}

/// Resolved, validated durability policy for one storage scope (`[node]`, `[blocks]`, or `[ship]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurabilityPolicy {
    /// Selected durability cadence.
    pub cadence: DurabilityCadence,
    /// Block-count sync trigger when `cadence == DurabilityCadence::Periodic` (`None` = disabled).
    pub sync_interval_blocks: Option<u32>,
    /// Time-based sync trigger in milliseconds when `cadence == DurabilityCadence::Periodic`
    /// (`None` = disabled).
    pub sync_interval_ms: Option<u64>,
}

impl Default for DurabilityPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl DurabilityPolicy {
    /// Strict durability policy (default).
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            cadence: DurabilityCadence::Strict,
            sync_interval_blocks: None,
            sync_interval_ms: None,
        }
    }

    /// LIB-checkpoint durability policy.
    #[must_use]
    pub const fn checkpoint() -> Self {
        Self {
            cadence: DurabilityCadence::Checkpoint,
            sync_interval_blocks: None,
            sync_interval_ms: None,
        }
    }

    /// Periodic durability policy with explicit block and/or millisecond intervals.
    pub fn periodic(
        sync_interval_blocks: Option<u32>,
        sync_interval_ms: Option<u64>,
    ) -> Result<Self> {
        Self::resolve(
            "[node]",
            DurabilityCadence::Periodic,
            sync_interval_blocks,
            sync_interval_ms,
        )
    }

    /// Spring-like OS page-cache policy (zero live `fsync`s; clean shutdown always syncs).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            cadence: DurabilityCadence::None,
            sync_interval_blocks: None,
            sync_interval_ms: None,
        }
    }

    /// Resolves and validates a [`DurabilityPolicy`] for TOML section `section`.
    ///
    /// For [`DurabilityCadence::Periodic`]:
    /// - If both `sync_interval_blocks` and `sync_interval_ms` are `None`, defaults to
    ///   [`DEFAULT_PERIODIC_SYNC_INTERVAL_BLOCKS`] (`1000`) and
    ///   [`DEFAULT_PERIODIC_SYNC_INTERVAL_MS`] (`5000`).
    /// - If at least one is explicitly provided, `Some(0)` disables that trigger axis and at
    ///   least one axis must remain positive (`>= 1`).
    ///
    /// For non-periodic cadences, interval overrides are cleared (so CLI `--durability strict`
    /// overrides a TOML file configured with `periodic` intervals cleanly without failing).
    pub fn resolve(
        section: &str,
        cadence: DurabilityCadence,
        sync_interval_blocks: Option<u32>,
        sync_interval_ms: Option<u64>,
    ) -> Result<Self> {
        if cadence != DurabilityCadence::Periodic {
            return Ok(Self {
                cadence,
                sync_interval_blocks: None,
                sync_interval_ms: None,
            });
        }

        let (blocks, ms) = if sync_interval_blocks.is_none() && sync_interval_ms.is_none() {
            (
                Some(DEFAULT_PERIODIC_SYNC_INTERVAL_BLOCKS),
                Some(DEFAULT_PERIODIC_SYNC_INTERVAL_MS),
            )
        } else {
            (
                sync_interval_blocks.filter(|&v| v > 0),
                sync_interval_ms.filter(|&v| v > 0),
            )
        };

        if blocks.is_none() && ms.is_none() {
            bail!(
                "{section} durability = \"periodic\" requires sync_interval_blocks >= 1 or sync_interval_ms >= 1"
            );
        }

        Ok(Self {
            cadence,
            sync_interval_blocks: blocks,
            sync_interval_ms: ms,
        })
    }

    /// Returns `true` when this policy requires strict `fsync` durability before every finalized
    /// state commit (`strict` or `checkpoint`).
    #[must_use]
    pub const fn syncs_before_state_commit(self) -> bool {
        matches!(
            self.cadence,
            DurabilityCadence::Strict | DurabilityCadence::Checkpoint
        )
    }

    /// Returns the [`ZstdChunkSyncMode`] for `ZstdSegmentStore` backing this policy.
    #[must_use]
    pub const fn zstd_chunk_sync(self) -> ZstdChunkSyncMode {
        self.cadence.zstd_chunk_sync()
    }
}

impl fmt::Display for DurabilityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cadence {
            DurabilityCadence::Periodic => {
                write!(f, "periodic(")?;
                match (self.sync_interval_blocks, self.sync_interval_ms) {
                    (Some(b), Some(ms)) => write!(f, "blocks={b}, ms={ms})"),
                    (Some(b), None) => write!(f, "blocks={b})"),
                    (None, Some(ms)) => write!(f, "ms={ms})"),
                    (None, None) => write!(f, ")"),
                }
            }
            other => fmt::Display::fmt(&other, f),
        }
    }
}

/// Resolved durability configuration across the node's storage subsystems.
///
/// - `node`: governs finalized state backend (`MDBX`/`redb`) periodic sync cadence and
///   `fork_db.dat` persistence.
/// - `blocks`: governs `BlockLog` (`NativeV1`, `NativeV2`, `Spring`, `Hybrid`) sync cadence.
/// - `ship`: governs `ShipDiskStore` (`NativeV1`, `NativeV2`, `Spring`, `Hybrid`) sync cadence.
///
/// `FileSafetyStore` (`safety.dat`, `SB-04`) is intentionally absent and is **always** strictly
/// `fsync`ed regardless of this configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeDurabilityConfig {
    /// Node-wide default durability policy (also controls state backend sync & `fork_db.dat`).
    pub node: DurabilityPolicy,
    /// Block log durability policy (inherits `node` unless overridden in `[blocks]`).
    pub blocks: DurabilityPolicy,
    /// SHiP disk store durability policy (inherits `node` unless overridden in `[ship]`).
    pub ship: DurabilityPolicy,
}

impl NodeDurabilityConfig {
    /// Applies a single [`DurabilityPolicy`] uniformly to `node`, `blocks`, and `ship`.
    #[must_use]
    pub const fn uniform(policy: DurabilityPolicy) -> Self {
        Self {
            node: policy,
            blocks: policy,
            ship: policy,
        }
    }

    /// Returns `true` if any storage subsystem runs with relaxed (non-`strict`) durability.
    #[must_use]
    pub const fn is_any_relaxed(&self) -> bool {
        self.node.cadence.is_relaxed()
            || self.blocks.cadence.is_relaxed()
            || self.ship.cadence.is_relaxed()
    }

    /// Returns the `antelope_state::DurabilityMode` used when opening `MdbxBackend`.
    ///
    /// - `strict` keeps `DurabilityMode::NoMetaSync` (exact historical behavior).
    /// - `checkpoint`, `periodic`, and `none` use `DurabilityMode::Deferred`
    ///   (`MDBX_SAFE_NOSYNC`, still crash-safe CoW without per-commit data `fdatasync`; steady
    ///   commits advance on explicit `sync_async()` / `sync_backend()` barriers and clean
    ///   shutdown).
    #[must_use]
    pub const fn state_mdbx_durability(&self) -> StateDurabilityMode {
        match self.node.cadence {
            DurabilityCadence::Strict => StateDurabilityMode::NoMetaSync,
            DurabilityCadence::Checkpoint
            | DurabilityCadence::Periodic
            | DurabilityCadence::None => StateDurabilityMode::Deferred,
        }
    }

    /// Returns the `antelope_state::DurabilityMode` used when opening `RedbBackend`.
    #[must_use]
    pub const fn state_redb_durability(&self) -> StateDurabilityMode {
        StateDurabilityMode::Deferred
    }

    /// Returns the runtime finalized-block LIB commit batch interval.
    ///
    /// If any subsystem runs in `strict` mode, keeps the 25-block cadence so strict subsystems
    /// retain their exact historical commit/sync cadence; otherwise uses the 64-block cadence
    /// aligned with columnar Zstd chunk boundaries.
    #[must_use]
    pub const fn runtime_lib_commit_interval_blocks(&self) -> u32 {
        if self.node.cadence.is_strict()
            || self.blocks.cadence.is_strict()
            || self.ship.cadence.is_strict()
        {
            STRICT_DURABLE_SYNC_INTERVAL_BLOCKS
        } else {
            CHECKPOINT_DURABLE_SYNC_INTERVAL_BLOCKS
        }
    }

    /// Emits a clear startup warning if a producer or active finalizer explicitly opted into
    /// relaxed storage durability, clarifying crash-recovery behavior and guaranteeing that
    /// `FileSafetyStore` (`safety.dat`, `SB-04`) remains strictly `fsync`ed.
    pub fn warn_if_producer_relaxed(&self, is_producer_or_finalizer: bool) {
        if is_producer_or_finalizer && self.is_any_relaxed() {
            tracing::warn!(
                node_durability = %self.node,
                blocks_durability = %self.blocks,
                ship_durability = %self.ship,
                "producer/finalizer node configured with relaxed storage durability; an unclean crash or power loss may require block-log replay or snapshot recovery for unflushed tail blocks. Savanna FileSafetyStore (safety.dat, SB-04 equivocation protection) and HA epoch fencing (ha_state.dat) ALWAYS remain strictly fsynced."
            );
        }
    }
}

/// Tracks unsynced finalized blocks and elapsed wall time for [`DurabilityCadence::Periodic`].
#[derive(Debug, Clone)]
pub struct PeriodicSyncTracker {
    blocks_since_sync: u32,
    last_sync_at: Instant,
}

impl Default for PeriodicSyncTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PeriodicSyncTracker {
    /// Creates a new tracker anchored at [`Instant::now`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_start(Instant::now())
    }

    /// Creates a new tracker anchored at `start` (useful for deterministic unit tests).
    #[must_use]
    pub const fn with_start(start: Instant) -> Self {
        Self {
            blocks_since_sync: 0,
            last_sync_at: start,
        }
    }

    /// Records `count` newly written finalized blocks awaiting a durable `fsync` barrier.
    pub fn record_blocks(&mut self, count: u32) {
        self.blocks_since_sync = self.blocks_since_sync.saturating_add(count);
    }

    /// Returns the number of finalized blocks written since the last durable sync.
    #[must_use]
    pub const fn blocks_since_sync(&self) -> u32 {
        self.blocks_since_sync
    }

    /// Returns `true` when `policy` is [`DurabilityCadence::Periodic`], at least one unsynced
    /// block has been recorded, and either `sync_interval_blocks` or `sync_interval_ms` has been
    /// reached at [`Instant::now`].
    #[must_use]
    pub fn is_due(&self, policy: DurabilityPolicy) -> bool {
        self.is_due_at(policy, Instant::now())
    }

    /// Deterministic variant of [`Self::is_due`] evaluated at `now`.
    #[must_use]
    pub fn is_due_at(&self, policy: DurabilityPolicy, now: Instant) -> bool {
        if policy.cadence != DurabilityCadence::Periodic || self.blocks_since_sync == 0 {
            return false;
        }
        let blocks_due = policy
            .sync_interval_blocks
            .is_some_and(|limit| self.blocks_since_sync >= limit);
        let time_due = policy.sync_interval_ms.is_some_and(|ms| {
            now.saturating_duration_since(self.last_sync_at) >= Duration::from_millis(ms)
        });
        blocks_due || time_due
    }

    /// Resets the unsynced block counter and timestamp after a successful durable sync.
    pub fn mark_synced(&mut self) {
        self.mark_synced_at(Instant::now());
    }

    /// Deterministic variant of [`Self::mark_synced`] anchored at `now`.
    pub fn mark_synced_at(&mut self, now: Instant) {
        self.blocks_since_sync = 0;
        self.last_sync_at = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durability_cadence_parse_and_display_roundtrip() {
        for (raw, expected) in [
            ("strict", DurabilityCadence::Strict),
            ("STRICT", DurabilityCadence::Strict),
            ("checkpoint", DurabilityCadence::Checkpoint),
            ("periodic", DurabilityCadence::Periodic),
            ("none", DurabilityCadence::None),
        ] {
            let parsed: DurabilityCadence = raw.parse().expect("valid cadence");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw.to_ascii_lowercase());
        }
        assert!("fast".parse::<DurabilityCadence>().is_err());
        assert!("".parse::<DurabilityCadence>().is_err());
    }

    #[test]
    fn periodic_policy_defaults_and_validation() {
        let def = DurabilityPolicy::periodic(None, None).expect("defaults");
        assert_eq!(def.cadence, DurabilityCadence::Periodic);
        assert_eq!(
            def.sync_interval_blocks,
            Some(DEFAULT_PERIODIC_SYNC_INTERVAL_BLOCKS)
        );
        assert_eq!(
            def.sync_interval_ms,
            Some(DEFAULT_PERIODIC_SYNC_INTERVAL_MS)
        );
        assert_eq!(def.to_string(), "periodic(blocks=1000, ms=5000)");

        let blocks_only = DurabilityPolicy::periodic(Some(250), Some(0)).expect("blocks only");
        assert_eq!(blocks_only.sync_interval_blocks, Some(250));
        assert_eq!(blocks_only.sync_interval_ms, None);

        let ms_only = DurabilityPolicy::periodic(Some(0), Some(2_000)).expect("ms only");
        assert_eq!(ms_only.sync_interval_blocks, None);
        assert_eq!(ms_only.sync_interval_ms, Some(2_000));

        let err =
            DurabilityPolicy::periodic(Some(0), Some(0)).expect_err("both zero must be rejected");
        assert!(err.to_string().contains("sync_interval_blocks >= 1"));

        let err2 = DurabilityPolicy::periodic(Some(0), None)
            .expect_err("only zero blocks must be rejected");
        assert!(err2.to_string().contains("sync_interval_ms >= 1"));

        // Non-periodic ignores leftover interval overrides (e.g. CLI --durability strict).
        let strict =
            DurabilityPolicy::resolve("[node]", DurabilityCadence::Strict, Some(500), Some(2_000))
                .expect("strict overrides periodic intervals");
        assert_eq!(strict, DurabilityPolicy::strict());
    }

    #[test]
    fn periodic_sync_tracker_fires_on_blocks_or_time_only_when_dirty() {
        let t0 = Instant::now();
        let policy = DurabilityPolicy::periodic(Some(10), Some(500)).unwrap();
        let mut tracker = PeriodicSyncTracker::with_start(t0);

        // Zero dirty blocks never trigger, even after interval elapses.
        assert!(!tracker.is_due_at(policy, t0 + Duration::from_secs(10)));

        tracker.record_blocks(9);
        assert!(!tracker.is_due_at(policy, t0 + Duration::from_millis(499)));
        // Time trigger fires at 500 ms.
        assert!(tracker.is_due_at(policy, t0 + Duration::from_millis(500)));

        // Block trigger fires at 10 blocks even at t0.
        tracker.record_blocks(1);
        assert!(tracker.is_due_at(policy, t0));

        // Reset clears both counters.
        tracker.mark_synced_at(t0 + Duration::from_millis(500));
        assert_eq!(tracker.blocks_since_sync(), 0);
        assert!(!tracker.is_due_at(policy, t0 + Duration::from_secs(10)));
    }

    #[test]
    fn node_durability_config_mdbx_and_chunk_sync_mappings() {
        let strict = NodeDurabilityConfig::default();
        assert!(!strict.is_any_relaxed());
        assert_eq!(
            strict.state_mdbx_durability(),
            StateDurabilityMode::NoMetaSync
        );
        assert_eq!(strict.blocks.zstd_chunk_sync(), ZstdChunkSyncMode::Strict);
        assert_eq!(
            strict.runtime_lib_commit_interval_blocks(),
            STRICT_DURABLE_SYNC_INTERVAL_BLOCKS
        );

        let ckpt = NodeDurabilityConfig::uniform(DurabilityPolicy::checkpoint());
        assert!(ckpt.is_any_relaxed());
        assert_eq!(ckpt.state_mdbx_durability(), StateDurabilityMode::Deferred);
        assert_eq!(ckpt.blocks.zstd_chunk_sync(), ZstdChunkSyncMode::Strict);
        assert_eq!(
            ckpt.runtime_lib_commit_interval_blocks(),
            CHECKPOINT_DURABLE_SYNC_INTERVAL_BLOCKS
        );

        let periodic =
            NodeDurabilityConfig::uniform(DurabilityPolicy::periodic(None, None).unwrap());
        assert_eq!(
            periodic.state_mdbx_durability(),
            StateDurabilityMode::Deferred
        );
        assert_eq!(
            periodic.blocks.zstd_chunk_sync(),
            ZstdChunkSyncMode::Batched
        );
        assert!(periodic.blocks.cadence.preserves_chunk_wal_ordering());

        let none = NodeDurabilityConfig::uniform(DurabilityPolicy::none());
        assert_eq!(none.state_mdbx_durability(), StateDurabilityMode::Deferred);
        assert_eq!(none.blocks.zstd_chunk_sync(), ZstdChunkSyncMode::None);
        assert!(!none.blocks.cadence.preserves_chunk_wal_ordering());
    }
}
