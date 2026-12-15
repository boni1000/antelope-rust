//! Proactive filesystem free-space shutdown guard for `antelope-node`.
//!
//! Monitors all distinct filesystems backing the node's storage roles (`data_dir`, persistent
//! `state`, `blocks`, `ship`, `reversible_wal`, `snapshot_dir`, and `snapshot_temp`) both during
//! startup pre-flight and on a periodic background timer. When any monitored mount reaches
//! `max_disk_usage_pct` or falls below `min_free_disk_gb`, the guard initiates a clean flush and
//! non-zero shutdown before the filesystem hits 100% full (preventing silent `ENOSPC` stalls or
//! half-written state).
//!
//! # Platform Support & Safety
//! - **Unix:** 100% safe Rust via `rustix::fs::statvfs` (zero `unsafe`), using unprivileged
//!   available blocks (`f_bavail * f_frsize`) and GNU `df` `Use%` root-reserve semantics
//!   (`used / (used + available)`).
//! - **Windows:** Tiny isolated Win32 `GetDiskFreeSpaceExW` / `GetVolumePathNameW` helper using
//!   `free_bytes_available_to_caller` (unprivileged/quota-aware).
//! - **Bounded Telemetry:** Prometheus metrics expose only the 7 fixed [`DiskGuardRole`] labels
//!   (`data_dir`, `state`, `blocks`, `ship`, `reversible_wal`, `snapshot_dir`, `snapshot_temp`) —
//!   never unbounded filesystem paths.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;

/// Default maximum filesystem usage percentage (`98.0%`) for `antelope-node run`.
/// `0.0` disables the percentage-based check.
pub const DEFAULT_MAX_DISK_USAGE_PCT: f64 = 98.0;

/// Default minimum free filesystem space floor in GiB (`0.0` = disabled) for `antelope-node run`.
pub const DEFAULT_MIN_FREE_DISK_GB: f64 = 0.0;

/// Default background polling cadence in seconds (`10` seconds).
pub const DEFAULT_DISK_CHECK_INTERVAL_SECS: u64 = 10;

/// Minimum allowed polling interval in seconds (`1` second).
pub const MIN_DISK_CHECK_INTERVAL_SECS: u64 = 1;

/// Maximum allowed polling interval in seconds (`3600` seconds = 1 hour).
pub const MAX_DISK_CHECK_INTERVAL_SECS: u64 = 3600;

/// Exact binary gibibyte (`1024^3` bytes) in `f64`.
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;

/// Exact `2^64` in `f64` (smallest non-representable `u64` byte threshold).
const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0;

/// Fixed, bounded storage role label monitored by the disk free-space guard.
///
/// Priority order for mount deduplication follows variant declaration order:
/// `DataDir > State > Blocks > Ship > ReversibleWal > SnapshotDir > SnapshotTemp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskGuardRole {
    /// Root node data directory (`[node].data_dir`).
    DataDir,
    /// Persistent finalized state store (`mdbx_path` / `redb_path`).
    State,
    /// On-disk block log directory (`[blocks].dir`).
    Blocks,
    /// Persistent SHiP archive directory (`[ship].dir`).
    Ship,
    /// Unfinalized reversible-block WAL spillover directory (`[node].reversible_wal_dir`).
    ReversibleWal,
    /// Periodic/admin snapshot export directory (`[snapshots].dir`).
    SnapshotDir,
    /// Explicit temporary snapshot staging/sort spill directory (`[node].snapshot_temp_dir`).
    SnapshotTemp,
}

impl DiskGuardRole {
    /// Fixed Prometheus/JSON label string for this storage role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataDir => "data_dir",
            Self::State => "state",
            Self::Blocks => "blocks",
            Self::Ship => "ship",
            Self::ReversibleWal => "reversible_wal",
            Self::SnapshotDir => "snapshot_dir",
            Self::SnapshotTemp => "snapshot_temp",
        }
    }
}

impl fmt::Display for DiskGuardRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Point-in-time filesystem capacity measurement returned by a [`DiskSpaceProber`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpaceSnapshot {
    /// Total filesystem capacity in bytes.
    pub total_bytes: u64,
    /// Unprivileged free space available to the current process in bytes (`f_bavail` on Unix,
    /// `free_bytes_available_to_caller` on Windows).
    pub available_bytes: u64,
    /// Root-reserved free bytes unavailable to unprivileged processes
    /// (`(f_bfree - f_bavail) * f_frsize` on Unix filesystems such as ext4; `0` on Windows).
    pub reserved_bytes: u64,
    /// Optional platform filesystem/volume identifier used to deduplicate mounts sharing one disk.
    pub fs_id: Option<u64>,
}

impl DiskSpaceSnapshot {
    /// Actually allocated bytes on disk, excluding root-reserved free space (`total - (avail + reserved)`).
    #[must_use]
    pub const fn used_bytes(&self) -> u64 {
        self.total_bytes
            .saturating_sub(self.available_bytes.saturating_add(self.reserved_bytes))
    }

    /// Total capacity usable by unprivileged processes (`used_bytes + available_bytes`), matching
    /// GNU `df`'s `Use%` denominator (`blocks - (bfree - bavail)`).
    #[must_use]
    pub const fn usable_total_bytes(&self) -> u64 {
        self.used_bytes().saturating_add(self.available_bytes)
    }

    /// Percentage of unprivileged filesystem capacity used (`0.0..=100.0`), matching GNU `df`
    /// `Use%`: `0.0%` on an empty ext4 disk with 5% root reserve, `100.0%` when `available_bytes == 0`.
    /// Returns `0.0` when `usable_total_bytes == 0` so virtual/empty filesystems never yield `NaN`/`inf`.
    #[must_use]
    pub fn used_pct(&self) -> f64 {
        let usable_total = self.usable_total_bytes();
        if usable_total == 0 {
            0.0
        } else {
            (self.used_bytes() as f64 / usable_total as f64) * 100.0
        }
    }

    /// Unprivileged available space in GiB (`1024^3` bytes).
    #[must_use]
    pub fn free_gb(&self) -> f64 {
        self.available_bytes as f64 / BYTES_PER_GIB
    }

    /// Total filesystem capacity in GiB (`1024^3` bytes).
    #[must_use]
    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / BYTES_PER_GIB
    }
}

/// Resolves the nearest existing ancestor directory for `path` so startup pre-flight works before
/// target subdirectories (`blocks/`, `ship/`, `state-mdbx/`) or files (`state.redb`) exist.
///
/// Relative paths are anchored against the current working directory. When `path` already exists
/// as a regular file, this walks to its parent directory (required by Win32 `GetDiskFreeSpaceExW`).
pub fn nearest_existing_dir(path: &Path) -> Result<PathBuf> {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("failed resolving current working directory for disk-space probe")?
            .join(path)
    };
    for ancestor in candidate.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::metadata(ancestor)
            && meta.is_dir()
        {
            return Ok(ancestor.to_path_buf());
        }
    }
    bail!(
        "no existing ancestor directory found for path {}",
        path.display()
    )
}

/// Platform-abstracted filesystem free-space prober (injectable for deterministic tests).
pub trait DiskSpaceProber: Send + Sync {
    /// Probes filesystem usage and available bytes for the mount backing `path`.
    fn probe(&self, path: &Path) -> Result<DiskSpaceSnapshot>;
}

/// Default OS-backed [`DiskSpaceProber`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OsDiskSpaceProber;

impl DiskSpaceProber for OsDiskSpaceProber {
    fn probe(&self, path: &Path) -> Result<DiskSpaceSnapshot> {
        let dir = nearest_existing_dir(path)?;
        probe_existing_dir(&dir)
    }
}

#[cfg(unix)]
fn probe_existing_dir(dir: &Path) -> Result<DiskSpaceSnapshot> {
    use std::os::unix::fs::MetadataExt;

    let st = rustix::fs::statvfs(dir)
        .with_context(|| format!("statvfs failed for {}", dir.display()))?;
    let frsize = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    let total_bytes = st.f_blocks.saturating_mul(frsize);
    // Use unprivileged `f_bavail` for available space and separate root-reserved blocks
    // (`f_bfree - f_bavail`) so `used_pct()` matches GNU `df` `Use%` exactly on ext4.
    let available_bytes = st.f_bavail.saturating_mul(frsize);
    let reserved_bytes = st
        .f_bfree
        .saturating_sub(st.f_bavail)
        .saturating_mul(frsize);
    let fs_id = fs::metadata(dir)
        .ok()
        .map(|m| m.dev())
        .or_else(|| (st.f_fsid != 0).then_some(st.f_fsid));
    Ok(DiskSpaceSnapshot {
        total_bytes,
        available_bytes,
        reserved_bytes,
        fs_id,
    })
}

#[cfg(windows)]
fn fnv1a_hash_u16_ascii_lower(units: &[u16]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &unit in units {
        let normalized = if unit <= 0x7f {
            u16::from((unit as u8).to_ascii_lowercase())
        } else {
            unit
        };
        for byte in normalized.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn probe_existing_dir(dir: &Path) -> Result<DiskSpaceSnapshot> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNameW};

    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    wide.push(0);

    let mut free_available_to_caller: u64 = 0;
    let mut total_number_of_bytes: u64 = 0;
    let mut total_number_of_free_bytes: u64 = 0;

    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string and the three output pointers
    // point to initialized stack-owned `u64` variables for the duration of the syscall.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available_to_caller,
            &mut total_number_of_bytes,
            &mut total_number_of_free_bytes,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(err)
            .with_context(|| format!("GetDiskFreeSpaceExW failed for {}", dir.display()));
    }

    let buf_len = wide.len().max(260).saturating_add(1);
    let mut vol_buf = vec![0u16; buf_len];
    let buf_len_u32 = u32::try_from(vol_buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` is a writable UTF-16 buffer of length
    // `buf_len_u32` `u16` elements.
    let vol_ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol_buf.as_mut_ptr(), buf_len_u32) };
    let fs_id = if vol_ok != 0 {
        let nul_pos = vol_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(vol_buf.len());
        (nul_pos > 0).then(|| fnv1a_hash_u16_ascii_lower(&vol_buf[..nul_pos]))
    } else {
        dir.components().next().and_then(|c| {
            if let std::path::Component::Prefix(prefix) = c {
                let units: Vec<u16> = prefix.as_os_str().encode_wide().collect();
                (!units.is_empty()).then(|| fnv1a_hash_u16_ascii_lower(&units))
            } else {
                None
            }
        })
    };

    Ok(DiskSpaceSnapshot {
        total_bytes: total_number_of_bytes,
        available_bytes: free_available_to_caller,
        reserved_bytes: 0,
        fs_id,
    })
}

#[cfg(not(any(unix, windows)))]
fn probe_existing_dir(dir: &Path) -> Result<DiskSpaceSnapshot> {
    bail!(
        "disk free-space probing is unsupported on this target platform (path {})",
        dir.display()
    )
}

/// Configuration for the proactive disk free-space shutdown guard (`[storage]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DiskGuardConfig {
    /// Maximum filesystem usage percentage (`0.0..<100.0`; `0.0` disables `%` check).
    pub max_disk_usage_pct: f64,
    /// Minimum free filesystem space floor in GiB (`>= 0.0`; `0.0` disables explicit GiB floor).
    pub min_free_disk_gb: f64,
    /// Polling cadence in seconds (`1..=3600`; default `10`).
    pub check_interval_secs: u64,
}

impl Default for DiskGuardConfig {
    /// Operator default for `antelope-node run`: `98.0%` max usage, `0.0` GiB floor, `10` s poll.
    fn default() -> Self {
        Self {
            max_disk_usage_pct: DEFAULT_MAX_DISK_USAGE_PCT,
            min_free_disk_gb: DEFAULT_MIN_FREE_DISK_GB,
            check_interval_secs: DEFAULT_DISK_CHECK_INTERVAL_SECS,
        }
    }
}

impl DiskGuardConfig {
    /// Disabled configuration used by programmatic [`crate::config::NodeStorageConfig::default`]
    /// so unit tests running on tight development disks never spuriously trip.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            max_disk_usage_pct: 0.0,
            min_free_disk_gb: 0.0,
            check_interval_secs: DEFAULT_DISK_CHECK_INTERVAL_SECS,
        }
    }

    /// Returns `true` when at least one shutdown threshold (`max_disk_usage_pct` or
    /// `min_free_disk_gb`) is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.max_disk_usage_pct > 0.0 || self.min_free_disk_gb > 0.0
    }

    /// Returns the background polling cadence as a [`Duration`].
    #[must_use]
    pub const fn check_interval(&self) -> Duration {
        Duration::from_secs(self.check_interval_secs)
    }

    /// Converts `min_free_disk_gb` into an exact byte floor (`ceil(min_free_disk_gb * 1024^3)`).
    #[must_use]
    pub fn min_free_bytes(&self) -> u64 {
        if !self.min_free_disk_gb.is_finite() || self.min_free_disk_gb <= 0.0 {
            return 0;
        }
        let bytes = (self.min_free_disk_gb * BYTES_PER_GIB).ceil();
        if !bytes.is_finite() || bytes >= U64_UPPER_BOUND_F64 {
            u64::MAX
        } else {
            bytes as u64
        }
    }

    /// Validates all thresholds and interval bounds.
    pub fn validate(&self) -> Result<()> {
        if !self.max_disk_usage_pct.is_finite()
            || self.max_disk_usage_pct < 0.0
            || self.max_disk_usage_pct >= 100.0
        {
            bail!(
                "[storage].max_disk_usage_pct ({}) must be finite and in 0.0..<100.0 (0 disables)",
                self.max_disk_usage_pct
            );
        }
        if !self.min_free_disk_gb.is_finite() || self.min_free_disk_gb < 0.0 {
            bail!(
                "[storage].min_free_disk_gb ({}) must be finite and >= 0.0 (0 disables)",
                self.min_free_disk_gb
            );
        }
        let min_bytes = (self.min_free_disk_gb * BYTES_PER_GIB).ceil();
        if !min_bytes.is_finite() || min_bytes >= U64_UPPER_BOUND_F64 {
            bail!(
                "[storage].min_free_disk_gb ({}) overflows u64 bytes",
                self.min_free_disk_gb
            );
        }
        if !(MIN_DISK_CHECK_INTERVAL_SECS..=MAX_DISK_CHECK_INTERVAL_SECS)
            .contains(&self.check_interval_secs)
        {
            bail!(
                "[storage].disk_check_interval_secs ({}) must be in {}..={}",
                self.check_interval_secs,
                MIN_DISK_CHECK_INTERVAL_SECS,
                MAX_DISK_CHECK_INTERVAL_SECS
            );
        }
        Ok(())
    }
}

/// Exact threshold rule that caused the disk free-space guard to trip.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DiskGuardThreshold {
    /// Usage reached or exceeded `max_disk_usage_pct`.
    MaxUsagePct(f64),
    /// Available space dropped below `min_free_disk_gb`.
    MinFreeGb(f64),
}

impl fmt::Display for DiskGuardThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MaxUsagePct(pct) => write!(f, "max_disk_usage_pct={pct:.2}%"),
            Self::MinFreeGb(gb) => write!(f, "min_free_disk_gb={gb:.2} GiB"),
        }
    }
}

/// Structured report emitted when a monitored mount violates a disk free-space threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskGuardTrip {
    pub role: DiskGuardRole,
    pub path: PathBuf,
    pub used_pct: f64,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub threshold: DiskGuardThreshold,
}

impl DiskGuardTrip {
    /// Available space at trip time in GiB.
    #[must_use]
    pub fn free_gb(&self) -> f64 {
        self.available_bytes as f64 / BYTES_PER_GIB
    }

    /// Total filesystem capacity at trip time in GiB.
    #[must_use]
    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / BYTES_PER_GIB
    }
}

impl fmt::Display for DiskGuardTrip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "disk free-space threshold exceeded for role={} path={}: used={:.2}% free={:.2} GiB total={:.2} GiB ({})",
            self.role.as_str(),
            self.path.display(),
            self.used_pct,
            self.free_gb(),
            self.total_gb(),
            self.threshold,
        )
    }
}

/// Evaluates `snap` against both percentage and GiB thresholds (returning the first tripped rule).
#[must_use]
pub fn evaluate_snapshot(
    role: DiskGuardRole,
    path: &Path,
    snap: DiskSpaceSnapshot,
    cfg: DiskGuardConfig,
) -> Option<DiskGuardTrip> {
    let used_pct = snap.used_pct();
    if cfg.max_disk_usage_pct > 0.0
        && snap.usable_total_bytes() > 0
        && used_pct >= cfg.max_disk_usage_pct
    {
        return Some(DiskGuardTrip {
            role,
            path: path.to_path_buf(),
            used_pct,
            available_bytes: snap.available_bytes,
            total_bytes: snap.total_bytes,
            threshold: DiskGuardThreshold::MaxUsagePct(cfg.max_disk_usage_pct),
        });
    }
    if cfg.min_free_disk_gb > 0.0 && snap.available_bytes < cfg.min_free_bytes() {
        return Some(DiskGuardTrip {
            role,
            path: path.to_path_buf(),
            used_pct,
            available_bytes: snap.available_bytes,
            total_bytes: snap.total_bytes,
            threshold: DiskGuardThreshold::MinFreeGb(cfg.min_free_disk_gb),
        });
    }
    None
}

/// Configured storage target paired with its bounded [`DiskGuardRole`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskGuardTarget {
    pub role: DiskGuardRole,
    pub path: PathBuf,
}

/// Builds candidate storage targets in mount-deduplication priority order:
/// `DataDir`, `State`, `Blocks`, `Ship`, `ReversibleWal`, `SnapshotDir`, `SnapshotTemp`.
#[must_use]
pub fn collect_targets(
    data_dir: &Path,
    state_path: Option<&Path>,
    blocks_dir: Option<&Path>,
    ship_dir: Option<&Path>,
    reversible_wal_dir: Option<&Path>,
    snapshot_dir: Option<&Path>,
    snapshot_temp_dir: Option<&Path>,
) -> Vec<DiskGuardTarget> {
    let mut targets = Vec::with_capacity(7);
    targets.push(DiskGuardTarget {
        role: DiskGuardRole::DataDir,
        path: data_dir.to_path_buf(),
    });
    if let Some(p) = state_path {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::State,
            path: p.to_path_buf(),
        });
    }
    if let Some(p) = blocks_dir {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::Blocks,
            path: p.to_path_buf(),
        });
    }
    if let Some(p) = ship_dir {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::Ship,
            path: p.to_path_buf(),
        });
    }
    if let Some(p) = reversible_wal_dir {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::ReversibleWal,
            path: p.to_path_buf(),
        });
    }
    if let Some(p) = snapshot_dir {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::SnapshotDir,
            path: p.to_path_buf(),
        });
    }
    if let Some(p) = snapshot_temp_dir {
        targets.push(DiskGuardTarget {
            role: DiskGuardRole::SnapshotTemp,
            path: p.to_path_buf(),
        });
    }
    targets
}

/// Latest disk-space reading for one monitored storage mount (strictly bounded role label).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiskGuardMountSnapshot {
    pub role: DiskGuardRole,
    pub used_pct: f64,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Point-in-time monitoring snapshot exported on `/api/snapshot` and Prometheus `/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DiskGuardSnapshot {
    pub mounts: Vec<DiskGuardMountSnapshot>,
    pub tripped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_reason: Option<String>,
    pub probe_errors_total: u64,
}

/// Shared lock-minimal telemetry holder updated by pre-flight and background disk probes.
#[derive(Debug, Default)]
pub struct DiskGuardMetrics {
    inner: RwLock<DiskGuardSnapshot>,
}

impl DiskGuardMetrics {
    /// Creates an empty shared [`DiskGuardMetrics`] handle.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns a cloned point-in-time [`DiskGuardSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> DiskGuardSnapshot {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Updates (or appends) the latest filesystem sample for `role`.
    pub fn update_mount(&self, role: DiskGuardRole, snap: DiskSpaceSnapshot) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sample = DiskGuardMountSnapshot {
            role,
            used_pct: snap.used_pct(),
            free_bytes: snap.available_bytes,
            total_bytes: snap.total_bytes,
        };
        if let Some(existing) = g.mounts.iter_mut().find(|m| m.role == role) {
            *existing = sample;
        } else {
            g.mounts.push(sample);
        }
    }

    /// Increments `probe_errors_total` after a transient OS probe error.
    pub fn record_probe_error(&self) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.probe_errors_total = g.probe_errors_total.saturating_add(1);
    }

    /// Marks the guard as tripped, preserving the first trip reason.
    pub fn record_trip(&self, reason: String) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.tripped = true;
        if g.tripped_reason.is_none() {
            g.tripped_reason = Some(reason);
        }
    }
}

/// Result of a passing startup pre-flight probe: deduplicated targets + pre-populated metrics.
#[derive(Debug)]
pub struct PreflightOutcome {
    pub targets: Vec<DiskGuardTarget>,
    pub metrics: Arc<DiskGuardMetrics>,
}

/// Probes candidate targets in priority order, deduplicating identical mounts (`fs_id`), populating
/// initial [`DiskGuardMetrics`], and failing fast with `Err(DiskGuardTrip)` if any mount already
/// exceeds a configured threshold.
///
/// Transient OS probe errors during pre-flight are logged and counted without failing startup so
/// the background loop can keep retrying.
pub fn run_preflight(
    candidates: Vec<DiskGuardTarget>,
    prober: &dyn DiskSpaceProber,
    cfg: DiskGuardConfig,
) -> std::result::Result<PreflightOutcome, DiskGuardTrip> {
    let metrics = DiskGuardMetrics::new();
    let mut resolved = Vec::with_capacity(candidates.len());
    let mut seen_fs_ids: HashSet<u64> = HashSet::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for target in candidates {
        match prober.probe(&target.path) {
            Ok(snap) => {
                if let Some(fs_id) = snap.fs_id {
                    if !seen_fs_ids.insert(fs_id) {
                        continue;
                    }
                } else if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                metrics.update_mount(target.role, snap);
                if let Some(trip) = evaluate_snapshot(target.role, &target.path, snap, cfg) {
                    metrics.record_trip(trip.to_string());
                    return Err(trip);
                }
                resolved.push(target);
            }
            Err(err) => {
                tracing::warn!(
                    target: "node",
                    role = target.role.as_str(),
                    path = %target.path.display(),
                    error = %err,
                    "disk free-space probe failed during startup pre-flight; will retry in background"
                );
                metrics.record_probe_error();
                if seen_paths.insert(target.path.clone()) {
                    resolved.push(target);
                }
            }
        }
    }

    Ok(PreflightOutcome {
        targets: resolved,
        metrics,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    struct MapProber {
        entries: Mutex<HashMap<PathBuf, Result<DiskSpaceSnapshot, String>>>,
    }

    impl MapProber {
        fn new(entries: Vec<(PathBuf, Result<DiskSpaceSnapshot, String>)>) -> Self {
            Self {
                entries: Mutex::new(entries.into_iter().collect()),
            }
        }
    }

    impl DiskSpaceProber for MapProber {
        fn probe(&self, path: &Path) -> Result<DiskSpaceSnapshot> {
            let guard = self.entries.lock().unwrap();
            match guard.get(path) {
                Some(Ok(snap)) => Ok(*snap),
                Some(Err(msg)) => bail!("{msg}"),
                None => bail!("no mock entry for {}", path.display()),
            }
        }
    }

    #[test]
    fn disk_guard_role_labels_are_bounded_snake_case() {
        assert_eq!(DiskGuardRole::DataDir.as_str(), "data_dir");
        assert_eq!(DiskGuardRole::State.as_str(), "state");
        assert_eq!(DiskGuardRole::Blocks.as_str(), "blocks");
        assert_eq!(DiskGuardRole::Ship.as_str(), "ship");
        assert_eq!(DiskGuardRole::ReversibleWal.as_str(), "reversible_wal");
        assert_eq!(DiskGuardRole::SnapshotDir.as_str(), "snapshot_dir");
        assert_eq!(DiskGuardRole::SnapshotTemp.as_str(), "snapshot_temp");
    }

    #[test]
    fn snapshot_math_handles_zero_total_and_normal_ratios() {
        let zero = DiskSpaceSnapshot {
            total_bytes: 0,
            available_bytes: 0,
            reserved_bytes: 0,
            fs_id: None,
        };
        assert_eq!(zero.used_bytes(), 0);
        assert_eq!(zero.usable_total_bytes(), 0);
        assert_eq!(zero.used_pct(), 0.0);
        assert!(zero.used_pct().is_finite());

        let half = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 50 * GIB,
            reserved_bytes: 0,
            fs_id: Some(7),
        };
        assert_eq!(half.used_bytes(), 50 * GIB);
        assert_eq!(half.usable_total_bytes(), 100 * GIB);
        assert!((half.used_pct() - 50.0).abs() < 1e-9);
        assert!((half.free_gb() - 50.0).abs() < 1e-9);
        assert!((half.total_gb() - 100.0).abs() < 1e-9);

        // Saturating subtraction if available_bytes ever exceeds total_bytes.
        let weird = DiskSpaceSnapshot {
            total_bytes: 10 * GIB,
            available_bytes: 12 * GIB,
            reserved_bytes: 0,
            fs_id: None,
        };
        assert_eq!(weird.used_bytes(), 0);
        assert_eq!(weird.used_pct(), 0.0);
    }

    #[test]
    fn snapshot_math_matches_gnu_df_ext4_root_reserve_parity() {
        let path = Path::new("/var/lib/antelope/chain-data");
        let cfg = DiskGuardConfig::default(); // 98.0%

        // 1000 GiB ext4 filesystem with standard 5% (50 GiB) root-reserved blocks:
        // 1. Completely empty disk -> 0.00% used (NOT 5.00%).
        let empty = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 950 * GIB,
            reserved_bytes: 50 * GIB,
            fs_id: Some(42),
        };
        assert_eq!(empty.used_bytes(), 0);
        assert_eq!(empty.usable_total_bytes(), 950 * GIB);
        assert!((empty.used_pct() - 0.0).abs() < 1e-9);
        assert!(evaluate_snapshot(DiskGuardRole::DataDir, path, empty, cfg).is_none());

        // 2. Just below 98%: 20 GiB available out of 950 GiB usable -> 930/950 = 97.8947% (passes).
        let below = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 20 * GIB,
            reserved_bytes: 50 * GIB,
            fs_id: Some(42),
        };
        assert_eq!(below.used_bytes(), 930 * GIB);
        assert_eq!(below.usable_total_bytes(), 950 * GIB);
        assert!(below.used_pct() < 98.0);
        assert!(evaluate_snapshot(DiskGuardRole::DataDir, path, below, cfg).is_none());

        // 3. Exact 98.00% trip: 19 GiB available out of 950 GiB usable -> 931/950 = 98.00% (trips).
        let at_98 = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 19 * GIB,
            reserved_bytes: 50 * GIB,
            fs_id: Some(42),
        };
        assert_eq!(at_98.used_bytes(), 931 * GIB);
        assert_eq!(at_98.usable_total_bytes(), 950 * GIB);
        assert!((at_98.used_pct() - 98.0).abs() < 1e-9);
        let trip = evaluate_snapshot(DiskGuardRole::DataDir, path, at_98, cfg)
            .expect("19/950 avail on 5%-reserved ext4 must trip at exact 98.00%");
        assert_eq!(trip.threshold, DiskGuardThreshold::MaxUsagePct(98.0));
        assert!(trip.to_string().contains("used=98.00%"), "{trip}");

        // 4. Non-root ENOSPC: 0 GiB available while 50 GiB root reserve remains -> 100.00% used.
        let non_root_enospc = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 0,
            reserved_bytes: 50 * GIB,
            fs_id: Some(42),
        };
        assert_eq!(non_root_enospc.used_bytes(), 950 * GIB);
        assert_eq!(non_root_enospc.usable_total_bytes(), 950 * GIB);
        assert!((non_root_enospc.used_pct() - 100.0).abs() < 1e-9);
        let trip_full = evaluate_snapshot(DiskGuardRole::DataDir, path, non_root_enospc, cfg)
            .expect("0 avail must trip at 100.00%");
        assert!(
            trip_full.to_string().contains("used=100.00%"),
            "{trip_full}"
        );
    }

    #[test]
    fn config_validation_accepts_bounds_and_rejects_invalid_values() {
        assert!(DiskGuardConfig::default().validate().is_ok());
        assert!(DiskGuardConfig::default().is_enabled());
        assert!(DiskGuardConfig::disabled().validate().is_ok());
        assert!(!DiskGuardConfig::disabled().is_enabled());

        // Valid boundaries.
        assert!(
            DiskGuardConfig {
                max_disk_usage_pct: 99.99,
                min_free_disk_gb: 2.5,
                check_interval_secs: 1,
            }
            .validate()
            .is_ok()
        );
        assert!(
            DiskGuardConfig {
                max_disk_usage_pct: 0.0,
                min_free_disk_gb: 10.0,
                check_interval_secs: 3600,
            }
            .validate()
            .is_ok()
        );

        // Invalid percentages: NaN, inf, -inf, < 0, 100, > 100.
        for bad_pct in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.1,
            100.0,
            101.0,
        ] {
            let cfg = DiskGuardConfig {
                max_disk_usage_pct: bad_pct,
                ..DiskGuardConfig::default()
            };
            assert!(cfg.validate().is_err(), "expected error for pct={bad_pct}");
        }

        // Invalid GiB floors: NaN, inf, < 0, u64 overflow (>= 2^34 GiB).
        for bad_gb in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            17_179_869_184.0,
            1e30,
        ] {
            let cfg = DiskGuardConfig {
                min_free_disk_gb: bad_gb,
                ..DiskGuardConfig::default()
            };
            assert!(cfg.validate().is_err(), "expected error for gb={bad_gb}");
        }

        // Invalid check intervals: 0 or > 3600.
        for bad_secs in [0, 3601, u64::MAX] {
            let cfg = DiskGuardConfig {
                check_interval_secs: bad_secs,
                ..DiskGuardConfig::default()
            };
            assert!(
                cfg.validate().is_err(),
                "expected error for interval={bad_secs}"
            );
        }
    }

    #[test]
    fn evaluate_snapshot_checks_pct_gb_and_whichever_triggers_first() {
        let path = Path::new("/var/lib/antelope/chain-data");

        // 1. Both disabled -> never trips even at 100% full.
        let full = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 0,
            reserved_bytes: 0,
            fs_id: Some(1),
        };
        assert!(
            evaluate_snapshot(
                DiskGuardRole::DataDir,
                path,
                full,
                DiskGuardConfig::disabled()
            )
            .is_none()
        );

        // 2. Exact boundary on max_disk_usage_pct (98.0% trips, 97.9% passes).
        let pct_cfg = DiskGuardConfig {
            max_disk_usage_pct: 98.0,
            min_free_disk_gb: 0.0,
            check_interval_secs: 10,
        };
        let below = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 21 * GIB, // 97.9% used
            reserved_bytes: 0,
            fs_id: Some(1),
        };
        assert!(evaluate_snapshot(DiskGuardRole::DataDir, path, below, pct_cfg).is_none());

        let exact = DiskSpaceSnapshot {
            total_bytes: 1000 * GIB,
            available_bytes: 20 * GIB, // 98.0% used
            reserved_bytes: 0,
            fs_id: Some(1),
        };
        let trip = evaluate_snapshot(DiskGuardRole::DataDir, path, exact, pct_cfg)
            .expect("98.0% must trip");
        assert_eq!(trip.threshold, DiskGuardThreshold::MaxUsagePct(98.0));
        let rendered = trip.to_string();
        assert!(rendered.contains("role=data_dir"), "{rendered}");
        assert!(
            rendered.contains("/var/lib/antelope/chain-data"),
            "{rendered}"
        );
        assert!(rendered.contains("used=98.00%"), "{rendered}");
        assert!(rendered.contains("free=20.00 GiB"), "{rendered}");
        assert!(rendered.contains("total=1000.00 GiB"), "{rendered}");
        assert!(rendered.contains("max_disk_usage_pct=98.00%"), "{rendered}");

        // 3. Explicit GiB floor trips even when percentage is well below max_disk_usage_pct.
        let both_cfg = DiskGuardConfig {
            max_disk_usage_pct: 98.0,
            min_free_disk_gb: 50.0,
            check_interval_secs: 10,
        };
        let low_gb_only = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 49 * GIB, // 51% used (< 98%), but 49 GiB < 50 GiB!
            reserved_bytes: 0,
            fs_id: Some(2),
        };
        let trip = evaluate_snapshot(DiskGuardRole::Blocks, path, low_gb_only, both_cfg)
            .expect("49 GiB < 50 GiB floor must trip");
        assert_eq!(trip.threshold, DiskGuardThreshold::MinFreeGb(50.0));
        let rendered = trip.to_string();
        assert!(rendered.contains("role=blocks"), "{rendered}");
        assert!(rendered.contains("free=49.00 GiB"), "{rendered}");
        assert!(
            rendered.contains("min_free_disk_gb=50.00 GiB"),
            "{rendered}"
        );

        // Exact GiB floor (available == min_free_bytes) does NOT trip (< check).
        let exact_gb = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 50 * GIB,
            reserved_bytes: 0,
            fs_id: Some(2),
        };
        assert!(evaluate_snapshot(DiskGuardRole::Blocks, path, exact_gb, both_cfg).is_none());

        // 4. Percentage triggers first on large disk when both configured.
        let pct_only = DiskSpaceSnapshot {
            total_bytes: 10_000 * GIB,
            available_bytes: 100 * GIB, // 99% used (>= 98%), 100 GiB free (>= 50 GiB)
            reserved_bytes: 0,
            fs_id: Some(3),
        };
        let trip = evaluate_snapshot(DiskGuardRole::Ship, path, pct_only, both_cfg)
            .expect("99% must trip even with 100 GiB free");
        assert_eq!(trip.threshold, DiskGuardThreshold::MaxUsagePct(98.0));

        // 5. total_bytes == 0 never false-trips percentage check (no NaN/inf).
        let zero_total = DiskSpaceSnapshot {
            total_bytes: 0,
            available_bytes: 0,
            reserved_bytes: 0,
            fs_id: None,
        };
        assert!(evaluate_snapshot(DiskGuardRole::DataDir, path, zero_total, pct_cfg).is_none());
    }

    #[test]
    fn nearest_existing_dir_resolves_nonexistent_descendants_and_files() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let deep_missing = tmp
            .path()
            .join("does")
            .join("not")
            .join("exist")
            .join("yet");
        let resolved = nearest_existing_dir(&deep_missing).expect("ancestor resolves");
        assert_eq!(resolved, tmp.path());

        // Existing file resolves to its parent directory (required on Windows).
        let file_path = tmp.path().join("state.redb");
        fs::write(&file_path, b"marker").expect("write file");
        let resolved_file = nearest_existing_dir(&file_path).expect("file parent resolves");
        assert_eq!(resolved_file, tmp.path());

        // Relative non-existent path anchors against cwd rather than failing on empty parent.
        let rel_missing = Path::new("definitely-missing-disk-guard-dir-a/nested");
        let resolved_rel = nearest_existing_dir(rel_missing).expect("relative path resolves");
        assert!(resolved_rel.is_dir());
    }

    #[test]
    fn preflight_counts_transient_probe_error_without_false_failing() {
        let data = PathBuf::from("data");
        let candidates = collect_targets(&data, None, None, None, None, None, None);
        let prober = MapProber::new(vec![(data.clone(), Err("transient EIO".to_owned()))]);

        let outcome = run_preflight(candidates, &prober, DiskGuardConfig::default())
            .expect("transient probe error must not abort startup");
        assert_eq!(outcome.targets.len(), 1);
        assert_eq!(outcome.targets[0].path, data);
        let snap = outcome.metrics.snapshot();
        assert!(!snap.tripped);
        assert_eq!(snap.probe_errors_total, 1);
    }

    #[test]
    fn preflight_deduplicates_mounts_by_priority_and_detects_separate_full_mount() {
        let data = PathBuf::from("data");
        let state = PathBuf::from("state-nvme");
        let blocks = PathBuf::from("blocks-hdd");
        let ship = PathBuf::from("ship-hdd");
        let wal = PathBuf::from("reversible-wal-nvme");
        let snap_dir = PathBuf::from("snapshots-vol");
        let snap_tmp = PathBuf::from("snap-tmp");

        let candidates = collect_targets(
            &data,
            Some(&state),
            Some(&blocks),
            Some(&ship),
            Some(&wal),
            Some(&snap_dir),
            Some(&snap_tmp),
        );
        assert_eq!(candidates.len(), 7);

        let healthy = |fs_id: u64| DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 60 * GIB,
            reserved_bytes: 0,
            fs_id: Some(fs_id),
        };
        // data + snap_tmp share fs 10; state is fs 20; blocks + ship share fs 30;
        // reversible_wal is fs 40; snapshot_dir is fs 50.
        let prober = MapProber::new(vec![
            (data.clone(), Ok(healthy(10))),
            (state.clone(), Ok(healthy(20))),
            (blocks.clone(), Ok(healthy(30))),
            (ship.clone(), Ok(healthy(30))),
            (wal.clone(), Ok(healthy(40))),
            (snap_dir.clone(), Ok(healthy(50))),
            (snap_tmp.clone(), Ok(healthy(10))),
        ]);
        let outcome = run_preflight(candidates.clone(), &prober, DiskGuardConfig::default())
            .expect("all healthy mounts pass preflight");
        let roles: Vec<DiskGuardRole> = outcome.targets.iter().map(|t| t.role).collect();
        assert_eq!(
            roles,
            vec![
                DiskGuardRole::DataDir,
                DiskGuardRole::State,
                DiskGuardRole::Blocks,
                DiskGuardRole::ReversibleWal,
                DiskGuardRole::SnapshotDir,
            ]
        );
        let snap = outcome.metrics.snapshot();
        assert!(!snap.tripped);
        assert_eq!(snap.probe_errors_total, 0);
        assert_eq!(snap.mounts.len(), 5);
        assert_eq!(snap.mounts[0].role, DiskGuardRole::DataDir);
        assert_eq!(snap.mounts[1].role, DiskGuardRole::State);
        assert_eq!(snap.mounts[2].role, DiskGuardRole::Blocks);
        assert_eq!(snap.mounts[3].role, DiskGuardRole::ReversibleWal);
        assert_eq!(snap.mounts[4].role, DiskGuardRole::SnapshotDir);

        // Separate full blocks mount trips preflight and names role=blocks + path.
        let full_blocks = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: GIB, // 99% used
            reserved_bytes: 0,
            fs_id: Some(30),
        };
        let trip_prober = MapProber::new(vec![
            (data, Ok(healthy(10))),
            (state, Ok(healthy(20))),
            (blocks.clone(), Ok(full_blocks)),
            (ship, Ok(full_blocks)),
            (wal, Ok(healthy(40))),
            (snap_dir, Ok(healthy(50))),
            (snap_tmp, Ok(healthy(10))),
        ]);
        let trip = run_preflight(candidates, &trip_prober, DiskGuardConfig::default())
            .expect_err("99% blocks mount must fail preflight");
        assert_eq!(trip.role, DiskGuardRole::Blocks);
        assert_eq!(trip.path, blocks);
        assert_eq!(trip.threshold, DiskGuardThreshold::MaxUsagePct(98.0));
    }

    #[test]
    fn os_disk_space_prober_smoke_test_on_tempdir_and_missing_child() {
        let tmp = tempfile::tempdir().expect("temp dir");
        let prober = OsDiskSpaceProber;
        let root_snap = prober.probe(tmp.path()).expect("probe existing tempdir");
        assert!(root_snap.total_bytes > 0, "expected positive disk capacity");
        assert!(root_snap.available_bytes <= root_snap.total_bytes);
        assert!(root_snap.used_pct().is_finite());
        assert!(root_snap.used_pct() >= 0.0 && root_snap.used_pct() <= 100.0);

        let nonexistent_child = tmp.path().join("future-blocks").join("seg");
        let child_snap = prober
            .probe(&nonexistent_child)
            .expect("probe non-existent descendant via ancestor");
        assert_eq!(child_snap.total_bytes, root_snap.total_bytes);
        assert_eq!(child_snap.fs_id, root_snap.fs_id);
        assert!(
            child_snap.fs_id.is_some(),
            "OS prober should report a mount/volume fs_id for deduplication"
        );
    }
}
