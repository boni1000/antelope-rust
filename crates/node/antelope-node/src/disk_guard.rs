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
//! - **Filesystem Caveats (ZFS & Thin LVM):** On ZFS datasets, `statvfs` reports dataset-visible
//!   available space (reflecting pool capacity plus dataset quota/reservation), so the reported
//!   percentage can move as sibling datasets grow; the default `4.0 GiB` `min_free_disk_gb` floor
//!   protects ZFS datasets and small disks alongside `max_disk_usage_pct` (`98.0%`). On
//!   thin-provisioned LVM volumes (`dm-thin`), backing pool over-allocation is invisible to guest
//!   filesystem `statvfs` and must be monitored externally at the LVM thin-pool layer.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Serialize;

/// Default maximum filesystem usage percentage (`98.0%`) for `antelope-node run`.
/// `0.0` disables the percentage-based check.
pub const DEFAULT_MAX_DISK_USAGE_PCT: f64 = 98.0;

/// Default minimum free filesystem space floor in GiB (`4.0` GiB = 2x MDBX stage-3 bulk-grow step)
/// for `antelope-node run`. `0.0` disables the explicit GiB floor.
pub const DEFAULT_MIN_FREE_DISK_GB: f64 = 4.0;

/// Default background polling cadence in seconds (`10` seconds).
pub const DEFAULT_DISK_CHECK_INTERVAL_SECS: u64 = 10;

/// Minimum allowed polling interval in seconds (`1` second).
pub const MIN_DISK_CHECK_INTERVAL_SECS: u64 = 1;

/// Maximum allowed polling interval in seconds (`3600` seconds = 1 hour).
pub const MAX_DISK_CHECK_INTERVAL_SECS: u64 = 3600;

/// Hard upper bound on a single filesystem probe call (`30` seconds) so a hung NFS/iSCSI mount
/// cannot silently stall monitoring of healthy mounts or hang node shutdown.
pub const MAX_DISK_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Number of consecutive probe errors or timeouts on a monitored mount before that mount (and the
/// disk guard health summary) is marked degraded. Automatically clears on the next successful probe.
pub const DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS: u64 = 3;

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
    /// Operator default for `antelope-node run`: `98.0%` max usage, `4.0` GiB floor, `10` s poll.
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

    /// Returns the bounded per-mount probe timeout (`min(check_interval, MAX_DISK_PROBE_TIMEOUT)`).
    #[must_use]
    pub fn probe_timeout(&self) -> Duration {
        self.check_interval().min(MAX_DISK_PROBE_TIMEOUT)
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

/// Latest disk-space reading and probe health for one monitored storage mount (strictly bounded
/// role label).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DiskGuardMountSnapshot {
    pub role: DiskGuardRole,
    pub used_pct: f64,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub last_good_probe_age_secs: f64,
    pub last_good_probe_succeeded: bool,
    pub consecutive_probe_errors: u64,
    pub degraded: bool,
}

/// Point-in-time monitoring snapshot exported on `/api/snapshot` and Prometheus `/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DiskGuardSnapshot {
    pub mounts: Vec<DiskGuardMountSnapshot>,
    pub tripped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_reason: Option<String>,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub degraded_roles: Vec<DiskGuardRole>,
    pub probe_errors_total: u64,
}

#[derive(Debug, Clone)]
struct DiskGuardMountState {
    role: DiskGuardRole,
    used_pct: f64,
    free_bytes: u64,
    total_bytes: u64,
    registered_at: Instant,
    last_good_at: Option<Instant>,
    consecutive_probe_errors: u64,
}

impl DiskGuardMountState {
    fn new(role: DiskGuardRole, registered_at: Instant) -> Self {
        Self {
            role,
            used_pct: 0.0,
            free_bytes: 0,
            total_bytes: 0,
            registered_at,
            last_good_at: None,
            consecutive_probe_errors: 0,
        }
    }

    const fn is_degraded(&self) -> bool {
        self.consecutive_probe_errors >= DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS
    }

    fn to_snapshot(&self, now: Instant) -> DiskGuardMountSnapshot {
        let anchor = self.last_good_at.unwrap_or(self.registered_at);
        let age_secs = now.saturating_duration_since(anchor).as_secs_f64();
        DiskGuardMountSnapshot {
            role: self.role,
            used_pct: self.used_pct,
            free_bytes: self.free_bytes,
            total_bytes: self.total_bytes,
            last_good_probe_age_secs: if age_secs.is_finite() { age_secs } else { 0.0 },
            last_good_probe_succeeded: self.last_good_at.is_some(),
            consecutive_probe_errors: self.consecutive_probe_errors,
            degraded: self.is_degraded(),
        }
    }
}

#[derive(Debug, Default)]
struct DiskGuardMetricsState {
    mounts: BTreeMap<DiskGuardRole, DiskGuardMountState>,
    tripped: bool,
    tripped_reason: Option<String>,
    probe_errors_total: u64,
}

/// Shared lock-minimal telemetry holder updated by pre-flight and background disk probes.
#[derive(Debug, Default)]
pub struct DiskGuardMetrics {
    inner: RwLock<DiskGuardMetricsState>,
}

impl DiskGuardMetrics {
    /// Creates an empty shared [`DiskGuardMetrics`] handle.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers every monitored target role upfront with `registered_at = Instant::now()` so
    /// mounts that fail or time out immediately appear in snapshots with finite
    /// `last_good_probe_age_secs` and per-role `consecutive_probe_errors`. Existing entries are
    /// preserved untouched.
    pub fn register_targets(&self, targets: &[DiskGuardTarget]) {
        self.register_targets_at(targets, Instant::now());
    }

    /// Registers targets using an explicit monotonic timestamp (`now`), preserving existing
    /// entries.
    pub fn register_targets_at(&self, targets: &[DiskGuardTarget], now: Instant) {
        let mut g = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for target in targets {
            g.mounts
                .entry(target.role)
                .or_insert_with(|| DiskGuardMountState::new(target.role, now));
        }
    }

    /// Returns a cloned point-in-time [`DiskGuardSnapshot`] evaluated at `Instant::now()`.
    #[must_use]
    pub fn snapshot(&self) -> DiskGuardSnapshot {
        self.snapshot_at(Instant::now())
    }

    /// Returns a cloned point-in-time [`DiskGuardSnapshot`] evaluated at an explicit monotonic
    /// timestamp `now` (enabling deterministic age testing without sleeps).
    #[must_use]
    pub fn snapshot_at(&self, now: Instant) -> DiskGuardSnapshot {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut mounts = Vec::with_capacity(g.mounts.len());
        let mut degraded_roles = Vec::new();
        for state in g.mounts.values() {
            let snap = state.to_snapshot(now);
            if snap.degraded {
                degraded_roles.push(snap.role);
            }
            mounts.push(snap);
        }
        DiskGuardSnapshot {
            mounts,
            tripped: g.tripped,
            tripped_reason: g.tripped_reason.clone(),
            degraded: !degraded_roles.is_empty(),
            degraded_roles,
            probe_errors_total: g.probe_errors_total,
        }
    }

    /// Returns all monitored roles currently degraded (`consecutive_probe_errors >=
    /// DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS`), in deterministic [`DiskGuardRole`] order.
    #[must_use]
    pub fn degraded_roles(&self) -> Vec<DiskGuardRole> {
        let g = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.mounts
            .values()
            .filter(|m| m.is_degraded())
            .map(|m| m.role)
            .collect()
    }

    /// Updates (or appends) the latest successful filesystem sample for `role`, resetting
    /// `consecutive_probe_errors` to `0` and clearing degraded status for `role`.
    pub fn update_mount(&self, role: DiskGuardRole, snap: DiskSpaceSnapshot) {
        self.update_mount_at(role, snap, Instant::now());
    }

    /// Updates (or appends) the latest successful filesystem sample for `role` at an explicit
    /// monotonic timestamp `now`.
    pub fn update_mount_at(&self, role: DiskGuardRole, snap: DiskSpaceSnapshot, now: Instant) {
        let recovered_errors = {
            let mut g = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = g
                .mounts
                .entry(role)
                .or_insert_with(|| DiskGuardMountState::new(role, now));
            let prev_errors = entry.consecutive_probe_errors;
            entry.used_pct = snap.used_pct();
            entry.free_bytes = snap.available_bytes;
            entry.total_bytes = snap.total_bytes;
            entry.last_good_at = Some(now);
            entry.consecutive_probe_errors = 0;
            prev_errors
        };
        if recovered_errors >= DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS {
            tracing::info!(
                target: "node",
                role = role.as_str(),
                prior_consecutive_probe_errors = recovered_errors,
                "disk free-space guard recovered: mount probe succeeded, clearing degraded status"
            );
        }
    }

    /// Increments global `probe_errors_total` and `role`'s `consecutive_probe_errors` after a
    /// transient OS probe error, panic, closed channel, or timeout.
    pub fn record_probe_error(&self, role: DiskGuardRole) {
        self.record_probe_error_at(role, Instant::now());
    }

    /// Increments global `probe_errors_total` and `role`'s `consecutive_probe_errors` using an
    /// explicit monotonic timestamp `now` (creating the role entry with `registered_at = now` if
    /// not yet registered).
    pub fn record_probe_error_at(&self, role: DiskGuardRole, now: Instant) {
        let entered_degraded = {
            let mut g = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.probe_errors_total = g.probe_errors_total.saturating_add(1);
            let entry = g
                .mounts
                .entry(role)
                .or_insert_with(|| DiskGuardMountState::new(role, now));
            let prev = entry.consecutive_probe_errors;
            entry.consecutive_probe_errors = prev.saturating_add(1);
            prev < DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS
                && entry.consecutive_probe_errors >= DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS
        };
        if entered_degraded {
            tracing::warn!(
                target: "node",
                role = role.as_str(),
                consecutive_probe_errors = DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS,
                "disk free-space guard degraded: mount reached consecutive probe error threshold"
            );
        }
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

/// Oneshot receiver delivering the result of one detached OS probe thread.
///
/// Running probes on dedicated detached OS threads rather than Tokio's `spawn_blocking` pool
/// guarantees that a mount permanently stuck in uninterruptible sleep (e.g. dead NFS/iSCSI)
/// cannot hang `tokio::runtime::Runtime::drop()` when the node exits.
pub type ProbeReceiver = tokio::sync::oneshot::Receiver<Result<DiskSpaceSnapshot>>;

/// Spawns one detached OS thread (`disk-guard-probe`) to probe `path` and sends the result over
/// a [`ProbeReceiver`].
///
/// Panics inside `prober.probe` are caught and converted into an error. If the OS refuses to
/// spawn a thread (e.g. `EAGAIN` / thread limit), this returns an immediately-ready error receiver
/// instead of panicking.
#[must_use]
pub fn spawn_probe_thread(prober: Arc<dyn DiskSpaceProber>, path: PathBuf) -> ProbeReceiver {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawn_res = std::thread::Builder::new()
        .name("disk-guard-probe".to_owned())
        .spawn(move || {
            let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                prober.probe(&path)
            })) {
                Ok(r) => r,
                Err(_) => Err(anyhow::anyhow!("disk free-space probe thread panicked")),
            };
            let _ = tx.send(res);
        });
    match spawn_res {
        Ok(_detached_handle) => rx,
        Err(err) => {
            let (err_tx, err_rx) = tokio::sync::oneshot::channel();
            let _ = err_tx.send(Err(anyhow::anyhow!(
                "failed to spawn disk free-space probe thread: {err}"
            )));
            err_rx
        }
    }
}

/// Result of an async startup pre-flight probe: deduplicated targets, any still-in-flight
/// timed-out probe receivers (capped at 1 detached OS thread per hung mount), and pre-populated
/// metrics.
#[derive(Debug)]
pub struct PreflightAsyncOutcome {
    pub targets: Vec<DiskGuardTarget>,
    pub in_flight: Vec<Option<ProbeReceiver>>,
    pub metrics: Arc<DiskGuardMetrics>,
}

/// Polls every active [`ProbeReceiver`] concurrently and returns the first slot that completes
/// (clearing that slot to `None`). Returns `None` once every slot is `None`.
///
/// If this future is cancelled (e.g. by a shutdown signal or per-tick timeout), every unfinished
/// [`ProbeReceiver`] remains stored in `slots` so callers never spawn duplicate probe threads for
/// a hung mount.
pub async fn await_next_probe_completion(
    slots: &mut [Option<ProbeReceiver>],
) -> Option<(
    usize,
    std::result::Result<Result<DiskSpaceSnapshot>, tokio::sync::oneshot::error::RecvError>,
)> {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    std::future::poll_fn(|cx| {
        let mut any_active = false;
        for (idx, slot) in slots.iter_mut().enumerate() {
            if let Some(rx) = slot.as_mut() {
                any_active = true;
                if let Poll::Ready(res) = Pin::new(rx).poll(cx) {
                    *slot = None;
                    return Poll::Ready(Some((idx, res)));
                }
            }
        }
        if any_active {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    })
    .await
}

/// Probes all candidate mounts concurrently with a bounded `probe_timeout` per startup pre-flight.
///
/// - Healthy mounts are deduplicated by `fs_id` in strict priority order and pre-populate `metrics`.
/// - If any mount trips a configured threshold, returns `Err(DiskGuardTrip)` fail-fast (without
///   waiting for hung lower-priority mounts when the primary `DataDir` mount already tripped).
/// - If a mount fails or times out (e.g. hung NFS/iSCSI), logs a warning, increments
///   `probe_errors_total`, keeps the target in `targets` (preserving its still-running
///   [`ProbeReceiver`] in `in_flight` so background ticks never spawn duplicate probe threads),
///   and continues checking all other mounts.
pub async fn run_preflight_async(
    candidates: Vec<DiskGuardTarget>,
    prober: Arc<dyn DiskSpaceProber>,
    cfg: DiskGuardConfig,
    probe_timeout: Duration,
) -> std::result::Result<PreflightAsyncOutcome, DiskGuardTrip> {
    let preflight_started_at = Instant::now();
    let metrics = DiskGuardMetrics::new();
    let count = candidates.len();
    let mut slots: Vec<Option<ProbeReceiver>> = Vec::with_capacity(count);
    for target in &candidates {
        slots.push(Some(spawn_probe_thread(
            Arc::clone(&prober),
            target.path.clone(),
        )));
    }

    let mut completed: Vec<Option<Result<DiskSpaceSnapshot>>> = (0..count).map(|_| None).collect();
    let deadline = tokio::time::Instant::now() + probe_timeout;
    let timeout_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(timeout_sleep);

    loop {
        if !slots.iter().any(Option::is_some) {
            break;
        }
        tokio::select! {
            biased;
            finished = await_next_probe_completion(&mut slots) => {
                match finished {
                    Some((idx, recv_res)) => {
                        let res = match recv_res {
                            Ok(r) => r,
                            Err(recv_err) => Err(anyhow::anyhow!(
                                "disk free-space probe thread exited unexpectedly: {recv_err}"
                            )),
                        };
                        // Fail fast immediately if the highest-priority mount (`idx == 0`) tripped,
                        // even if a lower-priority mount is hung.
                        if idx == 0
                            && let Ok(snap) = res
                            && let Some(trip) = evaluate_snapshot(
                                candidates[0].role,
                                &candidates[0].path,
                                snap,
                                cfg,
                            )
                        {
                            metrics.update_mount(candidates[0].role, snap);
                            metrics.record_trip(trip.to_string());
                            return Err(trip);
                        }
                        completed[idx] = Some(res);
                    }
                    None => break,
                }
            }
            _ = &mut timeout_sleep => {
                break;
            }
        }
    }

    let mut resolved = Vec::with_capacity(count);
    let mut resolved_in_flight = Vec::with_capacity(count);
    let mut seen_fs_ids: HashSet<u64> = HashSet::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for ((target, result), slot) in candidates.into_iter().zip(completed).zip(slots) {
        match result {
            Some(Ok(snap)) => {
                if let Some(fs_id) = snap.fs_id {
                    if !seen_fs_ids.insert(fs_id) {
                        continue;
                    }
                    seen_paths.insert(target.path.clone());
                } else if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                metrics.register_targets_at(std::slice::from_ref(&target), preflight_started_at);
                metrics.update_mount(target.role, snap);
                if let Some(trip) = evaluate_snapshot(target.role, &target.path, snap, cfg) {
                    metrics.record_trip(trip.to_string());
                    return Err(trip);
                }
                resolved.push(target);
                resolved_in_flight.push(None);
            }
            Some(Err(err)) => {
                if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                tracing::warn!(
                    target: "node",
                    role = target.role.as_str(),
                    path = %target.path.display(),
                    error = %err,
                    "disk free-space probe failed during startup pre-flight; will retry in background"
                );
                metrics.register_targets_at(std::slice::from_ref(&target), preflight_started_at);
                metrics.record_probe_error(target.role);
                resolved.push(target);
                resolved_in_flight.push(None);
            }
            None => {
                if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                tracing::warn!(
                    target: "node",
                    role = target.role.as_str(),
                    path = %target.path.display(),
                    timeout_ms = probe_timeout.as_millis(),
                    "disk free-space probe timed out during startup pre-flight (capping at 1 in-flight thread; continuing with other mounts)"
                );
                metrics.register_targets_at(std::slice::from_ref(&target), preflight_started_at);
                metrics.record_probe_error(target.role);
                resolved.push(target);
                resolved_in_flight.push(slot);
            }
        }
    }

    metrics.register_targets_at(&resolved, preflight_started_at);

    Ok(PreflightAsyncOutcome {
        targets: resolved,
        in_flight: resolved_in_flight,
        metrics,
    })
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
    let preflight_started_at = Instant::now();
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
                    seen_paths.insert(target.path.clone());
                } else if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                metrics.register_targets_at(std::slice::from_ref(&target), preflight_started_at);
                metrics.update_mount(target.role, snap);
                if let Some(trip) = evaluate_snapshot(target.role, &target.path, snap, cfg) {
                    metrics.record_trip(trip.to_string());
                    return Err(trip);
                }
                resolved.push(target);
            }
            Err(err) => {
                if !seen_paths.insert(target.path.clone()) {
                    continue;
                }
                tracing::warn!(
                    target: "node",
                    role = target.role.as_str(),
                    path = %target.path.display(),
                    error = %err,
                    "disk free-space probe failed during startup pre-flight; will retry in background"
                );
                metrics.register_targets_at(std::slice::from_ref(&target), preflight_started_at);
                metrics.record_probe_error(target.role);
                resolved.push(target);
            }
        }
    }

    metrics.register_targets_at(&resolved, preflight_started_at);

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
        let defaults = DiskGuardConfig::default();
        assert!(defaults.validate().is_ok());
        assert!(defaults.is_enabled());
        assert_eq!(defaults.max_disk_usage_pct, 98.0);
        assert_eq!(defaults.min_free_disk_gb, 4.0);
        assert_eq!(defaults.check_interval_secs, 10);
        assert_eq!(defaults.probe_timeout(), Duration::from_secs(10));
        assert_eq!(
            DiskGuardConfig {
                check_interval_secs: 120,
                ..defaults
            }
            .probe_timeout(),
            MAX_DISK_PROBE_TIMEOUT
        );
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
        assert!(!snap.degraded);
        assert!(snap.degraded_roles.is_empty());
        assert_eq!(snap.probe_errors_total, 1);
        assert_eq!(snap.mounts.len(), 1);
        assert_eq!(snap.mounts[0].role, DiskGuardRole::DataDir);
        assert!(!snap.mounts[0].last_good_probe_succeeded);
        assert_eq!(snap.mounts[0].consecutive_probe_errors, 1);
        assert!(!snap.mounts[0].degraded);
        assert!(
            snap.mounts[0].last_good_probe_age_secs.is_finite()
                && snap.mounts[0].last_good_probe_age_secs >= 0.0
        );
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

    #[tokio::test]
    async fn preflight_async_bounds_hung_mount_and_still_evaluates_healthy_mounts() {
        use std::sync::Condvar;

        struct Gate {
            released: Mutex<bool>,
            cv: Condvar,
        }
        impl Gate {
            fn new() -> Self {
                Self {
                    released: Mutex::new(false),
                    cv: Condvar::new(),
                }
            }
            fn wait(&self) {
                let mut g = self.released.lock().unwrap();
                while !*g {
                    g = self.cv.wait(g).unwrap();
                }
            }
            fn release(&self) {
                let mut g = self.released.lock().unwrap();
                *g = true;
                self.cv.notify_all();
            }
        }
        struct DropRelease(Arc<Gate>);
        impl Drop for DropRelease {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        struct HungSecondaryProber {
            hung_path: PathBuf,
            primary_snap: DiskSpaceSnapshot,
            gate: Arc<Gate>,
        }
        impl DiskSpaceProber for HungSecondaryProber {
            fn probe(&self, path: &Path) -> Result<DiskSpaceSnapshot> {
                if path == self.hung_path {
                    self.gate.wait();
                }
                Ok(self.primary_snap)
            }
        }

        let data = PathBuf::from("data");
        let nfs_snaps = PathBuf::from("nfs-snapshots");
        let candidates = collect_targets(&data, None, None, None, None, Some(&nfs_snaps), None);

        // 1. Healthy primary + hung secondary -> passes within probe_timeout, records error, and
        //    preserves the hung JoinHandle in `in_flight` so runtime won't respawn a 2nd thread.
        let gate1 = Arc::new(Gate::new());
        let _drop1 = DropRelease(Arc::clone(&gate1));
        let prober1 = Arc::new(HungSecondaryProber {
            hung_path: nfs_snaps.clone(),
            primary_snap: DiskSpaceSnapshot {
                total_bytes: 100 * GIB,
                available_bytes: 50 * GIB,
                reserved_bytes: 0,
                fs_id: Some(10),
            },
            gate: gate1,
        });
        let outcome = run_preflight_async(
            candidates.clone(),
            prober1,
            DiskGuardConfig::default(),
            Duration::from_millis(200),
        )
        .await
        .expect("healthy data_dir with hung snapshot_dir must not hang startup");
        assert_eq!(outcome.targets.len(), 2);
        assert!(outcome.in_flight[0].is_none());
        assert!(outcome.in_flight[1].is_some());
        let snap = outcome.metrics.snapshot();
        assert_eq!(snap.probe_errors_total, 1);
        assert!(!snap.degraded);
        assert!(snap.degraded_roles.is_empty());
        assert_eq!(snap.mounts.len(), 2);
        assert_eq!(snap.mounts[0].role, DiskGuardRole::DataDir);
        assert!(snap.mounts[0].last_good_probe_succeeded);
        assert_eq!(snap.mounts[0].consecutive_probe_errors, 0);
        assert!(!snap.mounts[0].degraded);
        assert_eq!(snap.mounts[1].role, DiskGuardRole::SnapshotDir);
        assert!(!snap.mounts[1].last_good_probe_succeeded);
        assert_eq!(snap.mounts[1].consecutive_probe_errors, 1);
        assert!(!snap.mounts[1].degraded);
        assert!(
            snap.mounts[1].last_good_probe_age_secs.is_finite()
                && snap.mounts[1].last_good_probe_age_secs >= 0.1,
            "timed-out startup mount must immediately report finite elapsed age since registration: {}",
            snap.mounts[1].last_good_probe_age_secs
        );

        // 2. Full primary (99%) + hung secondary -> fails fast immediately without waiting out
        //    the long probe timeout!
        let gate2 = Arc::new(Gate::new());
        let _drop2 = DropRelease(Arc::clone(&gate2));
        let prober2 = Arc::new(HungSecondaryProber {
            hung_path: nfs_snaps,
            primary_snap: DiskSpaceSnapshot {
                total_bytes: 100 * GIB,
                available_bytes: GIB,
                reserved_bytes: 0,
                fs_id: Some(10),
            },
            gate: gate2,
        });
        let started = tokio::time::Instant::now();
        let trip = run_preflight_async(
            candidates,
            prober2,
            DiskGuardConfig::default(),
            Duration::from_secs(10),
        )
        .await
        .expect_err("99% primary mount must fail fast immediately");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "primary mount trip should fail fast without waiting for hung secondary"
        );
        assert_eq!(trip.role, DiskGuardRole::DataDir);
    }

    #[tokio::test]
    async fn spawn_probe_thread_converts_panics_into_errors() {
        struct PanicProber;
        impl DiskSpaceProber for PanicProber {
            fn probe(&self, _path: &Path) -> Result<DiskSpaceSnapshot> {
                panic!("simulated probe panic");
            }
        }
        let rx = spawn_probe_thread(Arc::new(PanicProber), PathBuf::from("data"));
        let res = rx.await.expect("oneshot delivers caught panic as Err");
        let err = res.expect_err("caught panic must produce Err");
        assert!(err.to_string().contains("panicked"), "{err}");
    }

    #[test]
    fn disk_guard_probe_age_degraded_threshold_and_recovery_are_deterministic() {
        let t0 = Instant::now();
        let metrics = DiskGuardMetrics::new();
        let targets = vec![
            DiskGuardTarget {
                role: DiskGuardRole::DataDir,
                path: PathBuf::from("data"),
            },
            DiskGuardTarget {
                role: DiskGuardRole::SnapshotDir,
                path: PathBuf::from("snapshots"),
            },
        ];
        metrics.register_targets_at(&targets, t0);

        // 1. Before any probe succeeds, registered mounts report finite age since registration
        //    and `last_good_probe_succeeded == false`.
        let t5 = t0 + Duration::from_secs(5);
        let s5 = metrics.snapshot_at(t5);
        assert!(!s5.degraded);
        assert!(s5.degraded_roles.is_empty());
        assert_eq!(s5.mounts.len(), 2);
        for m in &s5.mounts {
            assert!(!m.last_good_probe_succeeded);
            assert!((m.last_good_probe_age_secs - 5.0).abs() < 1e-6);
            assert_eq!(m.consecutive_probe_errors, 0);
            assert!(!m.degraded);
        }

        // 2. Successful probe on DataDir resets its age to 0 and marks succeeded=true,
        //    while never-succeeded SnapshotDir keeps aging from registration.
        let healthy = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 60 * GIB,
            reserved_bytes: 0,
            fs_id: Some(1),
        };
        metrics.update_mount_at(DiskGuardRole::DataDir, healthy, t5);
        let t12 = t0 + Duration::from_secs(12);
        let s12 = metrics.snapshot_at(t12);
        assert_eq!(s12.mounts[0].role, DiskGuardRole::DataDir);
        assert!(s12.mounts[0].last_good_probe_succeeded);
        assert!((s12.mounts[0].last_good_probe_age_secs - 7.0).abs() < 1e-6);
        assert_eq!(s12.mounts[1].role, DiskGuardRole::SnapshotDir);
        assert!(!s12.mounts[1].last_good_probe_succeeded);
        assert!((s12.mounts[1].last_good_probe_age_secs - 12.0).abs() < 1e-6);

        // 3. Re-registering existing targets does not reset registered_at or last_good_at.
        metrics.register_targets_at(&targets, t12);
        let s12_after_rereg = metrics.snapshot_at(t12);
        assert!((s12_after_rereg.mounts[0].last_good_probe_age_secs - 7.0).abs() < 1e-6);
        assert!((s12_after_rereg.mounts[1].last_good_probe_age_secs - 12.0).abs() < 1e-6);

        // 4. Consecutive errors below threshold (< 3) do not mark degraded; hitting 3 marks degraded.
        assert_eq!(DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS, 3);
        metrics.record_probe_error_at(DiskGuardRole::SnapshotDir, t12);
        metrics.record_probe_error_at(DiskGuardRole::SnapshotDir, t12);
        let s_two = metrics.snapshot_at(t12);
        assert_eq!(s_two.probe_errors_total, 2);
        assert_eq!(s_two.mounts[1].consecutive_probe_errors, 2);
        assert!(!s_two.mounts[1].degraded);
        assert!(!s_two.degraded);
        assert!(metrics.degraded_roles().is_empty());

        let t15 = t0 + Duration::from_secs(15);
        metrics.record_probe_error_at(DiskGuardRole::SnapshotDir, t15);
        let s_three = metrics.snapshot_at(t15);
        assert_eq!(s_three.probe_errors_total, 3);
        assert_eq!(s_three.mounts[1].consecutive_probe_errors, 3);
        assert!(s_three.mounts[1].degraded);
        assert!(!s_three.mounts[0].degraded);
        assert!(s_three.degraded);
        assert_eq!(s_three.degraded_roles, vec![DiskGuardRole::SnapshotDir]);
        assert_eq!(metrics.degraded_roles(), vec![DiskGuardRole::SnapshotDir]);

        // 5. Errors on an unregistered role create its entry and report degraded_roles in
        //    deterministic role order (Blocks precedes SnapshotDir).
        for _ in 0..DISK_GUARD_DEGRADED_CONSECUTIVE_ERRORS {
            metrics.record_probe_error_at(DiskGuardRole::Blocks, t15);
        }
        assert_eq!(
            metrics.degraded_roles(),
            vec![DiskGuardRole::Blocks, DiskGuardRole::SnapshotDir]
        );
        let t20 = t0 + Duration::from_secs(20);
        let s20 = metrics.snapshot_at(t20);
        assert_eq!(
            s20.degraded_roles,
            vec![DiskGuardRole::Blocks, DiskGuardRole::SnapshotDir]
        );
        let blocks = s20
            .mounts
            .iter()
            .find(|m| m.role == DiskGuardRole::Blocks)
            .expect("blocks mount entry");
        assert!(!blocks.last_good_probe_succeeded);
        assert!((blocks.last_good_probe_age_secs - 5.0).abs() < 1e-6);

        // 6. Recovery on SnapshotDir resets its consecutive errors, clears its degraded flag, and
        //    resets its age to 0 while Blocks stays degraded until it also recovers.
        metrics.update_mount_at(DiskGuardRole::SnapshotDir, healthy, t20);
        let s20_partial = metrics.snapshot_at(t20);
        assert!(s20_partial.degraded);
        assert_eq!(s20_partial.degraded_roles, vec![DiskGuardRole::Blocks]);
        let snap_dir = s20_partial
            .mounts
            .iter()
            .find(|m| m.role == DiskGuardRole::SnapshotDir)
            .expect("snapshot_dir mount entry");
        assert!(snap_dir.last_good_probe_succeeded);
        assert_eq!(snap_dir.consecutive_probe_errors, 0);
        assert!(!snap_dir.degraded);
        assert!((snap_dir.last_good_probe_age_secs - 0.0).abs() < 1e-6);

        // 7. Full recovery clears degraded state and omits empty `degraded_roles` from JSON.
        let t25 = t0 + Duration::from_secs(25);
        metrics.update_mount_at(DiskGuardRole::Blocks, healthy, t25);
        let s25 = metrics.snapshot_at(t25);
        assert!(!s25.degraded);
        assert!(s25.degraded_roles.is_empty());
        assert!(metrics.degraded_roles().is_empty());
        let json = serde_json::to_string(&s25).unwrap();
        assert!(!json.contains("degraded_roles"), "{json}");

        // 8. Earlier timestamp saturates cleanly to 0.0 (never panics or yields negative age).
        let s_past = metrics.snapshot_at(t0);
        for m in &s_past.mounts {
            assert_eq!(m.last_good_probe_age_secs, 0.0);
        }
    }
}
