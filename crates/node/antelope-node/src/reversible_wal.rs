//! Reversible-block WAL spillover wiring for the node runtime, replay, and shadow paths.
//!
//! `antelope-state`'s [`ReversibleLimits`] defaults to `wal_spill_dir = None`, which turns the
//! in-memory hot-block cap into a hard commit failure: during a Savanna finality stall every
//! `commit_block` past the cap fails, including the block carrying the QC that would restore
//! finality (PRR-052). Every node-side `ChainState` therefore gets a
//! WAL spill directory so older unfinalized blocks spill to disk instead of halting validation.
//!
//! Sizing follows `ReversibleLimits::unlimited_validation`: by default the hot window is the
//! core block count (`3600`) and there is **no** resident byte cap (`max_resident_bytes = 0`).
//! A zero byte cap also disables the core's WAL-mode `4x max_resident_bytes` live-overlay hard
//! error, so a long finality stall never halts validation on a local memory bound. An operator
//! can opt into a non-zero byte cap (`[node].reversible_max_resident_bytes`); that re-enables
//! the `4x` live-overlay guard, which fails `commit_block` (halting validation) once the
//! unfinalized live overlay outgrows it.
//!
//! WAL lifecycle: the reversible overlay never re-reads a WAL left by a previous process (the
//! reversible window is rebuilt from `fork_db` / the block log on restart, and the overlay
//! truncates the file on its first spill). A stale `reversible.wal` is therefore deleted at
//! startup. Each directory is guarded by an exclusive advisory lock file so two processes can
//! never share (and corrupt) one WAL.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use antelope_state::{DEFAULT_MAX_REVERSIBLE_BLOCKS, ReversibleLimits};
use anyhow::{Context, Result, bail};

/// Default reversible WAL directory name under the node `data_dir`.
pub const DEFAULT_REVERSIBLE_WAL_DIR_NAME: &str = "reversible-wal";
/// WAL file name written by `antelope_state::ReversibleOverlay` inside the spill directory.
pub const REVERSIBLE_WAL_FILE_NAME: &str = "reversible.wal";
/// Advisory lock file guarding exclusive ownership of a reversible WAL directory.
pub const REVERSIBLE_WAL_LOCK_FILE_NAME: &str = "reversible-wal.lock";
/// Default maximum reversible blocks kept hot in RAM before spilling to the WAL (follows
/// `antelope-state`'s default, `3600`).
pub const DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS: u32 = DEFAULT_MAX_REVERSIBLE_BLOCKS;
/// Default maximum resident RAM bytes for hot reversible blocks before spilling to the WAL:
/// `0` = no byte cap, matching `ReversibleLimits::unlimited_validation` (PRR-052). With no byte
/// cap the core's WAL-mode `4x` live-overlay hard error is disabled too, so validation never
/// halts on a local memory bound during a finality stall; hot blocks still spill to the WAL once
/// [`DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS`] is reached.
pub const DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES: u64 = 0;
/// Smallest accepted non-zero `reversible_max_resident_bytes` from operator configuration. A
/// non-zero cap re-enables the WAL-mode live overlay ceiling of `4x` this value (exceeding it
/// fails the block commit), so tiny values would trip it almost immediately. `0` (unlimited) is
/// always accepted.
pub const MIN_REVERSIBLE_MAX_RESIDENT_BYTES: u64 = 16 * 1024 * 1024;

/// How long startup waits for a just-stopped in-process owner to release the WAL lock.
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(25);

/// Resolved reversible overlay sizing and WAL placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReversibleWalSettings {
    /// Directory holding `reversible.wal` (exclusively owned by one process).
    pub dir: PathBuf,
    /// Maximum reversible blocks kept hot in RAM before spilling older ones to the WAL.
    pub max_in_memory_blocks: u32,
    /// Maximum resident RAM bytes for hot reversible blocks before spilling to the WAL
    /// (`0` = no byte cap and no `4x` live-overlay hard error; non-zero re-enables that guard).
    pub max_resident_bytes: u64,
}

impl ReversibleWalSettings {
    /// Default in-memory limits with the WAL placed at `dir`.
    #[must_use]
    pub fn with_default_limits(dir: PathBuf) -> Self {
        Self {
            dir,
            max_in_memory_blocks: DEFAULT_REVERSIBLE_MAX_IN_MEMORY_BLOCKS,
            max_resident_bytes: DEFAULT_REVERSIBLE_MAX_RESIDENT_BYTES,
        }
    }

    /// Builds the [`ReversibleLimits`] handed to `ChainState`, always with WAL spillover enabled.
    ///
    /// Starts from `ReversibleLimits::unlimited_validation` and applies the configured sizing:
    /// `max_resident_bytes = 0` is passed through unchanged (no byte cap, no `4x` live-overlay
    /// hard error); the in-memory block count is clamped to `>= 1` so hot blocks always spill.
    #[must_use]
    pub fn limits(&self) -> ReversibleLimits {
        ReversibleLimits {
            max_resident_bytes: self.max_resident_bytes,
            max_in_memory_blocks: self.max_in_memory_blocks.max(1),
            ..ReversibleLimits::unlimited_validation(Some(self.dir.clone()))
        }
    }
}

/// Exclusive ownership of a prepared reversible WAL directory.
///
/// Keep it alive for as long as the `ChainState` using the directory: dropping it releases the
/// advisory lock (and, for scratch directories, removes the directory).
#[derive(Debug)]
pub struct ReversibleWalGuard {
    lock_file: Option<File>,
    dir: PathBuf,
    remove_dir_on_drop: bool,
}

impl ReversibleWalGuard {
    /// The guarded WAL directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ReversibleWalGuard {
    fn drop(&mut self) {
        if let Some(file) = self.lock_file.take() {
            let _ = file.unlock();
        }
        if self.remove_dir_on_drop {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Creates `dir`, takes its exclusive lock, and removes a stale WAL left by a previous process.
///
/// Fails closed when another live process (or another runtime in this process) owns `dir`.
pub fn prepare_reversible_wal_dir(dir: &Path) -> Result<ReversibleWalGuard> {
    prepare_inner(dir, false, LOCK_ACQUIRE_TIMEOUT)
}

/// Builds limits for an operator-configured node WAL directory and locks it.
pub fn open_node_reversible_wal(
    settings: &ReversibleWalSettings,
) -> Result<(ReversibleLimits, ReversibleWalGuard)> {
    let guard = prepare_reversible_wal_dir(&settings.dir)?;
    Ok((settings.limits(), guard))
}

/// Prefix used for ephemeral scratch WAL subdirectories created under an operator-configured
/// directory by [`open_scratch_reversible_wal_in`].
const SCRATCH_WAL_DIR_PREFIX: &str = "antelope-reversible-wal-";

/// Builds default limits plus a private WAL directory for offline replay / shadow runs.
///
/// Persistent backends place the WAL next to the state (`<state>.reversible-wal`). Fails closed
/// when `state_path` is `None` rather than falling back to the OS temp directory; callers running
/// an in-memory backend must pass an explicit operator directory via
/// [`open_scratch_reversible_wal_in`].
pub fn open_scratch_reversible_wal(
    state_path: Option<&Path>,
) -> Result<(ReversibleLimits, ReversibleWalGuard)> {
    let Some(path) = state_path else {
        bail!(
            "reversible WAL requires an explicit directory (pass --temp-dir, --mdbx-path, --redb-path, or configure [node].reversible_wal_dir)"
        );
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_owned());
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let dir = parent.join(format!("{name}.reversible-wal"));
    let settings = ReversibleWalSettings::with_default_limits(dir);
    let guard = prepare_inner(&settings.dir, true, LOCK_ACQUIRE_TIMEOUT)?;
    Ok((settings.limits(), guard))
}

/// Builds default limits plus a unique private scratch WAL directory inside an explicit
/// operator-configured parent directory (`base_dir`).
///
/// Sweeps unlocked stale `antelope-reversible-wal-*` subdirectories left behind by earlier crashed
/// runs inside `base_dir` before creating a new `O_EXCL` unpredictable leaf directory that is
/// removed on drop.
pub fn open_scratch_reversible_wal_in(
    base_dir: &Path,
) -> Result<(ReversibleLimits, ReversibleWalGuard)> {
    fs::create_dir_all(base_dir).with_context(|| {
        format!(
            "failed creating reversible WAL base dir {}",
            base_dir.display()
        )
    })?;
    sweep_stale_scratch_wal_dirs(base_dir);
    let leaf = tempfile::Builder::new()
        .prefix(SCRATCH_WAL_DIR_PREFIX)
        .rand_bytes(12)
        .tempdir_in(base_dir)
        .with_context(|| {
            format!(
                "failed creating scratch reversible WAL dir inside {}",
                base_dir.display()
            )
        })?
        .keep();
    let settings = ReversibleWalSettings::with_default_limits(leaf);
    let guard = match prepare_inner(&settings.dir, true, LOCK_ACQUIRE_TIMEOUT) {
        Ok(guard) => guard,
        Err(err) => {
            let _ = fs::remove_dir_all(&settings.dir);
            return Err(err);
        }
    };
    Ok((settings.limits(), guard))
}

/// Removes stale unlocked `antelope-reversible-wal-*` subdirectories inside a dedicated
/// operator-owned base directory (never follows symlinks and never disturbs live locked runs).
fn sweep_stale_scratch_wal_dirs(base_dir: &Path) {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(SCRATCH_WAL_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        // Only sweep directories that are not currently locked by a live process.
        let lock_path = path.join(REVERSIBLE_WAL_LOCK_FILE_NAME);
        if lock_path.exists() {
            let Ok(lock_file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
                continue;
            };
            if lock_file.try_lock().is_err() {
                continue;
            }
            let _ = lock_file.unlock();
        }
        let _ = fs::remove_dir_all(&path);
    }
}

fn prepare_inner(
    dir: &Path,
    remove_dir_on_drop: bool,
    lock_timeout: Duration,
) -> Result<ReversibleWalGuard> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed creating reversible WAL dir {}", dir.display()))?;
    let lock_path = dir.join(REVERSIBLE_WAL_LOCK_FILE_NAME);
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("failed opening reversible WAL lock {}", lock_path.display()))?;

    let started = Instant::now();
    loop {
        match lock_file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= lock_timeout {
                    bail!(
                        "reversible WAL dir {} is locked by another running node; every node needs its own reversible WAL directory ([node].reversible_wal_dir)",
                        dir.display()
                    );
                }
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| {
                    format!("failed locking reversible WAL dir {}", dir.display())
                });
            }
        }
    }

    let wal_path = dir.join(REVERSIBLE_WAL_FILE_NAME);
    match fs::metadata(&wal_path) {
        Ok(meta) => {
            fs::remove_file(&wal_path).with_context(|| {
                format!(
                    "failed removing stale reversible WAL {}",
                    wal_path.display()
                )
            })?;
            tracing::info!(
                "removed stale reversible WAL {} ({} bytes) left by a previous run; the reversible window is rebuilt from fork_db and the block log",
                wal_path.display(),
                meta.len()
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!("failed inspecting reversible WAL {}", wal_path.display())
            });
        }
    }

    Ok(ReversibleWalGuard {
        lock_file: Some(lock_file),
        dir: dir.to_path_buf(),
        remove_dir_on_drop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::Checksum256;
    use antelope_state::{ReversibleBlock, ReversibleOverlay};
    use tempfile::TempDir;

    #[test]
    fn prr052_settings_always_enable_wal_spill() {
        let tmp = TempDir::new().unwrap();
        let settings = ReversibleWalSettings::with_default_limits(tmp.path().join("wal"));
        let limits = settings.limits();
        assert_eq!(
            limits.wal_spill_dir.as_deref(),
            Some(settings.dir.as_path())
        );
        assert_eq!(limits.max_in_memory_blocks, DEFAULT_MAX_REVERSIBLE_BLOCKS);
        assert_eq!(limits.max_resident_bytes, 0, "default has no byte cap");
        assert_eq!(
            limits,
            ReversibleLimits::unlimited_validation(Some(settings.dir.clone())),
            "node defaults must match the core validation-node limits"
        );
    }

    fn overlay_block(block_num: u32) -> ReversibleBlock {
        ReversibleBlock::new(
            block_num,
            Checksum256::from_bytes([u8::try_from(block_num % 251).unwrap_or(0); 32]),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn prr052_default_limits_never_hard_error_on_live_overlay_growth() {
        let tmp = TempDir::new().unwrap();
        let settings = ReversibleWalSettings::with_default_limits(tmp.path().join("wal"));
        // A live overlay far beyond any former byte cap (2 GiB -> 8 GiB 4x ceiling) during a
        // finality stall must still commit: the default disables the 4x guard.
        let huge_overlay = usize::MAX / 2;
        let mut overlay = ReversibleOverlay::new(settings.limits());
        for bn in 1..=4 {
            overlay
                .push_block_with_overlay_bytes(overlay_block(bn), huge_overlay)
                .expect("default node limits must never hard-error on live overlay growth");
        }
        assert_eq!(overlay.total_blocks(), 4);

        // Explicit 0 is the same as the default.
        let explicit_zero = ReversibleWalSettings {
            max_resident_bytes: 0,
            ..settings.clone()
        };
        assert_eq!(explicit_zero.limits(), settings.limits());

        // An explicit non-zero byte cap is an opt-in bound that re-enables the 4x guard.
        let bounded = ReversibleWalSettings {
            max_resident_bytes: MIN_REVERSIBLE_MAX_RESIDENT_BYTES,
            ..settings
        };
        assert_eq!(
            bounded.limits().max_resident_bytes,
            MIN_REVERSIBLE_MAX_RESIDENT_BYTES
        );
        let mut overlay = ReversibleOverlay::new(bounded.limits());
        let over_ceiling = usize::try_from(MIN_REVERSIBLE_MAX_RESIDENT_BYTES * 4).unwrap() + 1;
        let err = overlay
            .push_block_with_overlay_bytes(overlay_block(1), over_ceiling)
            .expect_err("explicit byte cap keeps the 4x live-overlay guard");
        assert!(matches!(
            err,
            antelope_state::StateError::ReversibleLimitExceeded { .. }
        ));
    }

    #[test]
    fn prr052_stale_wal_is_removed_and_dir_is_exclusive() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("reversible-wal");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(REVERSIBLE_WAL_FILE_NAME),
            b"stale frames from a crashed run",
        )
        .unwrap();

        let guard = prepare_reversible_wal_dir(&dir).expect("first owner");
        assert!(!dir.join(REVERSIBLE_WAL_FILE_NAME).exists());
        assert_eq!(guard.dir(), dir.as_path());

        // A second owner (another node pointed at the same dir) must fail closed.
        let err =
            prepare_inner(&dir, false, Duration::ZERO).expect_err("shared WAL dir must be refused");
        assert!(format!("{err:#}").contains("locked by another running node"));

        drop(guard);
        let again = prepare_reversible_wal_dir(&dir).expect("lock released on drop");
        drop(again);
    }

    #[test]
    fn prr052_scratch_wal_dirs_are_private_and_cleaned_up() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state.redb");
        let (limits, guard) = open_scratch_reversible_wal(Some(&state)).unwrap();
        assert_eq!(
            limits.wal_spill_dir.as_deref(),
            Some(tmp.path().join("state.redb.reversible-wal").as_path())
        );
        drop(guard);
        assert!(!tmp.path().join("state.redb.reversible-wal").exists());

        // `None` must fail closed and NEVER fall back to OS temp_dir.
        let os_tmp = std::env::temp_dir();
        let os_wal_entries = || -> std::collections::BTreeSet<String> {
            fs::read_dir(&os_tmp)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with(SCRATCH_WAL_DIR_PREFIX))
                .collect()
        };
        let before = os_wal_entries();
        let err = open_scratch_reversible_wal(None)
            .expect_err("open_scratch_reversible_wal(None) must fail closed");
        assert!(
            err.to_string()
                .contains("reversible WAL requires an explicit directory"),
            "unexpected error: {err}"
        );
        assert_eq!(os_wal_entries(), before);

        // Explicit scratch base directory sweeps stale unlocked dirs, places the new WAL
        // strictly inside the configured base dir with an unpredictable name, and cleans up.
        let scratch_base = tmp.path().join(".reversible-wal");
        let stale_dir = scratch_base.join(format!("{SCRATCH_WAL_DIR_PREFIX}stale-run"));
        let unrelated_dir = scratch_base.join("unrelated-keep");
        fs::create_dir_all(&stale_dir).unwrap();
        fs::write(stale_dir.join(REVERSIBLE_WAL_FILE_NAME), b"stale").unwrap();
        fs::create_dir_all(&unrelated_dir).unwrap();

        let (limits, guard) = open_scratch_reversible_wal_in(&scratch_base).unwrap();
        let dir = limits.wal_spill_dir.clone().unwrap();
        assert!(dir.is_dir());
        assert_eq!(dir.parent(), Some(scratch_base.as_path()));
        let leaf_name = dir.file_name().unwrap().to_str().unwrap();
        assert!(leaf_name.starts_with(SCRATCH_WAL_DIR_PREFIX));
        assert!(leaf_name.len() >= SCRATCH_WAL_DIR_PREFIX.len() + 12);
        assert!(!stale_dir.exists(), "stale scratch WAL dir must be swept");
        assert!(unrelated_dir.exists(), "unrelated dir must be preserved");
        assert_eq!(os_wal_entries(), before);
        drop(guard);
        assert!(!dir.exists(), "scratch WAL dir must be removed on drop");
    }
}
