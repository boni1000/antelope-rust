//! Co-located cross-store persisted identity preflight verification for `antelope-node`.
//!
//! Enforces the Step 3 PR 1a safety invariant BEFORE stamping any unstamped state database or
//! unstamped SHiP archive:
//! - Inspects co-located `BlockLog` (Spring preamble / `hybrid_cutoff.toml`), co-located
//!   `ShipDiskStore` (`ship_identity.bin` / `hybrid_cutoff.toml` / `ship_initial_state.toml`),
//!   and any existing co-located state database (`_antelope_identity_meta` / `GlobalPropertyRow` /
//!   reserved pre-#116 Wire slots 34 & 35) strictly **read-only**.
//! - If ANY co-located store carries a conflicting non-zero `chain_id`, conflicting or corrupt
//!   [`PersistedIdentity`], non-empty reserved Wire slots, or violates Spring-only migration,
//!   startup fails closed **before any stamp is written to any store**.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use antelope_primitives::{Checksum256, PersistedIdentity};
use antelope_state::{ChainState, FinalizedBackend, ReversibleLimits};
use anyhow::{Context, Result, bail};

use crate::block_log::{
    BlockLogFormat, HYBRID_CUTOFF_FILENAME as BLOCKS_HYBRID_CUTOFF_FILENAME,
    HybridCutoffManifest as BlockLogHybridCutoffManifest, detect_on_disk_format,
};
use crate::block_log_spring::{SpringBlockLog, SpringBlockLogConfig};
use crate::replay::ReplayBackendKind;
use crate::ship_store::ShipDiskStore;
use crate::snapshot_import_marker::{
    ensure_no_incomplete_snapshot_load, ensure_no_interrupted_snapshot_import,
    snapshot_import_marker_path,
};

/// Parameters for a read-only co-located cross-store preflight check across a node data directory.
#[derive(Debug, Clone, Copy)]
pub struct ColocatedStoreCheck<'a> {
    /// Expected canonical persisted identity for the active chain and protocol profile.
    pub expected: &'a PersistedIdentity,
    /// Configured finalized state backend kind.
    pub state_backend: ReplayBackendKind,
    /// On-disk state database path (`None` for in-memory backend).
    pub state_path: Option<&'a Path>,
    /// Co-located block log directory (`None` when not mounted, e.g. offline replay/shadow).
    pub blocks_dir: Option<&'a Path>,
    /// Optional block log retained-segment directory hint.
    pub blocks_retained_dir: Option<&'a Path>,
    /// Optional read-only Spring block log source when initializing `Hybrid` blocks.
    pub blocks_spring_dir: Option<&'a Path>,
    /// Optional read-only Spring block log retained-segment hint.
    pub blocks_spring_retained_dir: Option<&'a Path>,
    /// Co-located SHiP archive directory (`None` when SHiP disk storage is disabled).
    pub ship_dir: Option<&'a Path>,
    /// Optional SHiP retained-segment directory hint.
    pub ship_retained_dir: Option<&'a Path>,
    /// Optional read-only Spring SHiP source when initializing `Hybrid` SHiP.
    pub ship_spring_dir: Option<&'a Path>,
    /// Whether `--reset-from-snapshot` is active (allows recovering an interrupted snapshot load
    /// while still refusing any wrong-chain/wrong-profile/corrupt/Wire database).
    pub reset_from_snapshot: bool,
    /// Whether `--delete-state-history` is active (allows removing a damaged
    /// `ship_initial_state.toml` while still strictly verifying `ship_identity.bin` and
    /// `hybrid_cutoff.toml`).
    pub skip_ship_initial_state_manifest: bool,
}

/// Strictly read-only inspection of a block log directory returning its persisted non-zero
/// `chain_id`, if one is recorded (Spring v1/v2/v3 `blocks.log` or `Hybrid` `hybrid_cutoff.toml`).
///
/// Never creates directories, acquires write locks, or mutates any file.
pub fn inspect_block_log_chain_id_read_only(
    blocks_dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<Checksum256>> {
    if !blocks_dir.is_dir() {
        return Ok(None);
    }

    let cutoff_path = blocks_dir.join(BLOCKS_HYBRID_CUTOFF_FILENAME);
    if cutoff_path.is_file() {
        let raw = fs::read_to_string(&cutoff_path)
            .with_context(|| format!("failed reading {}", cutoff_path.display()))?;
        let manifest: BlockLogHybridCutoffManifest = toml::from_str(&raw)
            .with_context(|| format!("failed parsing {}", cutoff_path.display()))?;
        if manifest.version != 1 {
            bail!(
                "unsupported {} version {} in {} (expected 1)",
                BLOCKS_HYBRID_CUTOFF_FILENAME,
                manifest.version,
                cutoff_path.display()
            );
        }
        let manifest_cid = {
            let trimmed = manifest.chain_id.trim();
            if trimmed.is_empty() {
                None
            } else {
                let cid = Checksum256::from_str(trimmed).with_context(|| {
                    format!(
                        "invalid chain_id '{}' in {}",
                        manifest.chain_id,
                        cutoff_path.display()
                    )
                })?;
                (!cid.is_zero()).then_some(cid)
            }
        };

        let spring_dir = Path::new(&manifest.spring_dir);
        let spring_cid = if spring_dir.is_dir() {
            let spring_ret = manifest.spring_retained_dir.as_deref().map(Path::new);
            inspect_spring_block_log_chain_id_ro(spring_dir, spring_ret)?
        } else {
            None
        };

        if let (Some(m_cid), Some(s_cid)) = (manifest_cid, spring_cid)
            && m_cid != s_cid
        {
            bail!(
                "block log {} records chain_id {m_cid}, conflicting with read-only Spring source {} ({s_cid})",
                cutoff_path.display(),
                spring_dir.display()
            );
        }
        return Ok(manifest_cid.or(spring_cid));
    }

    let detected = detect_on_disk_format(blocks_dir, retained_dir).with_context(|| {
        format!(
            "failed detecting BlockLog format at {}",
            blocks_dir.display()
        )
    })?;
    if detected == Some(BlockLogFormat::Spring) {
        return inspect_spring_block_log_chain_id_ro(blocks_dir, retained_dir);
    }

    Ok(None)
}

fn inspect_spring_block_log_chain_id_ro(
    spring_dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<Checksum256>> {
    if !spring_dir.is_dir() {
        return Ok(None);
    }
    let mut cfg = SpringBlockLogConfig::new(spring_dir);
    if let Some(ret) = retained_dir {
        cfg.retained_dir = ret.to_path_buf();
    } else if !dir_has_rotated_spring_blocks(&spring_dir.join("retained"))
        && dir_has_rotated_spring_blocks(spring_dir)
    {
        cfg.retained_dir = PathBuf::new();
    }
    let spring = SpringBlockLog::open_ro(cfg).with_context(|| {
        format!(
            "failed inspecting read-only Spring block log at {}",
            spring_dir.display()
        )
    })?;
    Ok(spring.chain_id().filter(|c| !c.is_zero()))
}

fn dir_has_rotated_spring_blocks(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.path().is_file()
            && entry.file_name().to_str().is_some_and(|name| {
                crate::segment_catalog::parse_segment_filename(name, "blocks", "log").is_some()
            })
    })
}

/// Strictly read-only identity check on an already-opened [`ChainState`], never writing a stamp.
///
/// Handles the `--reset-from-snapshot` recovery path for an interrupted snapshot import
/// (`META_SNAPSHOT_LOADING_KEY` present) while STILL failing closed on any existing persisted
/// identity mismatch, corrupt identity bytes, non-empty reserved Wire slots 34/35, or mismatched
/// `GlobalPropertyRow.chain_id`.
pub fn verify_state_identity_read_only<B: FinalizedBackend>(
    state: &ChainState<B>,
    expected: &PersistedIdentity,
    allow_incomplete_snapshot_recovery: bool,
    state_label: &str,
) -> Result<()> {
    expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    if allow_incomplete_snapshot_recovery {
        let persisted = state.persisted_identity()?;
        if let Some(found) = persisted {
            if let Some(mismatch) = expected.describe_mismatch(&found) {
                bail!(
                    "existing persistent state ({state_label}) persisted identity mismatch: {mismatch} (found: {found}; expected: {expected})"
                );
            }
        } else {
            if state.has_reserved_wire_artifacts()? {
                bail!(
                    "refusing to reset or migrate unstamped state database ({state_label}): pre-#116 Wire storage artifacts (`wire_kv` / `wire_kv_index` slots 34/35 or `wire_kv_limits:v1`) are present"
                );
            }
            if !state.is_empty_state()? && !expected.is_builtin_spring() {
                bail!(
                    "refusing to reset or migrate unstamped non-empty state database ({state_label}) for non-Spring identity ({expected}): only built-in Spring may migrate unstamped databases"
                );
            }
        }
        if let Some(gp) = state.get_global_property()? {
            let found_cid = Checksum256::from_bytes(gp.chain_id);
            if !found_cid.is_zero() && found_cid != expected.chain_id {
                bail!(
                    "existing persistent state ({state_label}) belongs to chain_id {found_cid}, refusing to run against expected chain_id {}",
                    expected.chain_id
                );
            }
        }
        return Ok(());
    }

    state
        .check_identity_without_stamping(expected)
        .with_context(|| format!("state database identity verification failed ({state_label})"))?;
    Ok(())
}

/// Strictly read-only identity verification of an existing persistent state DB on disk.
///
/// Returns `Ok(())` without creating files if the database does not exist yet. Never writes a
/// stamp.
pub fn verify_existing_state_db_read_only(
    backend: ReplayBackendKind,
    state_path: &Path,
    expected: &PersistedIdentity,
    reset_from_snapshot: bool,
) -> Result<()> {
    expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    match backend {
        ReplayBackendKind::Mem => Ok(()),
        ReplayBackendKind::Redb => {
            if !state_path.is_file() {
                return Ok(());
            }
            let has_import_marker = snapshot_import_marker_path(state_path).exists();
            ensure_no_interrupted_snapshot_import(state_path, reset_from_snapshot)?;
            let ro = ChainState::open_redb_read_only(state_path, ReversibleLimits::default())
                .with_context(|| {
                    format!(
                        "failed opening redb state read-only at {}",
                        state_path.display()
                    )
                })?;
            ensure_no_incomplete_snapshot_load(&ro, state_path, reset_from_snapshot)?;
            let allow_incomplete =
                reset_from_snapshot && (has_import_marker || ro.has_incomplete_snapshot_load()?);
            verify_state_identity_read_only(
                &ro,
                expected,
                allow_incomplete,
                &state_path.display().to_string(),
            )
        }
        ReplayBackendKind::Mdbx => {
            if !state_path.join("mdbx.dat").is_file() {
                return Ok(());
            }
            let has_import_marker = snapshot_import_marker_path(state_path).exists();
            ensure_no_interrupted_snapshot_import(state_path, reset_from_snapshot)?;
            let ro = ChainState::open_mdbx_read_only(state_path, ReversibleLimits::default())
                .with_context(|| {
                    format!(
                        "failed opening mdbx state read-only at {}",
                        state_path.display()
                    )
                })?;
            ensure_no_incomplete_snapshot_load(&ro, state_path, reset_from_snapshot)?;
            let allow_incomplete =
                reset_from_snapshot && (has_import_marker || ro.has_incomplete_snapshot_load()?);
            verify_state_identity_read_only(
                &ro,
                expected,
                allow_incomplete,
                &state_path.display().to_string(),
            )
        }
    }
}

/// Verifies ALL co-located stores (`BlockLog`, `ShipDiskStore`, and existing State DB) strictly
/// read-only BEFORE opening any store read-write or stamping any persisted identity.
pub fn verify_colocated_stores_read_only(check: &ColocatedStoreCheck<'_>) -> Result<()> {
    check
        .expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    // 1. Co-located BlockLog (and any configured read-only Spring Hybrid source)
    if let Some(blocks_dir) = check.blocks_dir
        && let Some(found_cid) =
            inspect_block_log_chain_id_read_only(blocks_dir, check.blocks_retained_dir)?
        && found_cid != check.expected.chain_id
    {
        bail!(
            "co-located block log at {} belongs to chain_id {found_cid}, refusing to start or stamp stores against expected chain_id {}",
            blocks_dir.display(),
            check.expected.chain_id
        );
    }
    if let Some(spring_blocks_dir) = check
        .blocks_spring_dir
        .filter(|p| !p.as_os_str().is_empty())
        && let Some(found_cid) = inspect_spring_block_log_chain_id_ro(
            spring_blocks_dir,
            check.blocks_spring_retained_dir,
        )?
        && found_cid != check.expected.chain_id
    {
        bail!(
            "configured Hybrid Spring block log at {} belongs to chain_id {found_cid}, refusing to start or stamp stores against expected chain_id {}",
            spring_blocks_dir.display(),
            check.expected.chain_id
        );
    }

    // 2. Co-located ShipDiskStore (and any configured read-only Spring Hybrid source)
    if let Some(ship_dir) = check.ship_dir
        && ship_dir.exists()
    {
        ShipDiskStore::verify_identity_read_only_with_opts(
            ship_dir,
            check.expected,
            check.ship_retained_dir,
            check.skip_ship_initial_state_manifest,
        )
        .with_context(|| {
            format!(
                "co-located SHiP store identity verification failed at {}",
                ship_dir.display()
            )
        })?;
    }
    if let Some(spring_ship_dir) = check.ship_spring_dir.filter(|p| !p.as_os_str().is_empty())
        && spring_ship_dir.exists()
        && let Some(found_cid) = ShipDiskStore::inspect_existing_chain_id(spring_ship_dir)
            .with_context(|| {
                format!(
                    "failed inspecting Hybrid Spring SHiP source at {}",
                    spring_ship_dir.display()
                )
            })?
        && found_cid != check.expected.chain_id
    {
        bail!(
            "configured Hybrid Spring SHiP source at {} belongs to chain_id {found_cid}, refusing to start or stamp stores against expected chain_id {}",
            spring_ship_dir.display(),
            check.expected.chain_id
        );
    }

    // 2b. Co-located BlockLog <-> unstamped SHiP overlapping block_id cross-check (read-only):
    // when an unstamped SHiP store carries neither `ship_identity.bin` nor a manifest `chain_id`
    // (`hybrid_cutoff.toml` / `ship_initial_state.toml`), cheaply compare an overlapping block's
    // `block_id` against the co-located block log before stamping any store.
    if !check.skip_ship_initial_state_manifest
        && let (Some(blocks_dir), Some(ship_dir)) = (check.blocks_dir, check.ship_dir)
        && blocks_dir.is_dir()
        && ship_dir.is_dir()
        && ShipDiskStore::read_persisted_identity(ship_dir)?.is_none()
        && ShipDiskStore::inspect_existing_chain_id(ship_dir)?.is_none()
        && let Some((height, block_log_id, ship_id)) =
            crate::repack::probe_colocated_block_log_ship_overlap_ro(
                blocks_dir,
                check.blocks_retained_dir,
                ship_dir,
                check.ship_retained_dir,
            )
        && block_log_id != ship_id
    {
        bail!(
            "co-located block log at {} (block #{height} id {block_log_id}) conflicts with unstamped SHiP store at {} (block #{height} id {ship_id}); refusing to start or stamp stores",
            blocks_dir.display(),
            ship_dir.display()
        );
    }

    // 3. Co-located existing persistent State DB
    if let Some(state_path) = check.state_path {
        verify_existing_state_db_read_only(
            check.state_backend,
            state_path,
            check.expected,
            check.reset_from_snapshot,
        )?;
    }

    Ok(())
}
