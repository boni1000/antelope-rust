//! Co-located cross-store persisted identity preflight verification for `antelope-node`.
//!
//! Enforces the Step 3 PR 1a + PR 1b safety invariants BEFORE stamping or mutating ANY store:
//! - Inspects co-located `BlockLog` (`block_identity.bin`, Spring preamble, `hybrid_cutoff.toml`,
//!   and cross-segment hash-chain continuity across `retained_dir`), co-located `ForkDbStore`
//!   (`fork_db.dat` v2 embedded identity, future-version refusal, v1 Spring-only rule & v1
//!   root-vs-state/block-log linkage), co-located `ShipDiskStore` (`ship_identity.bin`,
//!   `hybrid_cutoff.toml`, `ship_initial_state.toml`), and any existing co-located state database
//!   (`_antelope_identity_meta` / `GlobalPropertyRow` / reserved pre-#116 Wire slots 34 & 35)
//!   strictly **read-only**.
//! - If ANY co-located store carries a conflicting non-zero `chain_id`, conflicting or corrupt
//!   [`PersistedIdentity`], unsupported future `fork_db.dat` version, non-empty reserved Wire
//!   slots, broken segment boundary linkage, conflicting overlapping block IDs, or violates
//!   Spring-only migration, startup fails closed **before any stamp is written to any store**.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use antelope_primitives::{BlockHeader, Checksum256, FcDecode, FcReader, PersistedIdentity};
use antelope_state::{ChainState, FinalizedBackend, MdbxOptions, ReversibleLimits, SlotMap};
use anyhow::{Context, Result, bail};

use crate::block_log::{
    BlockLog, BlockLogConfig, BlockLogError, BlockLogFormat, BlockLogIdentityCheckOutcome,
    ForkDbIdentityCheckOutcome, ForkDbStore,
    HYBRID_CUTOFF_FILENAME as BLOCKS_HYBRID_CUTOFF_FILENAME,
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
    /// Co-located `fork_db.dat` file path (`None` when not mounted, e.g. offline replay/shadow).
    pub fork_db_path: Option<&'a Path>,
    /// Co-located SHiP archive directory (`None` when SHiP disk storage is disabled).
    pub ship_dir: Option<&'a Path>,
    /// Optional SHiP retained-segment directory hint.
    pub ship_retained_dir: Option<&'a Path>,
    /// Optional read-only Spring SHiP source when initializing `Hybrid` SHiP.
    pub ship_spring_dir: Option<&'a Path>,
    /// Whether `--reset-from-snapshot` is active (allows recovering an interrupted snapshot load
    /// while still refusing any wrong-chain/wrong-profile/corrupt/Wire database or store).
    pub reset_from_snapshot: bool,
    /// Whether `--delete-state-history` is active (allows removing a damaged
    /// `ship_initial_state.toml` while still strictly verifying `ship_identity.bin` and
    /// `hybrid_cutoff.toml`).
    pub skip_ship_initial_state_manifest: bool,
}

/// Canonical finalized block anchor extracted strictly read-only from an existing state database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateFinalizedAnchor {
    pub block_num: u32,
    pub block_id: Checksum256,
    pub previous_block_id: Option<Checksum256>,
}

/// Whether an existing `BlockLog` was cryptographically bound to a co-located finalized state
/// checkpoint by an overlapping or adjacent block ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockLogAnchorBinding {
    /// Verified direct overlap or `header.previous` linkage against a finalized state block.
    BoundByBlockId { height: u32, block_id: Checksum256 },
    /// No overlapping or adjacent finalized state block was available to bind against.
    Unbound,
}

/// Detailed result of [`verify_colocated_stores_read_only_detailed`], allowing `NodeRuntime` to
/// avoid redundant multi-segment boundary scans on startup and distinguish bound vs. unbound
/// unstamped native-log migrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ColocatedPreflightOutcome {
    pub block_log_boundaries_verified: bool,
    pub block_log_anchor_binding: BlockLogAnchorBinding,
}

const FORK_DB_V1_MIGRATION_HINT: &str = "; note: fork_db.dat holds only reversible blocks above LIB and can safely be moved aside so reversible blocks re-sync from peers";

/// Strictly read-only inspection of a block log directory returning its persisted non-zero
/// `chain_id`, if one is recorded (Spring v1/v2/v3 `blocks.log`, `Hybrid` `hybrid_cutoff.toml`,
/// or `block_identity.bin`).
///
/// Never creates directories, acquires write locks, or mutates any file.
pub fn inspect_block_log_chain_id_read_only(
    blocks_dir: &Path,
    retained_dir: Option<&Path>,
) -> Result<Option<Checksum256>> {
    if !blocks_dir.is_dir() {
        return Ok(None);
    }

    // Fail closed if `block_identity.bin` exists and is corrupt or contradicts embedded chain_id.
    let identity_cid = BlockLog::inspect_existing_chain_id_read_only(blocks_dir, retained_dir)
        .with_context(|| {
            format!(
                "failed inspecting block log identity at {}",
                blocks_dir.display()
            )
        })?;
    if identity_cid.is_some() {
        return Ok(identity_cid);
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

pub(crate) fn extract_state_finalized_anchor<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> Result<Option<StateFinalizedAnchor>> {
    if state.has_incomplete_snapshot_load()? {
        return Ok(None);
    }
    let block_state = state.get_block_state().ok().flatten();
    let bs_info = block_state.and_then(|bs| {
        if let Some(sav) = bs.savanna {
            let bid = Checksum256::from_bytes(sav.block_id);
            let bn = BlockHeader::num_from_id(&bid);
            let prev = Checksum256::from_bytes(sav.header.previous);
            (!bid.is_zero() && bn > 0).then_some((bn, bid, (!prev.is_zero()).then_some(prev)))
        } else if let Some(leg) = bs.legacy {
            let bid = Checksum256::from_bytes(leg.id);
            let prev = Checksum256::from_bytes(leg.header.previous);
            (!bid.is_zero() && leg.block_num > 0).then_some((
                leg.block_num,
                bid,
                (!prev.is_zero()).then_some(prev),
            ))
        } else {
            None
        }
    });

    if let Some(ckpt) = state.get_finalized_checkpoint()? {
        let bid = Checksum256::from_bytes(ckpt.block_id);
        if ckpt.block_num > 0 && !bid.is_zero() {
            let prev = bs_info.and_then(|(bn, bs_bid, prev)| {
                (bn == ckpt.block_num && bs_bid == bid)
                    .then_some(prev)
                    .flatten()
            });
            return Ok(Some(StateFinalizedAnchor {
                block_num: ckpt.block_num,
                block_id: bid,
                previous_block_id: prev,
            }));
        }
    }

    Ok(bs_info.map(
        |(block_num, block_id, previous_block_id)| StateFinalizedAnchor {
            block_num,
            block_id,
            previous_block_id,
        },
    ))
}

/// Strictly read-only identity + slot-map check on an already-opened [`ChainState`], never
/// writing or mutating any metadata.
///
/// Uses canonical Spring [`SlotMap::spring_ref`]; callers resolving a startup [`ResolvedProfile`]
/// should prefer [`verify_state_identity_and_slot_map_read_only`].
pub fn verify_state_identity_read_only<B: FinalizedBackend>(
    state: &ChainState<B>,
    expected: &PersistedIdentity,
    allow_incomplete_snapshot_recovery: bool,
    state_label: &str,
) -> Result<()> {
    verify_state_identity_and_slot_map_read_only(
        state,
        expected,
        SlotMap::spring_ref(),
        allow_incomplete_snapshot_recovery,
        state_label,
    )
}

/// Strictly read-only verification of BOTH [`PersistedIdentity`] (`identity:v1`) and [`SlotMap`]
/// (`slot_map:v1`) on an already-opened [`ChainState`], never writing a stamp or performing
/// silent migration.
///
/// Handles the `--reset-from-snapshot` recovery path for an interrupted snapshot import
/// (`META_SNAPSHOT_LOADING_KEY` present) while STILL failing closed on any persisted identity
/// or slot-map mismatch, corrupt metadata bytes, non-empty retired slots 34/35, missing slot map
/// on non-Spring profiles, or mismatched `GlobalPropertyRow.chain_id`.
pub fn verify_state_identity_and_slot_map_read_only<B: FinalizedBackend>(
    state: &ChainState<B>,
    expected: &PersistedIdentity,
    expected_slot_map: &SlotMap,
    allow_incomplete_snapshot_recovery: bool,
    state_label: &str,
) -> Result<()> {
    expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    if allow_incomplete_snapshot_recovery {
        let persisted = state.persisted_identity()?;
        let persisted_slot_map = state.persisted_slot_map()?;
        if let Some(found) = persisted {
            if let Some(mismatch) = expected.describe_mismatch(&found) {
                bail!(
                    "existing persistent state ({state_label}) persisted identity mismatch: {mismatch} (found: {found}; expected: {expected})"
                );
            }
            match persisted_slot_map {
                Some(found_map) => {
                    if let Some(mismatch) = expected_slot_map.describe_mismatch(&found_map) {
                        bail!(
                            "existing persistent state ({state_label}) persisted slot map mismatch: {mismatch}"
                        );
                    }
                }
                None => {
                    if !(expected.is_builtin_spring() && expected_slot_map.is_canonical_spring()) {
                        bail!(
                            "refusing to reset or open non-Spring persistent state ({state_label}) without persisted slot map (`slot_map:v1`)"
                        );
                    }
                }
            }
        } else {
            if persisted_slot_map.is_some() {
                bail!(
                    "existing persistent state ({state_label}) has persisted slot map (`slot_map:v1`) without persisted identity (`identity:v1`)"
                );
            }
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
        .check_identity_and_slot_map_without_stamping(expected, expected_slot_map)
        .with_context(|| {
            format!("state database identity/slot-map verification failed ({state_label})")
        })?;
    Ok(())
}

/// Strictly read-only identity verification of an existing persistent state DB on disk using the
/// canonical Spring [`SlotMap`].
///
/// Returns `Ok(())` without creating files if the database does not exist yet. Never writes a
/// stamp.
pub fn verify_existing_state_db_read_only(
    backend: ReplayBackendKind,
    state_path: &Path,
    expected: &PersistedIdentity,
    reset_from_snapshot: bool,
) -> Result<()> {
    verify_existing_state_db_with_slot_map_read_only(
        backend,
        state_path,
        expected,
        SlotMap::spring_ref(),
        reset_from_snapshot,
    )
}

/// Strictly read-only identity + slot-map verification of an existing persistent state DB on disk.
///
/// Returns `Ok(())` without creating files if the database does not exist yet. Never writes a
/// stamp or mutates `slot_map:v1`.
pub fn verify_existing_state_db_with_slot_map_read_only(
    backend: ReplayBackendKind,
    state_path: &Path,
    expected: &PersistedIdentity,
    expected_slot_map: &SlotMap,
    reset_from_snapshot: bool,
) -> Result<()> {
    let _ = verify_existing_state_db_read_only_with_anchor(
        backend,
        state_path,
        expected,
        expected_slot_map,
        reset_from_snapshot,
    )?;
    Ok(())
}

fn verify_existing_state_db_read_only_with_anchor(
    backend: ReplayBackendKind,
    state_path: &Path,
    expected: &PersistedIdentity,
    expected_slot_map: &SlotMap,
    reset_from_snapshot: bool,
) -> Result<Option<StateFinalizedAnchor>> {
    expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    match backend {
        ReplayBackendKind::Mem => Ok(None),
        ReplayBackendKind::Redb => {
            if !state_path.is_file() {
                return Ok(None);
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
            verify_state_identity_and_slot_map_read_only(
                &ro,
                expected,
                expected_slot_map,
                allow_incomplete,
                &state_path.display().to_string(),
            )?;
            extract_state_finalized_anchor(&ro)
        }
        ReplayBackendKind::Mdbx => {
            if !state_path.join("mdbx.dat").is_file() {
                return Ok(None);
            }
            let has_import_marker = snapshot_import_marker_path(state_path).exists();
            ensure_no_interrupted_snapshot_import(state_path, reset_from_snapshot)?;
            let ro_opts = MdbxOptions {
                max_tables: MdbxOptions::default()
                    .max_tables
                    .max(expected_slot_map.required_mdbx_max_tables()),
                ..MdbxOptions::default()
            };
            let ro = ChainState::open_mdbx_read_only_with_options(
                state_path,
                ro_opts,
                ReversibleLimits::default(),
            )
            .with_context(|| {
                format!(
                    "failed opening mdbx state read-only at {}",
                    state_path.display()
                )
            })?;
            ensure_no_incomplete_snapshot_load(&ro, state_path, reset_from_snapshot)?;
            let allow_incomplete =
                reset_from_snapshot && (has_import_marker || ro.has_incomplete_snapshot_load()?);
            verify_state_identity_and_slot_map_read_only(
                &ro,
                expected,
                expected_slot_map,
                allow_incomplete,
                &state_path.display().to_string(),
            )?;
            extract_state_finalized_anchor(&ro)
        }
    }
}

fn open_block_log_ro_for_cross_check(
    blocks_dir: &Path,
    retained_dir: Option<&Path>,
    expected_chain_id: Option<Checksum256>,
    verify_boundaries: bool,
    strict_header_check: bool,
) -> Result<Option<BlockLog>> {
    if !blocks_dir.is_dir() {
        return Ok(None);
    }
    let Some(detected) = detect_on_disk_format(blocks_dir, retained_dir).with_context(|| {
        format!(
            "failed detecting BlockLog format at {}",
            blocks_dir.display()
        )
    })?
    else {
        return Ok(None);
    };
    let mut cfg = BlockLogConfig::default().with_read_only(true);
    cfg.chain_id = expected_chain_id;
    if let Some(ret) = retained_dir {
        cfg.retained_dir = Some(ret.to_path_buf());
    } else if detected == BlockLogFormat::Spring
        && !dir_has_rotated_spring_blocks(blocks_dir)
        && dir_has_rotated_spring_blocks(&blocks_dir.join("retained"))
    {
        cfg.retained_dir = Some(PathBuf::from("retained"));
    }
    let log = match BlockLog::open_with_config_and_options(blocks_dir, cfg, false, false) {
        Ok(log) => log,
        Err(BlockLogError::IdentityMismatch(msg)) => {
            bail!(
                "co-located block log identity/continuity check failed at {}: {msg}",
                blocks_dir.display()
            );
        }
        // Torn tail / pending writable recovery in RO mode is handled by writable open.
        Err(_) => return Ok(None),
    };
    if verify_boundaries {
        log.verify_segment_boundaries(strict_header_check)
            .with_context(|| {
                format!(
                    "co-located block log segment boundary verification failed at {}",
                    blocks_dir.display()
                )
            })?;
    }
    Ok(Some(log))
}

/// Strictly read-only check verifying that an existing `BlockLog` links to `anchor` before
/// opening writable and stamping `block_identity.bin`.
pub(crate) fn verify_block_log_links_to_anchor_ro(
    blocks_dir: &Path,
    retained_dir: Option<&Path>,
    anchor: StateFinalizedAnchor,
    strict_header_check: bool,
) -> Result<BlockLogAnchorBinding> {
    if let Some(ro_log) =
        open_block_log_ro_for_cross_check(blocks_dir, retained_dir, None, false, false)?
    {
        return verify_block_log_links_to_state_anchor(
            blocks_dir,
            &ro_log,
            anchor,
            strict_header_check,
        );
    }
    Ok(BlockLogAnchorBinding::Unbound)
}

fn verify_block_header_matches_indexed_id(
    blocks_dir: &Path,
    log: &BlockLog,
    block_num: u32,
    indexed_id: Checksum256,
    strict_header_check: bool,
) -> Result<Option<BlockHeader>> {
    let Some(raw) = log.get_raw_block_by_num(block_num)? else {
        if strict_header_check {
            return Err(BlockLogError::Corrupt(format!(
                "corrupt block log at {}: indexed block #{block_num} ({indexed_id}) has no readable payload",
                blocks_dir.display()
            ))
            .into());
        }
        tracing::warn!(
            dir = %blocks_dir.display(),
            block_num,
            indexed_id = %indexed_id,
            "skipping header verification against finalized state anchor: raw block payload unavailable"
        );
        return Ok(None);
    };
    let mut reader = FcReader::new(&raw);
    let header = match BlockHeader::fc_decode(&mut reader) {
        Ok(h) => h,
        Err(err) => {
            if strict_header_check {
                return Err(BlockLogError::Corrupt(format!(
                    "corrupt block #{block_num} header in unstamped block log at {} (indexed {indexed_id}): {err}",
                    blocks_dir.display()
                ))
                .into());
            }
            tracing::warn!(
                dir = %blocks_dir.display(),
                block_num,
                indexed_id = %indexed_id,
                error = %err,
                "skipping header verification against finalized state anchor: payload is not a decodable signed block header"
            );
            return Ok(None);
        }
    };
    let decoded_id = match header.block_id() {
        Ok(id) => id,
        Err(err) => {
            if strict_header_check {
                return Err(BlockLogError::Corrupt(format!(
                    "corrupt block #{block_num} header in unstamped block log at {} (indexed {indexed_id}): failed computing block_id: {err}",
                    blocks_dir.display()
                ))
                .into());
            }
            tracing::warn!(
                dir = %blocks_dir.display(),
                block_num,
                indexed_id = %indexed_id,
                error = %err,
                "skipping header verification against finalized state anchor: failed computing header block_id"
            );
            return Ok(None);
        }
    };
    if decoded_id != indexed_id {
        if strict_header_check {
            return Err(BlockLogError::Corrupt(format!(
                "corrupt block #{block_num} in unstamped block log at {}: indexed block_id {indexed_id} disagrees with decoded header block_id {decoded_id}",
                blocks_dir.display()
            ))
            .into());
        }
        tracing::warn!(
            dir = %blocks_dir.display(),
            block_num,
            indexed_id = %indexed_id,
            decoded_id = %decoded_id,
            "skipping header verification against finalized state anchor: indexed block_id disagrees with decoded header block_id"
        );
        return Ok(None);
    }
    Ok(Some(header))
}

fn verify_block_log_links_to_state_anchor(
    blocks_dir: &Path,
    log: &BlockLog,
    anchor: StateFinalizedAnchor,
    strict_header_check: bool,
) -> Result<BlockLogAnchorBinding> {
    // 1. Direct overlap at the state's finalized checkpoint height.
    if let Some(log_id) = log.get_block_id_by_num(anchor.block_num)? {
        if log_id != anchor.block_id {
            bail!(
                "co-located block log at {} block #{} has block_id {log_id}, contradicting co-located finalized state block #{} block_id {}; refusing to start or stamp stores",
                blocks_dir.display(),
                anchor.block_num,
                anchor.block_num,
                anchor.block_id
            );
        }
        if strict_header_check {
            let _ = verify_block_header_matches_indexed_id(
                blocks_dir,
                log,
                anchor.block_num,
                log_id,
                true,
            )?;
        }
        return Ok(BlockLogAnchorBinding::BoundByBlockId {
            height: anchor.block_num,
            block_id: anchor.block_id,
        });
    }

    // 2. Snapshot-forward case: block log starts immediately at `anchor.block_num + 1`.
    let next_bn = anchor.block_num.saturating_add(1);
    if log.first_block_num() == Some(next_bn)
        && let Some(next_id) = log.get_block_id_by_num(next_bn)?
    {
        let Some(header) = verify_block_header_matches_indexed_id(
            blocks_dir,
            log,
            next_bn,
            next_id,
            strict_header_check,
        )?
        else {
            return Ok(BlockLogAnchorBinding::Unbound);
        };
        if header.previous != anchor.block_id {
            bail!(
                "co-located block log at {} starts at block #{next_bn} ({next_id}) with previous_id {}, contradicting co-located finalized state block #{} block_id {}; refusing to start or stamp stores",
                blocks_dir.display(),
                header.previous,
                anchor.block_num,
                anchor.block_id
            );
        }
        return Ok(BlockLogAnchorBinding::BoundByBlockId {
            height: next_bn,
            block_id: next_id,
        });
    }

    // 3. Direct overlap at `anchor.block_num - 1` when state carries `header.previous`.
    if anchor.block_num > 1
        && let Some(expected_prev) = anchor.previous_block_id
        && let Some(log_prev_id) = log.get_block_id_by_num(anchor.block_num - 1)?
    {
        if log_prev_id != expected_prev {
            bail!(
                "co-located block log at {} block #{} has block_id {log_prev_id}, contradicting co-located finalized state parent block_id {expected_prev} (child #{} {}); refusing to start or stamp stores",
                blocks_dir.display(),
                anchor.block_num - 1,
                anchor.block_num,
                anchor.block_id
            );
        }
        if strict_header_check {
            let _ = verify_block_header_matches_indexed_id(
                blocks_dir,
                log,
                anchor.block_num - 1,
                log_prev_id,
                true,
            )?;
        }
        return Ok(BlockLogAnchorBinding::BoundByBlockId {
            height: anchor.block_num - 1,
            block_id: expected_prev,
        });
    }

    Ok(BlockLogAnchorBinding::Unbound)
}

/// Strictly read-only root-vs-state/block-log reconciliation for an unstamped legacy `ANTFRKDB` v1
/// `fork_db.dat` BEFORE upgrading it to v2.
///
/// Legacy v1 `fork_db.dat` carries no chain ID or profile identity. Before stamping it with a
/// v2 [`PersistedIdentity`], verify that its entries link cryptographically to the co-located
/// finalized state checkpoint (or bridging co-located `BlockLog`). Any mismatch refuses with BOTH
/// block IDs named in the error message.
pub(crate) fn verify_v1_fork_db_links_to_anchor(
    fork_db_path: &Path,
    v1_entries: &[(u32, Checksum256, Checksum256)],
    state_anchor: Option<StateFinalizedAnchor>,
    block_log: Option<&BlockLog>,
) -> Result<()> {
    if v1_entries.is_empty() {
        return Ok(());
    }
    let min_h = v1_entries
        .iter()
        .map(|(h, _, _)| *h)
        .min()
        .expect("non-empty v1_entries");
    let max_h = v1_entries
        .iter()
        .map(|(h, _, _)| *h)
        .max()
        .expect("non-empty v1_entries");
    let roots: Vec<(u32, Checksum256, Checksum256)> = v1_entries
        .iter()
        .copied()
        .filter(|(h, _, _)| *h == min_h)
        .collect();
    let sample_root = roots[0];

    if let Some(anchor) = state_anchor {
        if min_h == anchor.block_num.saturating_add(1) {
            // Case A: v1 fork DB root starts immediately above state finalized checkpoint.
            if !roots.iter().any(|(_, _, prev)| *prev == anchor.block_id) {
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h} (block_id {}, previous_id {}) does not link to co-located finalized state block #{} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    sample_root.1,
                    sample_root.2,
                    anchor.block_num,
                    anchor.block_id
                );
            }
            return Ok(());
        }

        if min_h <= anchor.block_num && max_h >= anchor.block_num {
            // Case B: v1 fork DB spans state finalized checkpoint height.
            if !v1_entries
                .iter()
                .any(|(h, bid, _)| *h == anchor.block_num && *bid == anchor.block_id)
            {
                let observed = v1_entries
                    .iter()
                    .find(|(h, _, _)| *h == anchor.block_num)
                    .map_or(sample_root.1, |(_, bid, _)| *bid);
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: height #{} block_id {observed} (root #{min_h} previous_id {}) does not match co-located finalized state block #{} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    anchor.block_num,
                    sample_root.2,
                    anchor.block_num,
                    anchor.block_id
                );
            }
            if min_h > 1
                && let Some(log) = block_log
                && let Some(log_parent_id) = log.get_block_id_by_num(min_h - 1)?
                && !roots.iter().any(|(_, _, prev)| *prev == log_parent_id)
            {
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h} (block_id {}, previous_id {}) does not link to co-located block log block #{} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    sample_root.1,
                    sample_root.2,
                    min_h - 1,
                    log_parent_id
                );
            }
            return Ok(());
        }

        if min_h > anchor.block_num.saturating_add(1) {
            // Case C: v1 fork DB starts above state checkpoint (e.g. disjoint BlockLog + fork_db).
            if let Some(log) = block_log
                && let Some(log_parent_id) = log.get_block_id_by_num(min_h - 1)?
            {
                if !roots.iter().any(|(_, _, prev)| *prev == log_parent_id) {
                    bail!(
                        "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h} (block_id {}, previous_id {}) does not link to co-located block log block #{} (block_id {}, state finalized #{} block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                        fork_db_path.display(),
                        sample_root.1,
                        sample_root.2,
                        min_h - 1,
                        log_parent_id,
                        anchor.block_num,
                        anchor.block_id
                    );
                }
                return Ok(());
            }
            bail!(
                "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h} (block_id {}, previous_id {}) cannot be linked to co-located finalized state block #{} (block_id {}) or co-located block log{FORK_DB_V1_MIGRATION_HINT}",
                fork_db_path.display(),
                sample_root.1,
                sample_root.2,
                anchor.block_num,
                anchor.block_id
            );
        }

        // Case D: all v1 fork DB entries sit strictly below `anchor.block_num`.
        if let Some(log) = block_log {
            for check_h in [max_h, min_h] {
                if let Some(log_id) = log.get_block_id_by_num(check_h)? {
                    if !v1_entries
                        .iter()
                        .any(|(h, bid, _)| *h == check_h && *bid == log_id)
                    {
                        let observed = v1_entries
                            .iter()
                            .find(|(h, _, _)| *h == check_h)
                            .map_or(sample_root.1, |(_, bid, _)| *bid);
                        bail!(
                            "refusing to migrate unstamped v1 fork_db.dat at {}: block #{check_h} block_id {observed} does not match co-located block log block #{check_h} (block_id {}, state finalized #{} block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                            fork_db_path.display(),
                            log_id,
                            anchor.block_num,
                            anchor.block_id
                        );
                    }
                    return Ok(());
                }
            }
        }
        if max_h == anchor.block_num.saturating_sub(1)
            && let Some(expected_prev) = anchor.previous_block_id
        {
            if !v1_entries
                .iter()
                .any(|(h, bid, _)| *h == max_h && *bid == expected_prev)
            {
                let observed = v1_entries
                    .iter()
                    .find(|(h, _, _)| *h == max_h)
                    .map_or(sample_root.1, |(_, bid, _)| *bid);
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: block #{max_h} block_id {observed} does not match co-located finalized state parent block_id {expected_prev} (state finalized #{} block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    anchor.block_num,
                    anchor.block_id
                );
            }
            return Ok(());
        }
        bail!(
            "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h}..=#{max_h} (block_id {}, previous_id {}) sits below and does not link to co-located finalized state block #{} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
            fork_db_path.display(),
            sample_root.1,
            sample_root.2,
            anchor.block_num,
            anchor.block_id
        );
    }

    // No persistent state anchor yet; reconcile against co-located BlockLog if available.
    if let Some(log) = block_log {
        if min_h > 1
            && let Some(log_parent_id) = log.get_block_id_by_num(min_h - 1)?
        {
            if !roots.iter().any(|(_, _, prev)| *prev == log_parent_id) {
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: root block #{min_h} (block_id {}, previous_id {}) does not link to co-located block log block #{} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    sample_root.1,
                    sample_root.2,
                    min_h - 1,
                    log_parent_id
                );
            }
            return Ok(());
        }
        if let (Some(b_first), Some(b_last)) = (log.first_block_num(), log.last_block_num()) {
            let overlap_start = min_h.max(b_first);
            let overlap_end = max_h.min(b_last);
            if overlap_start <= overlap_end
                && let Some(log_id) = log.get_block_id_by_num(overlap_start)?
                && !v1_entries
                    .iter()
                    .any(|(h, bid, _)| *h == overlap_start && *bid == log_id)
            {
                let observed = v1_entries
                    .iter()
                    .find(|(h, _, _)| *h == overlap_start)
                    .map_or(sample_root.1, |(_, bid, _)| *bid);
                bail!(
                    "refusing to migrate unstamped v1 fork_db.dat at {}: block #{overlap_start} block_id {observed} does not match co-located block log block #{overlap_start} (block_id {}){FORK_DB_V1_MIGRATION_HINT}",
                    fork_db_path.display(),
                    log_id
                );
            }
        }
    }

    Ok(())
}

/// Verifies ALL co-located stores (`BlockLog`, `ForkDbStore`, `ShipDiskStore`, and existing
/// State DB) strictly read-only BEFORE opening any store read-write or stamping any persisted
/// identity (using the canonical Spring [`SlotMap`]).
pub fn verify_colocated_stores_read_only(check: &ColocatedStoreCheck<'_>) -> Result<()> {
    verify_colocated_stores_with_slot_map_read_only(check, SlotMap::spring_ref())
}

/// Verifies ALL co-located stores strictly read-only against `check.expected` AND
/// `expected_slot_map` BEFORE opening any store read-write or stamping any metadata.
pub fn verify_colocated_stores_with_slot_map_read_only(
    check: &ColocatedStoreCheck<'_>,
    expected_slot_map: &SlotMap,
) -> Result<()> {
    verify_colocated_stores_read_only_detailed(check, expected_slot_map).map(|_| ())
}

/// Detailed read-only co-located store preflight returning whether `BlockLog` segment boundaries
/// were already verified and whether an existing `BlockLog` was bound to the finalized state
/// anchor by block ID.
pub(crate) fn verify_colocated_stores_read_only_detailed(
    check: &ColocatedStoreCheck<'_>,
    expected_slot_map: &SlotMap,
) -> Result<ColocatedPreflightOutcome> {
    check
        .expected
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid expected persisted identity: {e}"))?;

    // 1. Co-located BlockLog (`block_identity.bin`, Spring preamble, `hybrid_cutoff.toml`,
    //    Spring-only migration, and retained-segment boundary continuity) + configured Hybrid RO
    //    Spring source. Open the read-only `BlockLog` handle AT MOST ONCE and reuse it for
    //    Steps 3b and 3c so rotated multi-segment logs are never scanned multiple times.
    let mut block_log_outcome: Option<BlockLogIdentityCheckOutcome> = None;
    let mut ro_block_log: Option<BlockLog> = None;
    let mut block_log_boundaries_verified = false;
    if let Some(blocks_dir) = check.blocks_dir {
        let outcome = BlockLog::verify_identity_metadata_read_only(
            blocks_dir,
            check.expected,
            check.blocks_retained_dir,
        )
        .with_context(|| {
            format!(
                "co-located block log identity verification failed at {}",
                blocks_dir.display()
            )
        })?;
        block_log_outcome = Some(outcome);
        if matches!(
            outcome,
            BlockLogIdentityCheckOutcome::Matched
                | BlockLogIdentityCheckOutcome::UnstampedSpringMigratable
        ) {
            let strict_header_check =
                outcome == BlockLogIdentityCheckOutcome::UnstampedSpringMigratable;
            ro_block_log = open_block_log_ro_for_cross_check(
                blocks_dir,
                check.blocks_retained_dir,
                Some(check.expected.chain_id),
                true,
                strict_header_check,
            )?;
            block_log_boundaries_verified = ro_block_log.is_some();
        }
    }
    if let Some(spring_blocks_dir) = check
        .blocks_spring_dir
        .filter(|p| !p.as_os_str().is_empty())
    {
        if let Some(found) =
            BlockLog::read_persisted_identity(spring_blocks_dir).with_context(|| {
                format!(
                    "failed inspecting Hybrid Spring block log identity at {}",
                    spring_blocks_dir.display()
                )
            })?
            && let Some(mismatch) = check.expected.describe_mismatch(&found)
        {
            bail!(
                "configured Hybrid Spring block log at {} persisted identity mismatch: {mismatch} (found: {found}; expected: {})",
                spring_blocks_dir.display(),
                check.expected
            );
        }
        if let Some(found_cid) = inspect_spring_block_log_chain_id_ro(
            spring_blocks_dir,
            check.blocks_spring_retained_dir,
        )? && found_cid != check.expected.chain_id
        {
            bail!(
                "configured Hybrid Spring block log at {} belongs to chain_id {found_cid}, refusing to start or stamp stores against expected chain_id {}",
                spring_blocks_dir.display(),
                check.expected.chain_id
            );
        }
    }

    // 1b. Co-located ForkDbStore (`fork_db.dat`): refuses wrong-chain/wrong-profile v2, future
    //     version > 2, intact-CRC invalid embedded identity, and non-Spring v1 BEFORE stamping any
    //     store, while allowing genuinely torn/CRC-corrupt files through to
    //     `ForkDbStore::open_or_recover_with_identity`.
    let mut fork_db_outcome: Option<ForkDbIdentityCheckOutcome> = None;
    if let Some(fork_db_path) = check.fork_db_path {
        let outcome = ForkDbStore::verify_identity_read_only(fork_db_path, check.expected)
            .with_context(|| {
                format!(
                    "co-located fork_db.dat identity verification failed at {}",
                    fork_db_path.display()
                )
            })?;
        fork_db_outcome = Some(outcome);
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

    // 2b. Bidirectional co-located BlockLog <-> SHiP overlapping block_id cross-check (read-only):
    // whenever EITHER `ShipDiskStore` OR `BlockLog` is unstamped and carries no recorded manifest
    // or preamble `chain_id`, cheaply compare an overlapping block's `block_id` before stamping
    // ANY store.
    if !check.skip_ship_initial_state_manifest
        && let (Some(blocks_dir), Some(ship_dir)) = (check.blocks_dir, check.ship_dir)
        && blocks_dir.is_dir()
        && ship_dir.is_dir()
    {
        let ship_lacks_chain_id = ShipDiskStore::read_persisted_identity(ship_dir)?.is_none()
            && ShipDiskStore::inspect_existing_chain_id(ship_dir)?.is_none();
        let blocks_lacks_chain_id = block_log_outcome
            == Some(BlockLogIdentityCheckOutcome::UnstampedSpringMigratable)
            && BlockLog::inspect_existing_chain_id_read_only(
                blocks_dir,
                check.blocks_retained_dir,
            )?
            .is_none();
        if (ship_lacks_chain_id || blocks_lacks_chain_id)
            && let Some((height, block_log_id, ship_id)) =
                crate::repack::probe_colocated_block_log_ship_overlap_ro(
                    blocks_dir,
                    check.blocks_retained_dir,
                    ship_dir,
                    check.ship_retained_dir,
                )
            && block_log_id != ship_id
        {
            let ship_label = if ship_lacks_chain_id {
                "unstamped SHiP store"
            } else {
                "co-located SHiP store"
            };
            let blocks_label = if blocks_lacks_chain_id {
                "unstamped co-located block log"
            } else {
                "co-located block log"
            };
            bail!(
                "{blocks_label} at {} (block #{height} id {block_log_id}) conflicts with {ship_label} at {} (block #{height} id {ship_id}); refusing to start or stamp stores",
                blocks_dir.display(),
                ship_dir.display()
            );
        }
    }

    // 3. Co-located existing persistent State DB (strictly read-only) + finalized anchor extraction
    let state_anchor = if let Some(state_path) = check.state_path {
        verify_existing_state_db_read_only_with_anchor(
            check.state_backend,
            state_path,
            check.expected,
            expected_slot_map,
            check.reset_from_snapshot,
        )?
    } else {
        None
    };

    // 3b. Cross-store block-ID binding for co-located BlockLog and unstamped v1 `fork_db.dat`
    //     against the finalized state anchor BEFORE stamping any store (reusing the single RO
    //     `BlockLog` handle opened in Step 1).
    let mut block_log_anchor_binding = BlockLogAnchorBinding::Unbound;
    if let (Some(blocks_dir), Some(ro_log), Some(anchor)) =
        (check.blocks_dir, ro_block_log.as_ref(), state_anchor)
        && !check.reset_from_snapshot
    {
        let strict_header_check =
            block_log_outcome == Some(BlockLogIdentityCheckOutcome::UnstampedSpringMigratable);
        block_log_anchor_binding = verify_block_log_links_to_state_anchor(
            blocks_dir,
            ro_log,
            anchor,
            strict_header_check,
        )?;
    }

    // 3c. Unstamped v1 `fork_db.dat` root-vs-state/block-log reconciliation BEFORE stamping.
    if let Some(fork_db_path) = check.fork_db_path
        && fork_db_outcome == Some(ForkDbIdentityCheckOutcome::UnstampedV1SpringMigratable)
        && let Some(v1_entries) = ForkDbStore::read_v1_entry_headers_read_only(fork_db_path)
            .with_context(|| {
                format!(
                    "failed inspecting v1 fork_db.dat entries at {}",
                    fork_db_path.display()
                )
            })?
    {
        verify_v1_fork_db_links_to_anchor(
            fork_db_path,
            &v1_entries,
            state_anchor,
            ro_block_log.as_ref(),
        )?;
    }

    Ok(ColocatedPreflightOutcome {
        block_log_boundaries_verified,
        block_log_anchor_binding,
    })
}
