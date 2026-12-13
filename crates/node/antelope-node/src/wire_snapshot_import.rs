//! Trust-anchored WIRE v1 / BLAKE3 portable snapshot importer for `WireSysioV1` nodes.
//!
//! Security & crash-safety contract (`specs/wire-sysio-parity.md`):
//! 1. **Strict profile gating:** only [`ProtocolProfile::WireSysioV1`] [`ChainSpec`]s are
//!    accepted; Spring specs are rejected before touching snapshot bytes or state storage.
//! 2. **Mandatory independent trust anchor:** because a WIRE v1 snapshot's footer `root_hash`
//!    is self-contained inside the untrusted file (integrity only, not authenticity), callers
//!    MUST supply an explicit operator-verified 64-hex BLAKE3 `--expected-snapshot-root`.
//!    Missing, empty, malformed, or mismatched roots fail closed BEFORE any state directory
//!    or database is created or modified.
//! 3. **Full pre-publish validation:** container header/footer, untrusted section index bounds,
//!    section schema allowlist, contiguous physical order, per-section BLAKE3 digests, footer
//!    root hash, `chain_id` match, zero preactivated features, block summary count, duplicate
//!    `trx_id` detection, parent-before-child permission ordering, and active KV config ceilings
//!    are ALL verified before opening or mutating the target MDBX state store.
//! 4. **16 KiB Wire MDBX layout (`R1`/`R2`):** state is opened exclusively with
//!    [`MdbxOptions::for_wire_profile`], creating 16 KiB pages and rejecting undersized 4 KiB
//!    environments on open.
//! 5. **Crash-safe publication (`PRR-058`):** guarded by both [`SnapshotImportMarker`] and the
//!    in-DB [`META_SNAPSHOT_LOADING_KEY`] sentinel, cleared atomically alongside
//!    [`META_CHECKPOINT_KEY`] / [`META_CHECKPOINT_V2_KEY`] in the final durable sync batch.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use antelope_chain::authority::{Authority, PermissionLevelWeight, WaitWeight};
use antelope_chain::state_adapter::{ChainPermissionRow, put_chain_permission};
use antelope_primitives::sysio::SysioPublicKey;
use antelope_primitives::{
    ChainSpec, FcEncode, FcWriter, KeyWeight, PermissionLevel, ProtocolProfile,
};
use antelope_snapshot::wire_v1::{
    WireAccountMetadataRow, WireAccountRow, WireBlockStateRow, WireBlockSummaryRow, WireCodeRow,
    WireContractRootRow, WireDynamicGlobalPropertyRow, WireGlobalPropertyRow,
    WireKvIndexRow as SnapshotWireKvIndexRow, WireKvRow as SnapshotWireKvRow,
    WirePermissionLinkRow, WirePermissionRow, WireProtocolStateRow, WireResourceLimitsConfigRow,
    WireResourceLimitsStateRow, WireResourcePendingRow, WireResourceRow, WireSnapshotSection,
    WireTransactionDedupRow, WireV1ReadOptions, WireV1SnapshotReader,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    PermissionLinkRow, ProducerAuthoritySchedule as StateProducerAuthoritySchedule,
    ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
    ResourceUsageRow, TransactionRow, UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, DurabilityMode, FinalizedBackend, FinalizedCheckpoint, FinalizedCheckpointV2,
    KvLimits, META_CHECKPOINT_KEY, META_CHECKPOINT_V2_KEY, META_SNAPSHOT_LOADING_KEY, MdbxBackend,
    MdbxOptions, ReversibleLimits, StorageSlot, StorageWriteOp, WireKvIndexRow, WireKvRow,
};
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::snapshot_import_marker::{SnapshotImportMarker, ensure_no_interrupted_snapshot_import};

/// Snapshot metadata key storing the raw FC-encoded `sysio::chain::block_state` singleton.
pub const META_WIRE_BLOCK_STATE_KEY: &[u8] = b"wire_block_state:v1";

/// Snapshot metadata key storing the verified 32-byte BLAKE3 snapshot root hash.
pub const META_WIRE_SNAPSHOT_ROOT_KEY: &[u8] = b"wire_snapshot_root:v1";

/// Snapshot metadata key storing FC-encoded `resource_pending_object` rows from WIRE v1 snapshots.
pub const META_WIRE_RESOURCE_PENDING_KEY: &[u8] = b"wire_resource_pending:v1";

/// Snapshot metadata key storing FC-encoded `contract_root_object` rows when enabled.
pub const META_WIRE_CONTRACT_ROOTS_KEY: &[u8] = b"wire_contract_roots:v1";

/// Request parameters for importing a WIRE v1 / BLAKE3 snapshot into a Wire-profile MDBX store.
#[derive(Debug, Clone)]
pub struct WireSnapshotImportRequest {
    /// Runtime [`ChainSpec`] — MUST have `extensions.profile == ProtocolProfile::WireSysioV1`.
    pub spec: ChainSpec,
    /// Path to the WIRE v1 binary snapshot file.
    pub snapshot_path: PathBuf,
    /// Target MDBX directory path (e.g. `<data-dir>/state-mdbx`).
    pub state_path: PathBuf,
    /// Required operator-supplied 64-character hex BLAKE3 snapshot root hash trust anchor.
    ///
    /// Missing (`None`) or empty values are rejected unconditionally before touching disk.
    pub expected_snapshot_root: Option<String>,
    /// Whether `sysio::chain::contract_root_object` is expected in the snapshot.
    pub expect_contract_roots: bool,
    /// Whether `sysio::chain::block_summary_object` must contain all 65,536 rows (`true` for
    /// production imports; may be relaxed only for synthetic dev/test snapshots).
    pub require_full_block_summaries: bool,
    /// Allow wiping an existing state directory (or interrupted import marker) before importing.
    pub reset_from_snapshot: bool,
}

/// Machine-readable report returned after a successful trust-anchored WIRE v1 snapshot import.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WireSnapshotImportReport {
    /// Verified WIRE v1 schema version (`1`).
    pub schema_version: u32,
    /// Verified 64-hex BLAKE3 root hash matching `--expected-snapshot-root`.
    pub root_hash: String,
    /// Verified 64-hex chain ID matching `spec.network.chain_id`.
    pub chain_id: String,
    /// Snapshot head block number.
    pub head_block_num: u32,
    /// Snapshot head block ID (64-hex).
    pub head_block_id: String,
    /// Number of verified snapshot sections.
    pub section_count: usize,
    /// Total logical rows imported across all sections.
    pub total_rows: u64,
    /// Per-section imported row counts keyed by upstream section name.
    pub section_rows: BTreeMap<String, u64>,
    /// Target MDBX state directory path.
    pub state_path: String,
    /// Active MDBX page size in bytes (`16,384` for newly created Wire stores).
    pub mdbx_page_size_bytes: u32,
    /// Active MDBX maximum key size in bytes (`>= 3,084` for Wire KV secondary index keys).
    pub mdbx_max_key_size_bytes: usize,
}

/// Parses and validates an explicit operator-supplied 64-character hex BLAKE3 snapshot root.
///
/// Rejects `None`, empty strings, wrong lengths, and non-hex characters so unanchored imports
/// can never slip past API or CLI entry points.
pub fn parse_expected_snapshot_root(raw: Option<&str>) -> Result<[u8; 32]> {
    let raw = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "WIRE v1 snapshot import requires an explicit trust anchor: pass --expected-snapshot-root <64-hex-blake3>"
            )
        })?;
    let hex_str = raw.strip_prefix("0x").unwrap_or(raw);
    if hex_str.len() != 64 {
        bail!(
            "invalid --expected-snapshot-root '{}': expected 64 hex characters (32-byte BLAKE3 digest), got {} chars",
            raw,
            hex_str.len()
        );
    }
    let decoded = hex::decode(hex_str).with_context(|| {
        format!("invalid --expected-snapshot-root '{raw}': not valid hexadecimal")
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Returns [`MdbxOptions`] matching `profile` (`16 KiB` pages + 3,084 B key-size guard for
/// `WireSysioV1`; OS default layout for `Spring`).
#[must_use]
pub fn mdbx_options_for_profile(profile: ProtocolProfile) -> MdbxOptions {
    match profile {
        ProtocolProfile::WireSysioV1 => MdbxOptions::for_wire_profile(),
        ProtocolProfile::Spring => MdbxOptions::default(),
    }
}

/// Validates and imports a trust-anchored WIRE v1 / BLAKE3 snapshot into a 16 KiB Wire MDBX store.
///
/// All cryptographic, structural, chain-ID, schema, and semantic validations run BEFORE any
/// target directory or MDBX environment is created or mutated.
pub fn import_wire_v1_snapshot(
    req: &WireSnapshotImportRequest,
) -> Result<WireSnapshotImportReport> {
    // 1. Strict ChainSpec profile gate (never infer Wire from filenames or fallback).
    req.spec.validate().context("invalid ChainSpec")?;
    if req.spec.extensions.profile != ProtocolProfile::WireSysioV1 {
        bail!(
            "WIRE v1 snapshot import requires ChainSpec profile 'wire_sysio_v1' (found '{:?}')",
            req.spec.extensions.profile
        );
    }

    // 2. Mandatory independent operator-supplied BLAKE3 trust anchor.
    let expected_root = parse_expected_snapshot_root(req.expected_snapshot_root.as_deref())?;

    // 3. Guard target state store BEFORE reading/decoding if an interrupted import exists
    //    or if a populated store already exists without `--reset-from-snapshot`.
    ensure_no_interrupted_snapshot_import(&req.state_path, req.reset_from_snapshot)?;
    if !req.reset_from_snapshot && req.state_path.join("mdbx.dat").exists() {
        bail!(
            "target MDBX state store {} already exists; pass --reset-from-snapshot to wipe and re-import",
            req.state_path.display()
        );
    }

    // 4. Read snapshot file and verify container, index, BLAKE3 hashes, trust anchor, and
    //    ALL sections BEFORE creating or mutating any state on disk.
    let bytes = fs::read(&req.snapshot_path).with_context(|| {
        format!(
            "failed reading WIRE v1 snapshot file {}",
            req.snapshot_path.display()
        )
    })?;
    let read_opts = WireV1ReadOptions {
        expect_contract_roots: req.expect_contract_roots,
        require_full_block_summaries: req.require_full_block_summaries,
    };
    let reader = WireV1SnapshotReader::open_for_spec(&req.spec, &bytes, read_opts)
        .context("WIRE v1 snapshot container/index/BLAKE3 verification failed")?;

    let actual_root = reader.root_hash();
    if actual_root != expected_root {
        bail!(
            "WIRE v1 snapshot root hash mismatch (trust anchor rejected): expected {}, snapshot footer has {}",
            hex::encode(expected_root),
            hex::encode(actual_root)
        );
    }

    let summary = reader
        .validate_all_sections(Some(req.spec.network.chain_id))
        .context("WIRE v1 snapshot full section validation failed")?;

    // Pre-decode singletons and validate active KV config bounds + permission keys BEFORE
    // publishing anything to disk.
    let block_state: WireBlockStateRow = reader
        .read_singleton(WireSnapshotSection::BlockState)
        .context("failed decoding wire block_state")?;
    let global_prop: WireGlobalPropertyRow = reader
        .read_singleton(WireSnapshotSection::GlobalProperty)
        .context("failed decoding wire global_property_object")?;
    let protocol_state: WireProtocolStateRow = reader
        .read_singleton(WireSnapshotSection::ProtocolState)
        .context("failed decoding wire protocol_state_object")?;
    let dyn_global_prop: WireDynamicGlobalPropertyRow = reader
        .read_singleton(WireSnapshotSection::DynamicGlobalProperty)
        .context("failed decoding wire dynamic_global_property_object")?;
    let rl_state: WireResourceLimitsStateRow = reader
        .read_singleton(WireSnapshotSection::ResourceLimitsState)
        .context("failed decoding wire resource_limits_state_object")?;
    let rl_config: WireResourceLimitsConfigRow = reader
        .read_singleton(WireSnapshotSection::ResourceLimitsConfig)
        .context("failed decoding wire resource_limits_config_object")?;

    let kv_limits = KvLimits {
        max_key_size: global_prop.configuration.max_kv_key_size,
        max_value_size: global_prop.configuration.max_kv_value_size,
        max_secondary_key_size: global_prop.configuration.max_kv_secondary_key_size,
        max_iterators: antelope_state::KV_DEFAULT_MAX_ITERATORS,
    };
    kv_limits.validate().with_context(|| {
        format!(
            "WIRE v1 snapshot global_property_object contains out-of-range KV limits: {kv_limits:?}"
        )
    })?;

    // Validate all permission keys can be represented cleanly before touching disk.
    let mut converted_permissions: Vec<ChainPermissionRow> = Vec::new();
    reader
        .for_each_row::<WirePermissionRow>(WireSnapshotSection::Permission, |row| {
            converted_permissions.push(wire_permission_to_chain(&row).map_err(|e| {
                antelope_snapshot::SnapshotError::MalformedSection {
                    section: WireSnapshotSection::Permission.section_name().to_owned(),
                    detail: e.to_string(),
                }
            })?);
            Ok(())
        })
        .context("failed converting wire permission_object rows")?;

    let block_state_bytes = block_state
        .to_fc_bytes()
        .context("failed re-encoding wire block_state")?;
    let block_time_us = req
        .spec
        .timing
        .slot_to_timestamp_us(block_state.header.timestamp)
        .context("failed computing wire block timestamp")?;

    // 5. Validation passed 100%. Begin crash-safe import publication.
    let marker = SnapshotImportMarker::begin(&req.state_path).with_context(|| {
        format!(
            "failed creating snapshot import marker for {}",
            req.state_path.display()
        )
    })?;

    if req.reset_from_snapshot && req.state_path.exists() {
        fs::remove_dir_all(&req.state_path).with_context(|| {
            format!(
                "failed wiping existing MDBX directory {} for --reset-from-snapshot",
                req.state_path.display()
            )
        })?;
    }

    let mdbx_opts = mdbx_options_for_profile(req.spec.extensions.profile);
    let backend = Arc::new(
        MdbxBackend::open_or_create_with_options(
            &req.state_path,
            DurabilityMode::NoMetaSync,
            mdbx_opts,
        )
        .with_context(|| {
            format!(
                "failed opening Wire-profile MDBX state at {}",
                req.state_path.display()
            )
        })?,
    );
    let mdbx_page_size_bytes = backend
        .page_size()
        .context("failed querying Wire MDBX page size")?;
    let mdbx_max_key_size_bytes = backend
        .max_key_size()
        .context("failed querying Wire MDBX max key size")?;

    // PRR-058: persist in-DB sentinel durably before writing any state rows.
    backend
        .apply_batch(
            &[StorageWriteOp::Put {
                slot: StorageSlot::SnapshotMeta,
                key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                value: b"in_progress".to_vec(),
            }],
            Some(DurabilityMode::Durable),
        )
        .context("failed persisting in-DB snapshot loading sentinel")?;

    let mut state = ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
    let mut blk = state
        .open_block_session()
        .context("failed opening block session for wire snapshot import")?;

    // 6. Populate all Wire state tables from verified snapshot sections.
    // Accounts & account metadata (join `account_object` seqs with `account_metadata_object`).
    let mut account_seqs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    reader
        .for_each_row::<WireAccountRow>(WireSnapshotSection::Account, |row| {
            account_seqs.insert(row.name.as_u64(), (row.recv_sequence, row.auth_sequence));
            Ok(())
        })
        .context("failed reading wire account_object")?;

    let mut seen_meta_accounts = std::collections::BTreeSet::new();
    reader
        .for_each_row::<WireAccountMetadataRow>(WireSnapshotSection::AccountMetadata, |row| {
            let name_raw = row.name.as_u64();
            let (recv_sequence, auth_sequence) =
                account_seqs.get(&name_raw).copied().unwrap_or((0, 0));
            seen_meta_accounts.insert(name_raw);
            blk.put_account(&AccountRow {
                name: name_raw,
                creation_date: 0,
                abi: row.abi,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::AccountMetadata
                    .section_name()
                    .to_owned(),
                detail: e.to_string(),
            })?;
            blk.put_account_metadata(&AccountMetadataRow {
                name: name_raw,
                recv_sequence,
                auth_sequence,
                code_sequence: row.code_sequence,
                abi_sequence: row.abi_sequence,
                code_hash: row.code_hash.0,
                last_code_update: row.last_code_update,
                flags: row.flags,
                vm_type: row.vm_type,
                vm_version: row.vm_version,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::AccountMetadata
                    .section_name()
                    .to_owned(),
                detail: e.to_string(),
            })?;
            Ok(())
        })
        .context("failed importing wire account_metadata_object")?;

    for (name_raw, (recv_sequence, auth_sequence)) in account_seqs {
        if seen_meta_accounts.contains(&name_raw) {
            continue;
        }
        blk.put_account(&AccountRow {
            name: name_raw,
            creation_date: 0,
            abi: Vec::new(),
        })
        .context("failed importing account without metadata row")?;
        blk.put_account_metadata(&AccountMetadataRow {
            name: name_raw,
            recv_sequence,
            auth_sequence,
            code_sequence: 0,
            abi_sequence: 0,
            code_hash: [0u8; 32],
            last_code_update: 0,
            flags: 0,
            vm_type: 0,
            vm_version: 0,
        })
        .context("failed importing default metadata row for account")?;
    }

    // Global properties + Wire KV limits.
    blk.put_global_property(&GlobalPropertyRow {
        proposed_schedule_block_num: None,
        proposed_schedule: StateProducerAuthoritySchedule {
            version: 0,
            producers: Vec::new(),
        },
        configuration: wire_chain_config_to_state(&global_prop.configuration),
        chain_id: global_prop.chain_id.0,
        wasm_configuration: StateWasmConfig {
            max_mutable_global_bytes: global_prop.wasm_configuration.max_mutable_global_bytes,
            max_table_elements: global_prop.wasm_configuration.max_table_elements,
            max_section_elements: global_prop.wasm_configuration.max_section_elements,
            max_linear_memory_init: global_prop.wasm_configuration.max_linear_memory_init,
            max_func_local_bytes: global_prop.wasm_configuration.max_func_local_bytes,
            max_nested_structures: global_prop.wasm_configuration.max_nested_structures,
            max_symbol_bytes: global_prop.wasm_configuration.max_symbol_bytes,
            max_module_bytes: global_prop.wasm_configuration.max_module_bytes,
            max_code_bytes: global_prop.wasm_configuration.max_code_bytes,
            max_pages: global_prop.wasm_configuration.max_pages,
            max_call_depth: global_prop.wasm_configuration.max_call_depth,
        },
    })
    .context("failed storing global_property_object")?;
    blk.put_wire_kv_limits(&kv_limits)
        .context("failed storing wire_kv_limits")?;

    // Protocol state.
    blk.put_protocol_state(&ProtocolStateRow {
        activated_protocol_features: protocol_state
            .activated_protocol_features
            .iter()
            .map(|f| ActivatedProtocolFeature {
                feature_digest: f.feature_digest.0,
                activation_block_num: f.activation_block_num,
            })
            .collect(),
        preactivated_protocol_features: Vec::new(),
        whitelisted_intrinsics: protocol_state.whitelisted_intrinsics,
        // Wire supports K1, R1, WA, EM, ED (and BLS shim tag 5) natively at genesis.
        num_supported_key_types: 6,
    })
    .context("failed storing protocol_state_object")?;

    // Dynamic global property.
    blk.put_dynamic_global_property(&DynamicGlobalPropertyRow {
        global_action_sequence: dyn_global_prop.global_action_sequence,
    })
    .context("failed storing dynamic_global_property_object")?;

    // Block summaries (0..summary_count).
    let mut summary_idx: u16 = 0;
    reader
        .for_each_row::<WireBlockSummaryRow>(WireSnapshotSection::BlockSummary, |row| {
            blk.put_block_summary(
                summary_idx,
                &BlockSummaryRow {
                    block_id: row.block_id.0,
                },
            )
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::BlockSummary.section_name().to_owned(),
                detail: e.to_string(),
            })?;
            summary_idx = summary_idx.wrapping_add(1);
            Ok(())
        })
        .context("failed importing wire block_summary_object")?;

    // Code objects.
    reader
        .for_each_row::<WireCodeRow>(WireSnapshotSection::Code, |row| {
            blk.put_code(&CodeRow {
                code_hash: row.code_hash.0,
                code: row.code,
                code_ref_count: row.code_ref_count,
                first_block_used: row.first_block_used,
                vm_type: row.vm_type,
                vm_version: row.vm_version,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::Code.section_name().to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire code_object")?;

    // Transaction dedup.
    reader
        .for_each_row::<WireTransactionDedupRow>(WireSnapshotSection::TransactionDedup, |row| {
            blk.put_transaction(&TransactionRow {
                expiration: row.expiration,
                trx_id: row.trx_id.0,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::TransactionDedup
                    .section_name()
                    .to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire transaction_dedup")?;

    // Wire KV primary rows.
    reader
        .for_each_row::<SnapshotWireKvRow>(WireSnapshotSection::KvObject, |row| {
            blk.put_wire_kv_row(&WireKvRow {
                code: row.code.as_u64(),
                table_id: row.table_id,
                payer: row.payer.as_u64(),
                key: row.key,
                value: row.value,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::KvObject.section_name().to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire kv_object")?;

    // Wire KV secondary index rows.
    reader
        .for_each_row::<SnapshotWireKvIndexRow>(WireSnapshotSection::KvIndexObject, |row| {
            blk.put_wire_kv_index_row(&WireKvIndexRow {
                code: row.code.as_u64(),
                table_id: row.table_id,
                payer: row.payer.as_u64(),
                sec_key: row.sec_key,
                pri_key: row.pri_key,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::KvIndexObject.section_name().to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire kv_index_object")?;

    // Permissions (already validated parent-before-child & key types).
    for perm in &converted_permissions {
        put_chain_permission(&mut blk, perm).context("failed storing wire permission_object")?;
    }

    // Permission links.
    reader
        .for_each_row::<WirePermissionLinkRow>(WireSnapshotSection::PermissionLink, |row| {
            blk.put_permission_link(&PermissionLinkRow {
                account: row.account.as_u64(),
                code: row.code.as_u64(),
                message_type: row.message_type.as_u64(),
                required_permission: row.required_permission.as_u64(),
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::PermissionLink
                    .section_name()
                    .to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire permission_link_object")?;

    // Resource objects -> ResourceLimits + ResourceUsage.
    reader
        .for_each_row::<WireResourceRow>(WireSnapshotSection::Resource, |row| {
            let owner = row.owner.as_u64();
            blk.put_resource_limits(&ResourceLimitsRow {
                owner,
                net_weight: row.net_weight,
                cpu_weight: row.cpu_weight,
                ram_bytes: row.ram_bytes,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::Resource.section_name().to_owned(),
                detail: e.to_string(),
            })?;
            blk.put_resource_usage(&ResourceUsageRow {
                owner,
                net_usage: UsageAccumulator {
                    last_ordinal: row.net_usage.last_ordinal,
                    value_ex: row.net_usage.value_ex,
                    consumed: row.net_usage.consumed,
                },
                cpu_usage: UsageAccumulator {
                    last_ordinal: row.cpu_usage.last_ordinal,
                    value_ex: row.cpu_usage.value_ex,
                    consumed: row.cpu_usage.consumed,
                },
                ram_usage: row.ram_usage,
            })
            .map_err(|e| antelope_snapshot::SnapshotError::MalformedSection {
                section: WireSnapshotSection::Resource.section_name().to_owned(),
                detail: e.to_string(),
            })
        })
        .context("failed importing wire resource_object")?;

    // Pending resource limit updates (preserved losslessly in SnapshotMeta).
    let mut pending_resources: Vec<WireResourcePendingRow> = Vec::new();
    reader
        .for_each_row::<WireResourcePendingRow>(WireSnapshotSection::ResourcePending, |row| {
            pending_resources.push(row);
            Ok(())
        })
        .context("failed reading wire resource_pending_object")?;
    if !pending_resources.is_empty() {
        let mut w = FcWriter::new();
        pending_resources
            .fc_encode(&mut w)
            .context("failed encoding wire resource_pending_object")?;
        blk.put_slot(
            StorageSlot::SnapshotMeta,
            META_WIRE_RESOURCE_PENDING_KEY.to_vec(),
            w.into_bytes(),
        )
        .context("failed storing wire resource_pending_object metadata")?;
    }

    // Resource limits state & config.
    blk.put_resource_limits_state(&ResourceLimitsStateRow {
        average_block_net_usage: UsageAccumulator {
            last_ordinal: rl_state.average_block_net_usage.last_ordinal,
            value_ex: rl_state.average_block_net_usage.value_ex,
            consumed: rl_state.average_block_net_usage.consumed,
        },
        average_block_cpu_usage: UsageAccumulator {
            last_ordinal: rl_state.average_block_cpu_usage.last_ordinal,
            value_ex: rl_state.average_block_cpu_usage.value_ex,
            consumed: rl_state.average_block_cpu_usage.consumed,
        },
        pending_net_usage: rl_state.pending_net_usage,
        pending_cpu_usage: rl_state.pending_cpu_usage,
        total_net_weight: rl_state.total_net_weight,
        total_cpu_weight: rl_state.total_cpu_weight,
        total_ram_bytes: rl_state.total_ram_bytes,
        virtual_net_limit: rl_state.virtual_net_limit,
        virtual_cpu_limit: rl_state.virtual_cpu_limit,
    })
    .context("failed storing resource_limits_state_object")?;

    blk.put_resource_limits_config(&ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: rl_config.cpu_limit_parameters.target,
            max: rl_config.cpu_limit_parameters.max,
            periods: rl_config.cpu_limit_parameters.periods,
            max_multiplier: rl_config.cpu_limit_parameters.max_multiplier,
            contract_rate: Ratio {
                numerator: rl_config.cpu_limit_parameters.contract_rate.numerator,
                denominator: rl_config.cpu_limit_parameters.contract_rate.denominator,
            },
            expand_rate: Ratio {
                numerator: rl_config.cpu_limit_parameters.expand_rate.numerator,
                denominator: rl_config.cpu_limit_parameters.expand_rate.denominator,
            },
        },
        net_limit_parameters: ElasticLimitParameters {
            target: rl_config.net_limit_parameters.target,
            max: rl_config.net_limit_parameters.max,
            periods: rl_config.net_limit_parameters.periods,
            max_multiplier: rl_config.net_limit_parameters.max_multiplier,
            contract_rate: Ratio {
                numerator: rl_config.net_limit_parameters.contract_rate.numerator,
                denominator: rl_config.net_limit_parameters.contract_rate.denominator,
            },
            expand_rate: Ratio {
                numerator: rl_config.net_limit_parameters.expand_rate.numerator,
                denominator: rl_config.net_limit_parameters.expand_rate.denominator,
            },
        },
        account_cpu_usage_average_window: rl_config.account_cpu_usage_average_window,
        account_net_usage_average_window: rl_config.account_net_usage_average_window,
    })
    .context("failed storing resource_limits_config_object")?;

    // Optional contract roots (preserved in SnapshotMeta when enabled).
    if req.expect_contract_roots {
        let mut roots: Vec<WireContractRootRow> = Vec::new();
        reader
            .for_each_row::<WireContractRootRow>(WireSnapshotSection::ContractRoot, |row| {
                roots.push(row);
                Ok(())
            })
            .context("failed reading wire contract_root_object")?;
        let mut w = FcWriter::new();
        roots
            .fc_encode(&mut w)
            .context("failed encoding wire contract_root_object")?;
        blk.put_slot(
            StorageSlot::SnapshotMeta,
            META_WIRE_CONTRACT_ROOTS_KEY.to_vec(),
            w.into_bytes(),
        )
        .context("failed storing wire contract_root_object metadata")?;
    }

    // Store raw Wire block_state & verified BLAKE3 root in SnapshotMeta.
    blk.put_slot(
        StorageSlot::SnapshotMeta,
        META_WIRE_BLOCK_STATE_KEY.to_vec(),
        block_state_bytes,
    )
    .context("failed storing wire block_state metadata")?;
    blk.put_slot(
        StorageSlot::SnapshotMeta,
        META_WIRE_SNAPSHOT_ROOT_KEY.to_vec(),
        summary.root_hash.to_vec(),
    )
    .context("failed storing wire snapshot root metadata")?;

    blk.commit_block(summary.head_block_num, summary.head_block_id)
        .context("failed committing wire import block")?;
    state
        .commit_irreversible_with_sync(summary.head_block_num, true)
        .context("failed finalizing imported wire snapshot state")?;

    // 7. Atomically clear in-DB sentinel and publish v1 + v2 checkpoints in one durable batch.
    let ckpt_v1 = FinalizedCheckpoint {
        block_num: summary.head_block_num,
        block_id: summary.head_block_id.0,
    };
    let ckpt_v2 = FinalizedCheckpointV2 {
        block_num: summary.head_block_num,
        block_id: summary.head_block_id.0,
        block_time_us,
    };
    backend
        .apply_batch(
            &[
                StorageWriteOp::Delete {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_SNAPSHOT_LOADING_KEY.to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_KEY.to_vec(),
                    value: ckpt_v1.encode().to_vec(),
                },
                StorageWriteOp::Put {
                    slot: StorageSlot::SnapshotMeta,
                    key: META_CHECKPOINT_V2_KEY.to_vec(),
                    value: ckpt_v2.encode().to_vec(),
                },
            ],
            Some(DurabilityMode::Durable),
        )
        .context("failed finalizing wire snapshot checkpoints")?;
    backend.sync().context("failed syncing Wire MDBX backend")?;
    marker
        .complete()
        .context("failed completing snapshot import marker")?;

    let section_rows = summary
        .section_rows
        .into_iter()
        .map(|(sec, count)| (sec.section_name().to_owned(), count))
        .collect();

    Ok(WireSnapshotImportReport {
        schema_version: summary.schema_version,
        root_hash: hex::encode(summary.root_hash),
        chain_id: hex::encode(summary.chain_id.0),
        head_block_num: summary.head_block_num,
        head_block_id: hex::encode(summary.head_block_id.0),
        section_count: summary.section_count,
        total_rows: summary.total_rows,
        section_rows,
        state_path: req.state_path.display().to_string(),
        mdbx_page_size_bytes,
        mdbx_max_key_size_bytes,
    })
}

fn wire_chain_config_to_state(cfg: &antelope_snapshot::wire_v1::WireChainConfig) -> ChainConfig {
    ChainConfig {
        max_block_net_usage: cfg.max_block_net_usage,
        target_block_net_usage_pct: cfg.target_block_net_usage_pct,
        max_transaction_net_usage: cfg.max_transaction_net_usage,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: cfg.net_usage_leeway,
        context_free_discount_net_usage_num: cfg.context_free_discount_net_usage_num,
        context_free_discount_net_usage_den: cfg.context_free_discount_net_usage_den,
        max_block_cpu_usage: cfg.max_block_cpu_usage,
        target_block_cpu_usage_pct: cfg.target_block_cpu_usage_pct,
        max_transaction_cpu_usage: cfg.max_transaction_cpu_usage,
        min_transaction_cpu_usage: cfg.min_transaction_cpu_usage,
        max_transaction_lifetime: cfg.max_transaction_lifetime,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: cfg.max_transaction_delay,
        max_inline_action_size: cfg.max_inline_action_size,
        max_inline_action_depth: cfg.max_inline_action_depth,
        max_authority_depth: cfg.max_authority_depth,
        max_action_return_value_size: cfg.max_action_return_value_size,
    }
}

fn wire_permission_to_chain(row: &WirePermissionRow) -> Result<ChainPermissionRow> {
    let mut keys = Vec::with_capacity(row.auth.keys.len());
    for (pk, weight) in &row.auth.keys {
        match pk {
            SysioPublicKey::Standard(wire_pk) => {
                keys.push(KeyWeight {
                    key: wire_pk.clone(),
                    weight: *weight,
                });
            }
            SysioPublicKey::Bls(_) => {
                bail!(
                    "permission {}@{} contains a BLS key, which is not supported in account authorities",
                    row.owner,
                    row.name
                );
            }
        }
    }
    let accounts = row
        .auth
        .accounts
        .iter()
        .map(|(perm, weight)| PermissionLevelWeight {
            permission: PermissionLevel {
                actor: perm.actor,
                permission: perm.permission,
            },
            weight: *weight,
        })
        .collect();
    let waits = row
        .auth
        .waits
        .iter()
        .map(|(wait_sec, weight)| WaitWeight {
            wait_sec: *wait_sec,
            weight: *weight,
        })
        .collect();
    Ok(ChainPermissionRow {
        parent: row.parent.as_u64(),
        owner: row.owner.as_u64(),
        name: row.name.as_u64(),
        last_updated: row.last_updated,
        last_used: 0,
        auth: Authority {
            threshold: row.auth.threshold,
            keys,
            accounts,
            waits,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use antelope_primitives::sysio::SysioHeader;
    use antelope_primitives::{BlockSlot, Checksum256, Name, WirePublicKey};
    use antelope_snapshot::wire_v1::{
        WIRE_SCHEMA_VERSION, WireAuthority, WireChainConfig, WireChainSnapshotHeader,
        WireElasticLimitParameters, WireFinalityCore, WireRatio, WireUsageAccumulator,
        WireV1SnapshotWriter, WireWasmConfig,
    };
    use antelope_state::{WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES, WIRE_MDBX_PAGE_SIZE_BYTES};

    fn test_wire_spec(chain_id: Checksum256) -> ChainSpec {
        let toml_str = format!(
            r#"
[network]
name = "wire-test"
chain_id = "{chain_id}"

[timing]
block_interval_ms = 500
epoch_ms = 1735689600000
blocks_per_round = 12

[identity]
system_account = "sysio"
system_account_prefix = "sysio."
default_key_prefix = "SYS"

[extensions]
profile = "wire_sysio_v1"
key_types = ["K1", "R1", "WA", "EM", "ED", "BLS"]
"#
        );
        ChainSpec::from_toml_str(&toml_str).expect("valid wire test spec")
    }

    fn test_spring_spec(chain_id: Checksum256) -> ChainSpec {
        let toml_str = format!(
            r#"
[network]
name = "spring-test"
chain_id = "{chain_id}"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"
"#
        );
        ChainSpec::from_toml_str(&toml_str).expect("valid spring test spec")
    }

    #[derive(Default)]
    struct FixtureOverrides {
        chain_id: Option<Checksum256>,
        duplicate_trx_id: bool,
        child_before_parent_perm: bool,
        include_max_kv_index: bool,
    }

    fn build_wire_snapshot_fixture(
        chain_id: Checksum256,
        overrides: FixtureOverrides,
    ) -> (Vec<u8>, [u8; 32]) {
        let mut w = WireV1SnapshotWriter::new();
        let sysio = Name::from_str("sysio").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let owner = Name::from_str("owner").unwrap();
        let active = Name::from_str("active").unwrap();

        let mut head_id = [0u8; 32];
        head_id[0..4].copy_from_slice(&42u32.to_be_bytes());
        head_id[31] = 0xAA;

        w.write_section(
            WireSnapshotSection::ChainSnapshotHeader,
            &[WireChainSnapshotHeader {
                version: WIRE_SCHEMA_VERSION,
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::BlockState,
            &[WireBlockStateRow {
                block_id: Checksum256(head_id),
                header: SysioHeader {
                    timestamp: BlockSlot(1_000),
                    producer: sysio,
                    previous: Checksum256::ZERO,
                    transaction_mroot: Checksum256::ZERO,
                    finality_mroot: Checksum256::ZERO,
                    qc_claim: antelope_primitives::QcClaim::default(),
                    new_finalizer_policy_diff: None,
                    new_proposer_policy_diff: None,
                    header_extensions: Vec::new(),
                },
                activated_protocol_features: None,
                core: WireFinalityCore::default(),
                active_finalizer_policy: None,
                active_proposer_policy: None,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: Vec::new(),
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: 0,
                last_pending_finalizer_policy_digest: Checksum256::ZERO,
                last_pending_finalizer_policy_start_timestamp: BlockSlot(0),
                valid: None,
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::Account,
            &[
                WireAccountRow {
                    name: sysio,
                    recv_sequence: 10,
                    auth_sequence: 11,
                },
                WireAccountRow {
                    name: alice,
                    recv_sequence: 2,
                    auth_sequence: 3,
                },
            ],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::AccountMetadata,
            &[
                WireAccountMetadataRow {
                    name: sysio,
                    code_sequence: 1,
                    abi_sequence: 1,
                    code_hash: Checksum256::ZERO,
                    abi: b"wire-abi".to_vec(),
                    last_code_update: 500,
                    flags: 1,
                    vm_type: 0,
                    vm_version: 0,
                },
                WireAccountMetadataRow {
                    name: alice,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: Checksum256::ZERO,
                    abi: Vec::new(),
                    last_code_update: 0,
                    flags: 0,
                    vm_type: 0,
                    vm_version: 0,
                },
            ],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::GlobalProperty,
            &[WireGlobalPropertyRow {
                configuration: WireChainConfig {
                    max_block_net_usage: 1_048_576,
                    target_block_net_usage_pct: 1_000,
                    max_transaction_net_usage: 524_288,
                    net_usage_leeway: 500,
                    context_free_discount_net_usage_num: 20,
                    context_free_discount_net_usage_den: 100,
                    max_block_cpu_usage: 200_000,
                    target_block_cpu_usage_pct: 1_000,
                    max_transaction_cpu_usage: 150_000,
                    min_transaction_cpu_usage: 100,
                    max_transaction_lifetime: 3_600,
                    max_transaction_delay: 0,
                    max_inline_action_size: 524_288,
                    max_inline_action_depth: 6,
                    max_authority_depth: 6,
                    max_action_return_value_size: 256,
                    max_kv_key_size: 256,
                    max_kv_value_size: 256 * 1024,
                    max_kv_secondary_key_size: 256,
                },
                chain_id: overrides.chain_id.unwrap_or(chain_id),
                wasm_configuration: WireWasmConfig {
                    max_mutable_global_bytes: 1_024,
                    max_table_elements: 1_024,
                    max_section_elements: 8_192,
                    max_linear_memory_init: 65_536,
                    max_func_local_bytes: 8_192,
                    max_nested_structures: 1_024,
                    max_symbol_bytes: 8_192,
                    max_module_bytes: 20 * 1024 * 1024,
                    max_code_bytes: 20 * 1024 * 1024,
                    max_pages: 528,
                    max_call_depth: 251,
                },
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::ProtocolState,
            &[WireProtocolStateRow {
                activated_protocol_features: Vec::new(),
                preactivated_protocol_features: Vec::new(),
                whitelisted_intrinsics: Vec::new(),
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::DynamicGlobalProperty,
            &[WireDynamicGlobalPropertyRow {
                global_action_sequence: 77,
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::BlockSummary,
            &[WireBlockSummaryRow {
                block_id: Checksum256(head_id),
            }],
        )
        .unwrap();

        w.write_section(WireSnapshotSection::Code, &Vec::<WireCodeRow>::new())
            .unwrap();

        let tx1 = WireTransactionDedupRow {
            trx_id: Checksum256([0x11; 32]),
            expiration: 9_999,
        };
        let dedups = if overrides.duplicate_trx_id {
            vec![tx1, tx1]
        } else {
            vec![tx1]
        };
        w.write_section(WireSnapshotSection::TransactionDedup, &dedups)
            .unwrap();

        w.write_section(
            WireSnapshotSection::KvObject,
            &[SnapshotWireKvRow {
                code: alice,
                payer: alice,
                key: b"hello".to_vec(),
                value: b"world".to_vec(),
                table_id: 7,
            }],
        )
        .unwrap();

        let mut kv_indices = vec![SnapshotWireKvIndexRow {
            code: alice,
            payer: alice,
            sec_key: b"sec".to_vec(),
            pri_key: b"hello".to_vec(),
            table_id: 7,
        }];
        if overrides.include_max_kv_index {
            // Worst-case 3,084-byte escaped MDBX key (1,024 zero bytes + 1,024 pri bytes),
            // proving Wire import opened a 16 KiB MDBX database (`R1`).
            kv_indices.push(SnapshotWireKvIndexRow {
                code: alice,
                payer: alice,
                sec_key: vec![0x00; 1_024],
                pri_key: vec![0xAB; 1_024],
                table_id: 65_535,
            });
        }
        w.write_section(WireSnapshotSection::KvIndexObject, &kv_indices)
            .unwrap();

        let perm_owner = WirePermissionRow {
            parent: Name::EMPTY,
            owner: alice,
            name: owner,
            last_updated: 1_000,
            auth: WireAuthority {
                threshold: 1,
                keys: vec![(SysioPublicKey::Standard(WirePublicKey::K1([0x02; 33])), 1)],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        };
        let perm_active = WirePermissionRow {
            parent: owner,
            owner: alice,
            name: active,
            last_updated: 2_000,
            auth: WireAuthority {
                threshold: 1,
                keys: vec![(SysioPublicKey::Standard(WirePublicKey::K1([0x03; 33])), 1)],
                accounts: Vec::new(),
                waits: Vec::new(),
            },
        };
        let perms = if overrides.child_before_parent_perm {
            vec![perm_active, perm_owner]
        } else {
            vec![perm_owner, perm_active]
        };
        w.write_section(WireSnapshotSection::Permission, &perms)
            .unwrap();

        w.write_section(
            WireSnapshotSection::PermissionLink,
            &Vec::<WirePermissionLinkRow>::new(),
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::Resource,
            &[WireResourceRow {
                owner: alice,
                net_weight: 100,
                cpu_weight: 200,
                ram_bytes: 65_536,
                net_usage: WireUsageAccumulator::default(),
                cpu_usage: WireUsageAccumulator::default(),
                ram_usage: 4_096,
            }],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::ResourcePending,
            &Vec::<WireResourcePendingRow>::new(),
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::ResourceLimitsState,
            &[WireResourceLimitsStateRow::default()],
        )
        .unwrap();

        w.write_section(
            WireSnapshotSection::ResourceLimitsConfig,
            &[WireResourceLimitsConfigRow {
                cpu_limit_parameters: WireElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: WireRatio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: WireRatio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: WireElasticLimitParameters {
                    target: 100_000,
                    max: 1_000_000,
                    periods: 120,
                    max_multiplier: 1_000,
                    contract_rate: WireRatio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: WireRatio {
                        numerator: 1_000,
                        denominator: 999,
                    },
                },
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            }],
        )
        .unwrap();

        w.finish()
    }

    #[test]
    fn trust_anchored_wire_v1_import_succeeds_and_uses_16kib_mdbx_pages() {
        let tmp = tempfile::tempdir().unwrap();
        let chain_id = Checksum256([0x55; 32]);
        let spec = test_wire_spec(chain_id);
        let (snap_bytes, root_hash) = build_wire_snapshot_fixture(
            chain_id,
            FixtureOverrides {
                include_max_kv_index: true,
                ..FixtureOverrides::default()
            },
        );
        let snap_path = tmp.path().join("wire.bin");
        fs::write(&snap_path, &snap_bytes).unwrap();
        let state_path = tmp.path().join("state-mdbx");

        let report = import_wire_v1_snapshot(&WireSnapshotImportRequest {
            spec,
            snapshot_path: snap_path,
            state_path: state_path.clone(),
            expected_snapshot_root: Some(hex::encode(root_hash)),
            expect_contract_roots: false,
            require_full_block_summaries: false,
            reset_from_snapshot: false,
        })
        .expect("trust-anchored wire v1 import must succeed");

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.root_hash, hex::encode(root_hash));
        assert_eq!(report.head_block_num, 42);
        assert_eq!(
            report.mdbx_page_size_bytes as usize,
            WIRE_MDBX_PAGE_SIZE_BYTES
        );
        assert!(report.mdbx_max_key_size_bytes >= WIRE_KV_MAX_ENCODED_INDEX_KEY_BYTES);

        // Re-open with Wire MDBX options and verify persisted state & checkpoints.
        let backend = Arc::new(
            MdbxBackend::open_or_create_with_options(
                &state_path,
                DurabilityMode::NoMetaSync,
                MdbxOptions::for_wire_profile(),
            )
            .expect("reopen imported Wire MDBX store"),
        );
        let state = ChainState::with_backend(backend, ReversibleLimits::default());
        assert!(!state.has_incomplete_snapshot_load().unwrap());
        let ckpt = state.get_finalized_checkpoint_v2().unwrap().unwrap();
        assert_eq!(ckpt.block_num, 42);
        assert_eq!(
            state.get_wire_kv_limits().unwrap(),
            KvLimits::wire_defaults()
        );

        let alice = Name::from_str("alice").unwrap().as_u64();
        let kv = state
            .get_wire_kv_row(alice, 7, b"hello")
            .unwrap()
            .expect("kv_object persisted");
        assert_eq!(kv.value, b"world");
        let max_idx_payer = state
            .get_wire_kv_index_payer(alice, 65_535, &vec![0x00; 1_024], &vec![0xAB; 1_024])
            .unwrap()
            .expect("3,084-byte max kv_index_object persisted on 16 KiB MDBX");
        assert_eq!(max_idx_payer, alice);
        let usage = state.get_resource_usage(alice).unwrap().unwrap();
        assert_eq!(usage.ram_usage, 4_096);
    }

    #[test]
    fn wire_v1_import_rejects_unanchored_wrong_root_wrong_chain_corrupt_dup_trx_and_bad_perm_without_publishing()
     {
        let chain_id = Checksum256([0x55; 32]);
        let spec = test_wire_spec(chain_id);

        // Case 1: unanchored (None)
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, _) =
                build_wire_snapshot_fixture(chain_id, FixtureOverrides::default());
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: None,
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(err.to_string().contains("--expected-snapshot-root"));
            assert!(!state_path.exists(), "must not create DB when unanchored");
        }

        // Case 2: mismatched trust anchor
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, _) =
                build_wire_snapshot_fixture(chain_id, FixtureOverrides::default());
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode([0xFF; 32])),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(err.to_string().contains("root hash mismatch"));
            assert!(!state_path.exists(), "must not create DB on root mismatch");
        }

        // Case 3: Spring spec rejected
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, root) =
                build_wire_snapshot_fixture(chain_id, FixtureOverrides::default());
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let spring_spec = test_spring_spec(chain_id);
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spring_spec,
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode(root)),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(err.to_string().contains("wire_sysio_v1"));
            assert!(!state_path.exists());
        }

        // Case 4: wrong chain_id inside snapshot
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, root) = build_wire_snapshot_fixture(
                chain_id,
                FixtureOverrides {
                    chain_id: Some(Checksum256([0x99; 32])),
                    ..FixtureOverrides::default()
                },
            );
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode(root)),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(format!("{err:#}").contains("chain_id"));
            assert!(!state_path.exists());
        }

        // Case 5: corrupt payload byte
        {
            let tmp = tempfile::tempdir().unwrap();
            let (mut snap_bytes, root) =
                build_wire_snapshot_fixture(chain_id, FixtureOverrides::default());
            snap_bytes[12] ^= 0xFF;
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode(root)),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(format!("{err:#}").contains("BLAKE3"));
            assert!(!state_path.exists());
        }

        // Case 6: duplicate trx_id in transaction_dedup
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, root) = build_wire_snapshot_fixture(
                chain_id,
                FixtureOverrides {
                    duplicate_trx_id: true,
                    ..FixtureOverrides::default()
                },
            );
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode(root)),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(format!("{err:#}").contains("duplicate transaction ID"));
            assert!(!state_path.exists());
        }

        // Case 7: child-before-parent permission
        {
            let tmp = tempfile::tempdir().unwrap();
            let (snap_bytes, root) = build_wire_snapshot_fixture(
                chain_id,
                FixtureOverrides {
                    child_before_parent_perm: true,
                    ..FixtureOverrides::default()
                },
            );
            let snap_path = tmp.path().join("wire.bin");
            fs::write(&snap_path, &snap_bytes).unwrap();
            let state_path = tmp.path().join("state-mdbx");
            let err = import_wire_v1_snapshot(&WireSnapshotImportRequest {
                spec: spec.clone(),
                snapshot_path: snap_path,
                state_path: state_path.clone(),
                expected_snapshot_root: Some(hex::encode(root)),
                expect_contract_roots: false,
                require_full_block_summaries: false,
                reset_from_snapshot: false,
            })
            .unwrap_err();
            assert!(format!("{err:#}").contains("references parent"));
            assert!(!state_path.exists());
        }
    }

    #[test]
    fn wire_mdbx_profile_open_rejects_existing_4kib_database() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("state-mdbx");

        // Pre-create an explicit 4 KiB page-size MDBX database (e.g. from default/Spring open).
        let opts_4k = MdbxOptions {
            page_size: Some(4096),
            min_max_key_size_bytes: None,
            ..MdbxOptions::default()
        };
        {
            let db = MdbxBackend::open_or_create_with_options(
                &db_path,
                DurabilityMode::NoMetaSync,
                opts_4k,
            )
            .expect("create 4 KiB MDBX");
            assert_eq!(db.page_size().unwrap(), 4096);
        }

        // Opening that 4 KiB database under WireSysioV1 profile MUST fail loudly (`R2`).
        let err = MdbxBackend::open_or_create_with_options(
            &db_path,
            DurabilityMode::NoMetaSync,
            mdbx_options_for_profile(ProtocolProfile::WireSysioV1),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("max_key_size") && err.to_string().contains("3084"),
            "unexpected error: {err}"
        );
    }
}
