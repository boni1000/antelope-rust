//! Step 3 PR 0 — Pinned Byte-Identical Spring Refactor Gate Suite (Chain Layer).
//!
//! Captures and enforces exact SHA-256 golden digests across unmodified Spring `main`
//! (`5ceedf05f3352ced617e1056741343989ef17089`) for:
//! - Canonical final state across ALL [`NUM_STORAGE_SLOTS`] (`StorageSlot::ALL`),
//! - Canonical transaction & action receipts (excluding wall-clock `elapsed_us`),
//! - Per-block `action_mroot`s,
//! - Deterministic 25-section Spring v8 snapshot export (plus round-trip reload parity).
//!
//! Covered Spring fixture matrix:
//! 1. **Telos Testnet Savanna v8:** real `telos_testnet_458494128_minimal.bin.gz` +
//!    `telos_testnet_blocks_458494129_458494130.json` (`onblock` + `claimrewards` -> inline
//!    `eosio.token::transfer` + consecutive BLS12-381 finalized block).
//! 2. **WAX Mainnet & Testnet Legacy v6 + Deferred Transactions:** real
//!    `wax_471480332_v6_block_state.fc` + `wax_471480333.fc`,
//!    `waxtest_442192036_block_state.fc` + `waxtest_442192037.fc`,
//!    `wax_deferred_vectors.json` (`timer`, `onerror`, `setrand`), PLUS a Leap v6 snapshot
//!    import -> v8 snapshot export round-trip covering all 6 contract table groups.
//! 3. **Alcor Legacy-to-Savanna Handoff & Protocol-Feature Activations:** real
//!    `alcor_legacy_blocks_1_to_33.fc` + `alcor_transition_blocks_34_to_86.fc` crossing
//!    protocol-feature activations, IF genesis, Legacy DPoS -> Savanna handoff, and proper
//!    Savanna QC verification.
//! 4. **Vaulta & Jungle4 Protocol-Feature Activations, CFA, Compressed Empty CFD (`#117`),
//!    and Deferred Lifecycle:** loads real `specs/vaulta.toml` and `specs/jungle4.toml` and
//!    replays deterministic signed blocks covering CFA + non-empty CFD, zlib-compressed empty
//!    CFD (`78 da 03 00 00 00 00 01`), deferred schedule/cancel/execute, and live
//!    `preactivate_feature` -> header activation transitions.

use std::path::{Path, PathBuf};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ActionTrace, ApplyActionParams, ApplyHostBackend, Authority,
    ChainController, ChainPermissionRow, EOSIO_ACCOUNT, ExecutionTier, FeatureSet,
    NetBillingConfig, PermissionLevelWeight, PreRecoveryPool, ProduceBlockRequest, ProtocolFeature,
    SavannaChainController, SystemAccounts, TransactionTrace, add_pending_ram_usage,
    build_onblock_transaction, bytes_to_net_usage_words, calculate_initial_net_usage,
    chain_newaccount_ram_delta, compute_block_action_mroot, eos_percent,
    exec::{LegacyBlockExecutor, build_onerror_transaction},
    legacy_dpos::{LegacyDposState, LegacyExecutionContext, LegacyReplayState},
    put_chain_permission, verify_block_body_integrity, well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    parse_ecdsa_public_key_str, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_host::HostBackend;
use antelope_primitives::{
    Action, ActionReceipt, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcSha256Writer,
    FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight, Name,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SavannaValidState, SignedBlock, SignedBlockHeader, SignedTransaction,
    TimingSpec, Transaction, TransactionHeader, TransactionReceipt, TransactionReceiptHeader,
    TransactionReceiptTrx, TransactionStatus, VarUint32,
};
use antelope_snapshot::{SnapshotSection, SnapshotSource, stream::SnapshotFrameReader};
use antelope_state::{
    ChainState, FinalizedBackend, FinalizedCheckpoint, FinalizedCheckpointV2, Float64Key,
    Float128Key, Key256, MemBackend, NUM_STORAGE_SLOTS, ReversibleLimits, SnapshotExportSummary,
    SnapshotInput, StorageSlot,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
        ProducerAuthoritySchedule as StateProducerAuthoritySchedule, ProtocolStateRow, Ratio,
        ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
        UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_GENESIS, WasmConfig, whitelisted_intrinsics_for_mask};
use serde::Deserialize;

// =============================================================================
// Pinned Golden SHA-256 Digests (captured from unmodified main 5ceedf05f335)
// =============================================================================

// 1. Telos Testnet Savanna v8 (#458,494,128 -> #458,494,130)
const TELOS_ACTION_MROOT_129: &str =
    "5c1c73e022ae81458615738c9ea9b4a75d138cfa028b424c42431c78642dd3cf";
const TELOS_ACTION_MROOT_130: &str =
    "f0405fda8a2d15a562b4b1405f548afa406215440d171c87e0f08f0eb07f94da";
const TELOS_STATE_SHA256: &str = "e1cdd637aa410b7cc6a3650118fa555b57d2204ed461bc95d6b8dee3cd7a59f0";
const TELOS_RECEIPTS_SHA256: &str =
    "191835af8c21686b64c4788d3e07f06d7a32a3ff5bec682dcba185f81282003f";
const TELOS_V8_EXPORT_SHA256: &str =
    "eae000b20b1ecaa3ba29d6761f75e199d4aa86fbc91f1726a1752e9099782d0d";

// 2. WAX Mainnet & Testnet Legacy v6 + Deferred Vectors + Leap v6 -> v8 Round-Trip
const WAX_LEGACY_CHECKPOINTS_RECEIPTS_SHA256: &str =
    "9aa6debd2413f90483132748b5913310f72bb5459a15d29567f9bcd10ffedeb3";
const WAX_DEFERRED_STATE_SHA256: &str =
    "4f7413a7755a87cbdb9c53fd50ef09c7e71ae97a5d8d6408c4acf8e228ce7e08";
const WAX_DEFERRED_RECEIPTS_MROOTS_SHA256: &str =
    "e4dfd2dbbeeeaf7ea4ac2faa0665b51de105d4b4797fddff8da0ca9ef60e09b6";
const WAX_LEAP_V6_STATE_SHA256: &str =
    "9866a475c205650d7e4edebb5ecff4a6096feae716df18e669c29e1ecb29ab62";
const WAX_LEAP_V6_TO_V8_EXPORT_SHA256: &str =
    "1a0772ef6d21007fff03af69cbcb5fc073d9fa39511162eb77eb96bbedca5659";

// 3. Alcor Legacy-to-Savanna Handoff & Protocol-Feature Activations (#1 -> #86)
const ALCOR_STATE_SHA256: &str = "a2d2d21db12723635e30957000a5fdeb7e80023879680179b272f6f14f97c235";
const ALCOR_RECEIPTS_SHA256: &str =
    "490dbc7b79cf6893af0a96613f330851ec9e05c1e7b6cf3b00dd45c804df663f";
const ALCOR_ACTION_MROOTS_SHA256: &str =
    "3b36b626c2cb81225a400d3c2f8dcb4bbc992268bd801a2d34c57a702e8dbf70";
const ALCOR_V8_EXPORT_SHA256: &str =
    "1f9f075b98ac759ff13323311d9d8f6317c382186ae29f6bd456f52d3d7f057c";

// 4. Vaulta & Jungle4 Protocol Features, CFA, Compressed Empty CFD (#117), Deferred Lifecycle
const VAULTA_STATE_SHA256: &str =
    "51eb75c55163ac5425979a3ca10bfafa6466ac76ec959613862349971e924563";
const VAULTA_RECEIPTS_SHA256: &str =
    "e3f4b5255f74643d9d0d4532c61d1c6ed776887693bae013890de7d3179b2ac4";
const VAULTA_ACTION_MROOTS_SHA256: &str =
    "a319c2e9f47b33b13893cf38db64e9bc70649003fa1bc1bdee4afd069320d5e6";
const VAULTA_V8_EXPORT_SHA256: &str =
    "07f458e004c86e192c4061db377103cf14edc7be1ce2673e1314187918146944";

const JUNGLE4_STATE_SHA256: &str =
    "008a3530bcc2d693dad5ca440e03a683525c4d7a548dc20730e4ef04d752a293";
const JUNGLE4_RECEIPTS_SHA256: &str =
    "27625f998d72c3c53cf5162795e76eda8fe8c7044faa4af5a424953b7cab4d60";
const JUNGLE4_ACTION_MROOTS_SHA256: &str =
    "8269fd03d5217559a6810df814eec3c42eb35f7ba54f967381c9e7eb85a55a28";
const JUNGLE4_V8_EXPORT_SHA256: &str =
    "6cd80a76aac4932a3739d14d9a5b032c863a788af6746c1606813f40e9a14e16";

// =============================================================================
// Shared Canonical Hashing & Round-Trip Verification Helpers
// =============================================================================

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn load_spec(filename: &str) -> ChainSpec {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../specs")
        .join(filename);
    ChainSpec::from_toml_file(&path).unwrap_or_else(|e| panic!("load spec {filename}: {e}"))
}

/// Computes a deterministic SHA-256 over EVERY key/value entry across ALL [`NUM_STORAGE_SLOTS`]
/// (`StorageSlot::ALL`), including merged finalized + reversible overlay entries.
fn hash_canonical_state_all_slots<B: FinalizedBackend>(state: &ChainState<B>) -> Checksum256 {
    assert_eq!(
        StorageSlot::ALL.len(),
        NUM_STORAGE_SLOTS,
        "StorageSlot::ALL must cover all NUM_STORAGE_SLOTS"
    );
    let mut h = FcSha256Writer::new();
    h.write_raw(b"ANTELOPE-SPRING-STATE-V1");
    h.write_u32(NUM_STORAGE_SLOTS as u32);
    for (slot_idx, &slot) in StorageSlot::ALL.iter().enumerate() {
        h.write_raw(b"SLOT");
        h.write_u32(slot_idx as u32);
        let mut count = 0u64;
        state
            .for_each_merged_in_slot(slot, |k, v| {
                h.write_raw(b"ROW");
                h.write_u64(k.len() as u64);
                h.write_raw(k);
                h.write_u64(v.len() as u64);
                h.write_raw(v);
                count += 1;
                Ok(())
            })
            .expect("iterate merged state slot");
        h.write_raw(b"END_SLOT");
        h.write_u64(count);
    }
    h.finalize()
}

fn hash_action_trace(h: &mut FcSha256Writer, at: &ActionTrace) {
    h.write_u32(at.action_ordinal);
    h.write_u32(at.creator_action_ordinal);
    h.write_u32(at.closest_unnotified_ancestor_action_ordinal);
    match &at.receipt {
        Some(r) => {
            h.write_bool(true);
            let bytes = r.to_fc_bytes().expect("encode ActionReceipt");
            h.write_u64(bytes.len() as u64);
            h.write_raw(&bytes);
        }
        None => h.write_bool(false),
    }
    h.write_name(at.receiver);
    let act_bytes = at.act.to_fc_bytes().expect("encode Action");
    h.write_u64(act_bytes.len() as u64);
    h.write_raw(&act_bytes);
    h.write_bool(at.context_free);
    h.write_u64(at.console.len() as u64);
    h.write_raw(at.console.as_bytes());
    h.write_checksum(&at.trx_id);
    h.write_u32(at.block_num);
    h.write_block_slot(at.block_time);
    h.write_u64(at.account_ram_deltas.len() as u64);
    for (acct, delta) in &at.account_ram_deltas {
        h.write_name(*acct);
        h.write_i64(*delta);
    }
    h.write_u64(at.return_value.len() as u64);
    h.write_raw(&at.return_value);
    // Intentionally exclude non-consensus wall-clock `elapsed_us`.
    h.write_bool(at.executed_wasm);
}

fn hash_transaction_trace(h: &mut FcSha256Writer, tt: &TransactionTrace) {
    h.write_checksum(&tt.id);
    h.write_u32(tt.block_num);
    h.write_block_slot(tt.block_time);
    match tt.receipt {
        Some(r) => {
            h.write_bool(true);
            let bytes = r.to_fc_bytes().expect("encode TransactionReceiptHeader");
            h.write_u64(bytes.len() as u64);
            h.write_raw(&bytes);
        }
        None => h.write_bool(false),
    }
    h.write_u64(tt.net_usage);
    h.write_bool(tt.scheduled);
    h.write_u64(tt.action_traces.len() as u64);
    for at in &tt.action_traces {
        hash_action_trace(h, at);
    }
}

fn hash_block_receipts(
    h: &mut FcSha256Writer,
    block_num: u32,
    block_id: Checksum256,
    action_mroot: Checksum256,
    onblock: Option<&TransactionTrace>,
    tx_traces: &[TransactionTrace],
    action_receipt_digests: &[Checksum256],
) {
    h.write_raw(b"BLK");
    h.write_u32(block_num);
    h.write_checksum(&block_id);
    h.write_checksum(&action_mroot);
    h.write_u64(action_receipt_digests.len() as u64);
    for d in action_receipt_digests {
        h.write_checksum(d);
    }
    match onblock {
        Some(ob) => {
            h.write_bool(true);
            hash_transaction_trace(h, ob);
        }
        None => h.write_bool(false),
    }
    h.write_u64(tx_traces.len() as u64);
    for tr in tx_traces {
        hash_transaction_trace(h, tr);
    }
}

/// Exports deterministic 25-section Spring v8 snapshot bytes, asserts self-consistency and
/// byte-identical reload -> re-export parity, and returns the exact uncompressed SHA-256.
fn export_v8_snapshot_and_verify_roundtrip<B: FinalizedBackend>(
    state: &ChainState<B>,
) -> (Checksum256, SnapshotExportSummary) {
    let mut buf = Vec::new();
    let summary = state
        .export_to_v8_snapshot_writer(&mut buf)
        .expect("export v8 snapshot");
    assert_eq!(summary.version, 8);
    assert_eq!(summary.sections_written, 25);
    assert_eq!(sha256(&buf), summary.uncompressed_sha256);

    let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    let loaded = reloaded
        .load_from_v8_snapshot(SnapshotInput::Bytes(&buf))
        .expect("reload exported v8 snapshot");
    assert_eq!(loaded.version, 8);
    assert_eq!(loaded.head_block_num, summary.head_block_num);

    let mut buf2 = Vec::new();
    let summary2 = reloaded
        .export_to_v8_snapshot_writer(&mut buf2)
        .expect("re-export reloaded v8 snapshot");
    assert_eq!(
        summary2.uncompressed_sha256, summary.uncompressed_sha256,
        "v8 snapshot re-export SHA-256 must match byte-for-byte"
    );
    assert_eq!(buf2, buf, "v8 snapshot re-export bytes diverged");
    (summary.uncompressed_sha256, summary)
}

// =============================================================================
// Gate 1: Telos Testnet Savanna v8 (#458,494,128 -> #458,494,130)
// =============================================================================

#[test]
fn gate_telos_testnet_savanna_v8() {
    let spec = load_spec("telos-testnet.toml");
    let dir = fixture_dir();
    let snap_gz = dir.join("telos_testnet_458494128_minimal.bin.gz");
    let blocks_json = dir.join("telos_testnet_blocks_458494129_458494130.json");
    let blocks_v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&blocks_json).expect("read telos json"))
            .expect("parse telos json");
    let raw_129 = hex::decode(blocks_v["block_458494129_hex"].as_str().unwrap()).unwrap();
    let raw_130 = hex::decode(blocks_v["block_458494130_hex"].as_str().unwrap()).unwrap();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let loaded = state
        .load_from_v8_snapshot(SnapshotInput::Path(&snap_gz))
        .expect("load telos minimal v8 snapshot");
    assert_eq!(loaded.version, 8);
    assert_eq!(loaded.head_block_num, Some(458_494_128));

    let mut ctrl = SavannaChainController::from_chain_state(spec, state).expect("telos controller");
    let mut receipts_h = FcSha256Writer::new();
    receipts_h.write_raw(b"ANTELOPE-SPRING-RECEIPTS-V1");

    let res129 = ctrl
        .apply_block_detailed(&raw_129)
        .expect("apply #458494129");
    assert_eq!(res129.outcome.block_num, 458_494_129);
    assert_eq!(res129.outcome.transactions_applied, 1);
    assert_eq!(res129.outcome.actions_executed, 5);
    assert!(res129.qc_verified);
    hash_block_receipts(
        &mut receipts_h,
        res129.outcome.block_num,
        res129.outcome.block_id,
        res129.outcome.action_mroot,
        res129.onblock_trace.as_ref(),
        &res129.transaction_traces,
        &res129.action_receipt_digests,
    );

    let res130 = ctrl
        .apply_block_detailed(&raw_130)
        .expect("apply #458494130");
    assert_eq!(res130.outcome.block_num, 458_494_130);
    assert!(res130.qc_verified);
    hash_block_receipts(
        &mut receipts_h,
        res130.outcome.block_num,
        res130.outcome.block_id,
        res130.outcome.action_mroot,
        res130.onblock_trace.as_ref(),
        &res130.transaction_traces,
        &res130.action_receipt_digests,
    );

    let state_sha = hash_canonical_state_all_slots(ctrl.state());
    let receipts_sha = receipts_h.finalize();
    let (v8_export_sha, export_summary) = export_v8_snapshot_and_verify_roundtrip(ctrl.state());
    assert_eq!(export_summary.head_block_num, Some(458_494_130));

    assert_eq!(
        res129.outcome.action_mroot.to_string(),
        TELOS_ACTION_MROOT_129
    );
    assert_eq!(
        res130.outcome.action_mroot.to_string(),
        TELOS_ACTION_MROOT_130
    );
    assert_eq!(state_sha.to_string(), TELOS_STATE_SHA256);
    assert_eq!(receipts_sha.to_string(), TELOS_RECEIPTS_SHA256);
    assert_eq!(v8_export_sha.to_string(), TELOS_V8_EXPORT_SHA256);
}

// =============================================================================
// Gate 2: WAX Mainnet & Testnet Legacy v6 + Deferred Vectors + Leap v6 -> v8
// =============================================================================

#[derive(Deserialize)]
struct WaxDeferredVectors {
    timer: WaxDeferredVector,
    onerror: WaxDeferredVector,
    setrand: WaxDeferredVector,
}

#[derive(Deserialize)]
struct WaxDeferredVector {
    id: Checksum256,
    previous_header: String,
    signed_block: String,
    receipts: Vec<ActionReceipt>,
}

fn wax_deferred_contract_state(actor: Name) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
                base_per_transaction_net_usage: 12,
                deferred_trx_expiration_window: 600,
                ..Default::default()
            },
            chain_id: [0; 32],
            wasm_configuration: Default::default(),
        })
        .unwrap();
    state
        .put_account(&AccountRow {
            name: actor.as_u64(),
            creation_date: 0,
            abi: vec![],
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: actor.as_u64(),
            ram_usage: 0,
            cpu_usage: Default::default(),
            net_usage: Default::default(),
        })
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            owner: actor.as_u64(),
            name: n("active").as_u64(),
            parent: n("owner").as_u64(),
            last_used: 0,
            last_updated: 0,
            auth: Authority {
                threshold: 1,
                accounts: vec![PermissionLevelWeight {
                    permission: PermissionLevel {
                        actor,
                        permission: n("eosio.code"),
                    },
                    weight: 1,
                }],
                ..Default::default()
            },
        },
    )
    .unwrap();
    state
}

fn wax_deferred_features() -> FeatureSet {
    let mut features = FeatureSet::empty();
    for (feature, height) in [
        (ProtocolFeature::ReplaceDeferred, 4_797_701),
        (ProtocolFeature::NoDuplicateDeferredId, 4_797_723),
        (ProtocolFeature::RamRestrictions, 4_797_753),
        (ProtocolFeature::RestrictActionToSelf, 4_797_793),
        (ProtocolFeature::FixLinkauthRestriction, 4_797_812),
        (ProtocolFeature::ActionReturnValue, 191_486_126),
    ] {
        features.activate(feature, height).unwrap();
    }
    features
}

fn push_leap_section(out: &mut Vec<u8>, name: &str, rows: u64, payload: &[u8]) {
    let size = (9 + name.len() + payload.len()) as u64;
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(payload);
}

fn encode_table_id_row_le(code: u64, scope: u64, table: u64, payer: u64, count: u32) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_u64(code);
    w.write_u64(scope);
    w.write_u64(table);
    w.write_u64(payer);
    w.write_u32(count);
    w.into_bytes()
}

/// Extracts `(block_num, block_id, activated_protocol_features)` from a Spring v8 legacy
/// `block_state` payload (`[1] || BlockHeaderStateLegacyV3 || [0]`) so we can populate a
/// consistent `ChainState` and load it through the public [`LegacyReplayState::from_chain_state`].
fn decode_legacy_v8_checkpoint_meta(bytes: &[u8]) -> (u32, Checksum256, Vec<Checksum256>) {
    let mut r = FcReader::new(bytes);
    assert!(r.read_bool().unwrap(), "expected legacy block_state tag");
    let height = u32::fc_decode(&mut r).unwrap();
    let _proposed = u32::fc_decode(&mut r).unwrap();
    let _lib = u32::fc_decode(&mut r).unwrap();
    let _active = ProducerAuthoritySchedule::fc_decode(&mut r).unwrap();
    let _blockroot = r.read_vec_bounded::<Checksum256>(33).unwrap();
    let _count = u64::fc_decode(&mut r).unwrap();
    for _ in 0..2 {
        let n_votes = r.read_varuint32().unwrap() as usize;
        for _ in 0..n_votes {
            let _ = Name::fc_decode(&mut r).unwrap();
            let _ = u32::fc_decode(&mut r).unwrap();
        }
    }
    let _authority = BlockSigningAuthority::fc_decode(&mut r).unwrap();
    let _confirms = r.read_bytes().unwrap();
    let id = Checksum256::fc_decode(&mut r).unwrap();
    let _signed = SignedBlockHeader::fc_decode(&mut r).unwrap();
    let _pending_height = u32::fc_decode(&mut r).unwrap();
    let _pending_hash = Checksum256::fc_decode(&mut r).unwrap();
    let _pending = ProducerAuthoritySchedule::fc_decode(&mut r).unwrap();
    let digests = Option::<Vec<Checksum256>>::fc_decode(&mut r)
        .unwrap()
        .expect("activated_protocol_features");
    (height, id, digests)
}

/// Loads a legacy v8 `block_state` payload through the public `LegacyReplayState::from_chain_state`
/// boundary and returns its authenticated [`LegacyDposState`].
fn load_legacy_dpos_via_chain_state(
    spec: &ChainSpec,
    raw_v8_bs: &[u8],
) -> std::sync::Arc<LegacyDposState> {
    let (height, id, digests) = decode_legacy_v8_checkpoint_meta(raw_v8_bs);
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_block_state_raw_staged(raw_v8_bs.to_vec())
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            chain_id: spec.network.chain_id.0,
            ..Default::default()
        })
        .unwrap();
    // Order `ProtocolState.activated_protocol_features` in Spring dependency/ID order
    // (`block_state` stores digests in sorted hex order, whereas `ProtocolState` stores
    // them in chronological activation order so dependencies precede dependents).
    let mut ordered_digests = digests;
    ordered_digests.sort_by_key(|d| {
        ProtocolFeature::from_default_digest(d).map_or(u32::MAX, ProtocolFeature::id)
    });
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: ordered_digests
                .into_iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: Vec::new(),
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_block_summary(height as u16, &BlockSummaryRow { block_id: id.0 })
        .unwrap();
    state
        .put_slot(
            StorageSlot::SnapshotMeta,
            antelope_state::META_CHECKPOINT_KEY.to_vec(),
            FinalizedCheckpoint {
                block_num: height,
                block_id: id.0,
            }
            .encode()
            .to_vec(),
        )
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    let replay = LegacyReplayState::from_chain_state(spec.clone(), &mut state)
        .expect("load legacy checkpoint via LegacyReplayState::from_chain_state");
    replay.signing_context()
}

/// Builds a valid Leap v6 snapshot carrying the real WAX Mainnet `wax_471480332_v6_block_state.fc`
/// section, full 65,536-entry TaPoS `block_summary` ring, Leap v6 `global_property`, and
/// `contract_tables` populated across all 6 contract table groups (`KeyValue`, `Index64`,
/// `Index128`, `Index256`, `IndexDouble`, `IndexLongDouble`).
fn build_wax_mainnet_leap_v6_snapshot(wax_spec: &ChainSpec, legacy_bs: &[u8]) -> Vec<u8> {
    let mut base = ChainState::new_in_memory(ReversibleLimits::default());
    let normalized_bs = [&[1u8][..], legacy_bs, &[0u8]].concat();
    let (height, block_id, _) = decode_legacy_v8_checkpoint_meta(&normalized_bs);
    assert_eq!(height, 471_480_332);
    let block_id_bytes = block_id.0;
    base.set_block_state_raw(normalized_bs).unwrap();
    base.put_global_property(&GlobalPropertyRow {
        proposed_schedule_block_num: Some(3),
        proposed_schedule: Default::default(),
        configuration: ChainConfig::default(),
        chain_id: wax_spec.network.chain_id.0,
        wasm_configuration: StateWasmConfig {
            max_mutable_global_bytes: 1024,
            max_table_elements: 1024,
            max_section_elements: 8192,
            max_linear_memory_init: 65_536,
            max_func_local_bytes: 8192,
            max_nested_structures: 1024,
            max_symbol_bytes: 8192,
            max_module_bytes: 20 * 1024 * 1024,
            max_code_bytes: 20 * 1024 * 1024,
            max_pages: 528,
            max_call_depth: 251,
        },
    })
    .unwrap();
    base.put_protocol_state(&ProtocolStateRow {
        activated_protocol_features: vec![],
        preactivated_protocol_features: vec![],
        whitelisted_intrinsics: vec![],
        num_supported_key_types: 3,
    })
    .unwrap();
    base.put_dynamic_global_property(&DynamicGlobalPropertyRow {
        global_action_sequence: 471_480_332,
    })
    .unwrap();
    base.put_resource_limits_state(&ResourceLimitsStateRow::default())
        .unwrap();
    base.put_resource_limits_config(&ResourceLimitsConfigRow::default())
        .unwrap();

    // Export a valid v8 skeleton to get exact Spring snapshot file magic/header and canonical
    // singleton encodings, then reframe cleanly as Leap v6 with `contract_tables`.
    let mut v8_skeleton = Vec::new();
    base.export_to_v8_snapshot_writer(&mut v8_skeleton).unwrap();

    // Build `contract_tables` payload spanning 2 tables and all 6 contract table groups.
    let key256_bytes: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
    let quad_bytes = 0x3fff_1122_3344_5566_7788_99aa_bbcc_ddeeu128.to_le_bytes();
    let mut ct = FcWriter::new();
    // Table 1 (code=9): 1 KV row, 0 secondary rows
    ct.write_raw(&encode_table_id_row_le(9, 2, 3, 4, 1));
    ct.write_varuint32(1);
    ct.write_u64(42);
    ct.write_u64(4);
    ct.write_bytes(b"wax-leap-v6-kv-row").unwrap();
    ct.write_raw(&[0u8; 5]); // 5 empty secondary index groups
    // Table 2 (code=1): 32 KV rows + 1 entry in each of the 5 secondary index groups
    ct.write_raw(&encode_table_id_row_le(1, 2, 3, 4, 37));
    ct.write_varuint32(32);
    for pk in 0u64..32 {
        ct.write_u64(pk);
        ct.write_u64(7);
        let payload = [pk as u8; 64];
        ct.write_bytes(&payload).unwrap();
    }
    for secondary in [
        &17u64.to_le_bytes()[..],
        &19u128.to_le_bytes(),
        &key256_bytes,
        &(-0.0f64).to_le_bytes(),
        &quad_bytes,
    ] {
        ct.write_varuint32(1);
        ct.write_u64(42);
        ct.write_u64(8);
        ct.write_raw(secondary);
    }
    let ct_bytes = ct.into_bytes();

    // Reframe v8 sections into a valid Leap v6 binary snapshot stream.
    let mut reader = SnapshotFrameReader::open(SnapshotSource::Bytes(&v8_skeleton), false).unwrap();
    let mut out = v8_skeleton[..reader.bytes_read() as usize - 4].to_vec();
    out.extend_from_slice(&6u32.to_le_bytes());

    let mut ring = vec![0u8; 65_536 * 32];
    let ring_offset = usize::from(471_480_332u32 as u16) * 32;
    ring[ring_offset..ring_offset + 32].copy_from_slice(&block_id_bytes);

    while let Some(frame) = reader.next_section().unwrap() {
        let mut raw = reader
            .section_stream(&frame)
            .read_all_bounded(4 << 20)
            .unwrap();
        let mut name = frame.name.as_str();
        let mut rows = frame.rows;
        match frame.kind.unwrap() {
            SnapshotSection::BlockState => {
                raw = legacy_bs.to_vec();
            }
            SnapshotSection::GlobalProperty => {
                // Insert Leap v6's 12-byte KV config right before `wasm_configuration` (11 * u32 = 44 B).
                let wasm_pos = raw.len() - 44;
                raw.splice(wasm_pos..wasm_pos, [0x11; 12]);
            }
            SnapshotSection::BlockSummary => {
                raw = ring.clone();
                rows = 65_536;
            }
            SnapshotSection::KeyValue => {
                name = "contract_tables";
                rows = 52; // 2 tables * (1 table_id + 6 group counts) + 33 kv + 5 secondary
                raw = ct_bytes.clone();
            }
            SnapshotSection::TableId
            | SnapshotSection::Index64
            | SnapshotSection::Index128
            | SnapshotSection::Index256
            | SnapshotSection::IndexDouble
            | SnapshotSection::IndexLongDouble => {
                continue;
            }
            _ => {}
        }
        push_leap_section(&mut out, name, rows, &raw);
    }
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out
}

#[test]
fn gate_wax_mainnet_testnet_legacy_v6_and_deferred() {
    let wax_spec = load_spec("wax.toml");
    let waxtest_spec = load_spec("wax-testnet.toml");

    // Part A: Real WAX Mainnet (v6) & WAX Testnet (v8) legacy checkpoint -> successor blocks
    let mut legacy_h = FcSha256Writer::new();
    legacy_h.write_raw(b"ANTELOPE-WAX-LEGACY-V1");

    let wax_v6_bs = include_bytes!("fixtures/wax_471480332_v6_block_state.fc");
    let wax_471480333 = include_bytes!("fixtures/wax_471480333.fc");
    let waxtest_v8_bs = include_bytes!("fixtures/waxtest_442192036_block_state.fc");
    let waxtest_442192037 = include_bytes!("fixtures/waxtest_442192037.fc");

    let wax_v6_norm = [&[1u8][..], wax_v6_bs.as_slice(), &[0u8]].concat();
    for (label, spec, raw_bs, expected_lib, raw_blk, expected_id) in [
        (
            "wax-mainnet-471480333",
            &wax_spec,
            wax_v6_norm.as_slice(),
            471_480_238u32,
            wax_471480333.as_slice(),
            "1c1a380d6f504cc0e6e3ed4b5eba3d88fc7f4fa315ff60b8f80c236c6d8b651f",
        ),
        (
            "wax-testnet-442192037",
            &waxtest_spec,
            waxtest_v8_bs.as_slice(),
            442_191_892u32,
            waxtest_442192037.as_slice(),
            "1a5b50a56a3fd046aa60ec3aedf41465dcd914ecb25c6fd8cf8b1f965b6f8bb4",
        ),
    ] {
        let state = load_legacy_dpos_via_chain_state(spec, raw_bs);
        assert_eq!(state.last_irreversible_block_num(), expected_lib, "{label}");
        let blk = SignedBlock::from_fc_bytes_exact(raw_blk, label).unwrap();
        verify_block_body_integrity(&blk).unwrap();
        let mut features = FeatureSet::from_spec(spec);
        for &digest in state.activated_protocol_features() {
            features.activate_digest(digest).unwrap();
        }
        let next = state
            .apply_block(
                &blk,
                &features,
                LegacyExecutionContext {
                    proposed_schedule: None,
                    preactivated_features: &[],
                },
            )
            .unwrap();
        assert_eq!(next.block_id().to_string(), expected_id, "{label}");

        legacy_h.write_raw(label.as_bytes());
        legacy_h.write_u32(next.block_num());
        legacy_h.write_checksum(&next.block_id());
        legacy_h.write_u32(next.last_irreversible_block_num());
        legacy_h.write_u32(next.proposed_irreversible_block_num());
        legacy_h.write_checksum(&blk.signed_header.header.action_mroot);
        legacy_h.write_checksum(&blk.signed_header.header.transaction_mroot);
        legacy_h.write_u64(blk.transactions.len() as u64);
        for r in &blk.transactions {
            let enc = r.to_fc_bytes().unwrap();
            legacy_h.write_u64(enc.len() as u64);
            legacy_h.write_raw(&enc);
        }
    }
    let legacy_ckpt_sha = legacy_h.finalize();

    // Part B: Real WAX Deferred Vectors (`timer`, `onerror`, `setrand`)
    let vectors: WaxDeferredVectors =
        serde_json::from_str(include_str!("fixtures/wax_deferred_vectors.json")).unwrap();
    let timing = TimingSpec::ANTELOPE_500MS;
    let time_us = |b: &SignedBlock| {
        timing
            .slot_to_timestamp_us(b.signed_header.header.timestamp)
            .unwrap()
    };
    let features = wax_deferred_features();

    let decode_vec_block = |v: &WaxDeferredVector, height: u32| -> SignedBlock {
        let raw = hex::decode(&v.signed_block).unwrap();
        let blk = SignedBlock::from_fc_bytes(&raw).unwrap();
        assert_eq!(blk.block_num(), height);
        assert_eq!(blk.block_id().unwrap(), v.id);
        verify_block_body_integrity(&blk).unwrap();
        blk
    };

    let parent_blk = decode_vec_block(&vectors.timer, 433_160_684);
    let failed_blk = decode_vec_block(&vectors.onerror, 433_167_884);
    let setrand_blk = decode_vec_block(&vectors.setrand, 433_356_714);

    let sender = n("chickandland");
    let sender_id = 4_853_904_145_419_708_048u128;
    let sent = hex::decode(concat!(
        "000000000000000000000000f01b000190a689691a885c4300000000e0aba4cb",
        "0190a689691a885c4300000000a8ed32320001000038",
        "4b009a0ebe3825f281d3d144ff9a97e7ad77bd47633f27bb02fb39a9e5c7e947",
        "90a689691a885c43000000000000000090a689691a885c43",
    ))
    .unwrap();
    let mut child = Transaction::from_fc_bytes(&sent).unwrap();
    let mut enclosing = child.clone();
    let prior: Checksum256 = "afcf1932067ce9a5ccddc542d84b7ff5e43922a9c64ab437e8219a1475591919"
        .parse()
        .unwrap();
    enclosing.transaction_extensions[0].data[..32].copy_from_slice(prior.as_bytes());
    child.transaction_extensions.clear();

    let mut def_state = wax_deferred_contract_state(sender);
    let mut ctx = ApplyActionParams {
        features: &features,
        timing,
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: parent_blk.signed_header.header.schedule_version + 1,
        receiver: enclosing.actions[0].account,
        act: &enclosing.actions[0],
        sender: Name::EMPTY,
        context_free: false,
        privileged: false,
        read_only: false,
        block_num: parent_blk.block_num(),
        pending_block_time_us: time_us(&parent_blk),
        publication_time_us: time_us(&parent_blk) - 3_600_000_000,
        trx: &enclosing,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        contracts_console: false,
        is_speculative_block: false,
        already_notified: [enclosing.actions[0].account].into(),
    };
    let mut backend = ApplyHostBackend::new(&mut def_state, ctx);
    backend
        .send_deferred(sender_id, sender, &child.to_fc_bytes().unwrap(), false)
        .unwrap();
    let outputs = backend.into_outputs();
    assert_eq!(outputs.deferred_net_usage, 44);
    assert_eq!(
        bytes_to_net_usage_words(outputs.deferred_net_usage),
        parent_blk.transactions[0].header.net_usage_words
    );

    let gto = def_state
        .get_generated_transaction_by_sender_id(sender.as_u64(), sender_id)
        .unwrap()
        .unwrap();
    assert_eq!(gto.packed_trx, sent);
    let onerror_trx = build_onerror_transaction(
        sender,
        gto.sender_id,
        &gto.packed_trx,
        features.is_activated(ProtocolFeature::NoDuplicateDeferredId),
        time_us(&failed_blk),
        &failed_blk.signed_header.header.previous,
        failed_blk.block_num(),
    )
    .unwrap();

    // Verify setrand inline + notification action_mroot parity
    let contract = n("orng.wax");
    let dapp = n("rhythmfarmer");
    let [part, result] = setrand_blk.transactions.as_slice() else {
        panic!("two setrand receipts")
    };
    let unpack_tx = |r: &TransactionReceipt| {
        let TransactionReceiptTrx::Packed(p) = &r.trx else {
            panic!("packed")
        };
        let tx = p.unpack_transaction().unwrap();
        let net = calculate_initial_net_usage(
            p,
            &tx,
            &NetBillingConfig::default(),
            setrand_blk.block_num(),
        )
        .unwrap();
        assert_eq!(bytes_to_net_usage_words(net), r.header.net_usage_words);
        tx
    };
    let submit = unpack_tx(part);
    let setrand = unpack_tx(result);
    let mut rdr = FcReader::new(&setrand.actions[0].data);
    let _ = Name::fc_decode(&mut rdr).unwrap();
    let _ = u64::fc_decode(&mut rdr).unwrap();
    let _ = rdr.read_u8().unwrap();
    let sig = rdr.read_string().unwrap();

    let mut ndata = FcWriter::new();
    ndata.write_u64(0);
    dapp.fc_encode(&mut ndata).unwrap();
    ndata.write_u64(13_835_058_055_282_163_801);
    sha256(sig.as_bytes()).fc_encode(&mut ndata).unwrap();
    let notify = Action {
        account: contract,
        name: n("randnotify"),
        authorization: vec![PermissionLevel {
            actor: contract,
            permission: n("active"),
        }],
        data: ndata.into_bytes(),
    };
    let mut setrand_state = wax_deferred_contract_state(contract);
    ctx = ApplyActionParams {
        features: &features,
        timing,
        active_producers: &[],
        last_proposed_producers: &[],
        next_proposer_version: setrand_blk.signed_header.header.schedule_version + 1,
        receiver: setrand.actions[0].account,
        act: &setrand.actions[0],
        sender: Name::EMPTY,
        context_free: false,
        privileged: false,
        read_only: false,
        block_num: setrand_blk.block_num(),
        pending_block_time_us: time_us(&setrand_blk),
        publication_time_us: time_us(&setrand_blk),
        trx: &setrand,
        context_free_data: &[],
        max_action_return_value_size: 256,
        max_inline_action_size: 524_288,
        max_authority_depth: 6,
        max_transaction_delay_sec: 3_888_000,
        contracts_console: false,
        is_speculative_block: false,
        already_notified: [setrand.actions[0].account].into(),
    };
    let mut setrand_backend = ApplyHostBackend::new(&mut setrand_state, ctx);
    setrand_backend
        .send_inline(&notify.to_fc_bytes().unwrap())
        .unwrap();
    let inline = setrand_backend.into_outputs().inline_actions.pop().unwrap();

    let mut def_receipts_h = FcSha256Writer::new();
    def_receipts_h.write_raw(b"ANTELOPE-WAX-DEFERRED-RECEIPTS-V1");
    for (vec, blk, actions) in [
        (
            &vectors.timer,
            &parent_blk,
            vec![(sender, &enclosing.actions[0])],
        ),
        (
            &vectors.onerror,
            &failed_blk,
            vec![(sender, &onerror_trx.actions[0])],
        ),
        (
            &vectors.setrand,
            &setrand_blk,
            vec![
                (contract, &submit.actions[0]),
                (contract, &setrand.actions[0]),
                (contract, &inline),
                (dapp, &inline),
            ],
        ),
    ] {
        let prev = BlockHeader::from_fc_bytes(&hex::decode(&vec.previous_header).unwrap()).unwrap();
        let onblock = build_onblock_transaction(
            &prev,
            true,
            time_us(blk),
            &blk.signed_header.header.previous,
        )
        .unwrap();
        let mut leaves = Vec::new();
        for (rcpt, (receiver, act)) in vec
            .receipts
            .iter()
            .zip(std::iter::once((n("eosio"), &onblock.actions[0])).chain(actions))
        {
            assert_eq!(rcpt.receiver, receiver);
            assert_eq!(rcpt.act_digest, act.digest(&[]).unwrap());
            let leaf = rcpt.digest_legacy().unwrap();
            leaves.push(leaf);
            def_receipts_h.write_checksum(&leaf);
        }
        let mroot = compute_block_action_mroot(&leaves, false);
        assert_eq!(mroot, blk.signed_header.header.action_mroot);
        def_receipts_h.write_checksum(&mroot);
    }
    let wax_deferred_state_sha = hash_canonical_state_all_slots(&def_state);
    let wax_deferred_receipts_sha = def_receipts_h.finalize();

    // Part C: Leap v6 Snapshot Import -> Spring v8 Snapshot Export Round-Trip
    let leap_v6_image = build_wax_mainnet_leap_v6_snapshot(&wax_spec, wax_v6_bs);
    let mut leap_state = ChainState::new_in_memory(ReversibleLimits::default());
    let load_v6 = leap_state
        .load_from_v8_snapshot(SnapshotInput::Bytes(&leap_v6_image))
        .expect("import WAX Leap v6 snapshot");
    assert_eq!(load_v6.version, 6);
    assert_eq!(load_v6.head_block_num, Some(471_480_332));
    assert_eq!(
        leap_state.kv_get_value(9, 2, 3, 42).unwrap().unwrap(),
        b"wax-leap-v6-kv-row"
    );
    assert_eq!(
        leap_state.idx64_find_secondary(1, 2, 3, 17).unwrap(),
        Some((42, 17))
    );
    assert_eq!(
        leap_state.idx128_find_secondary(1, 2, 3, 19).unwrap(),
        Some((42, 19))
    );
    let key256 = Key256::from_le_bytes(std::array::from_fn(|i| (i + 1) as u8));
    assert_eq!(
        leap_state.idx256_find_secondary(1, 2, 3, key256).unwrap(),
        Some((42, key256))
    );
    assert_eq!(
        leap_state
            .idx_double_find_secondary(1, 2, 3, Float64Key::new(0.0).unwrap())
            .unwrap()
            .unwrap()
            .0,
        42
    );
    let quad = Float128Key::from_bytes(0x3fff_1122_3344_5566_7788_99aa_bbcc_ddeeu128.to_le_bytes())
        .unwrap();
    assert_eq!(
        leap_state
            .idx_long_double_find_secondary(1, 2, 3, quad)
            .unwrap(),
        Some((42, quad))
    );

    let leap_state_sha = hash_canonical_state_all_slots(&leap_state);
    let (leap_v8_export_sha, leap_exp) = export_v8_snapshot_and_verify_roundtrip(&leap_state);
    assert_eq!(leap_exp.head_block_num, Some(471_480_332));

    // Also prove that reloaded v8 snapshot matches all NUM_STORAGE_SLOTS identically!
    let mut v8_bytes = Vec::new();
    leap_state
        .export_to_v8_snapshot_writer(&mut v8_bytes)
        .unwrap();
    let mut leap_reloaded = ChainState::new_in_memory(ReversibleLimits::default());
    leap_reloaded
        .load_from_v8_snapshot(SnapshotInput::Bytes(&v8_bytes))
        .unwrap();
    assert_eq!(
        hash_canonical_state_all_slots(&leap_reloaded),
        leap_state_sha
    );

    assert_eq!(
        legacy_ckpt_sha.to_string(),
        WAX_LEGACY_CHECKPOINTS_RECEIPTS_SHA256
    );
    assert_eq!(
        wax_deferred_state_sha.to_string(),
        WAX_DEFERRED_STATE_SHA256
    );
    assert_eq!(
        wax_deferred_receipts_sha.to_string(),
        WAX_DEFERRED_RECEIPTS_MROOTS_SHA256
    );
    assert_eq!(leap_state_sha.to_string(), WAX_LEAP_V6_STATE_SHA256);
    assert_eq!(
        leap_v8_export_sha.to_string(),
        WAX_LEAP_V6_TO_V8_EXPORT_SHA256
    );
}

// =============================================================================
// Gate 3: Alcor Legacy-to-Savanna Handoff & Protocol-Feature Activations (#1..#86)
// =============================================================================

const ALCOR_GENESIS_KEY: &str = "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54";
const ALCOR_GENESIS_TIMESTAMP_MS: i64 = 1_795_472_631_000;
const SPRING_EOSIO_ABI: &[u8] =
    include_bytes!("../../../node/antelope-node/src/genesis_data/spring_eosio_abi.bin");

fn seed_alcor_legacy_genesis_state(
    spec: &ChainSpec,
) -> (ChainState<MemBackend>, LegacyReplayState) {
    let slot = spec
        .timing
        .timestamp_ms_to_slot(ALCOR_GENESIS_TIMESTAMP_MS)
        .unwrap();
    let updated_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let initial_key = parse_ecdsa_public_key_str(ALCOR_GENESIS_KEY).unwrap();
    let replay = LegacyReplayState::from_genesis(spec.clone(), slot, initial_key.clone()).unwrap();
    let genesis_id = replay.block_id();

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut whitelisted_intrinsics: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_GENESIS)
        .into_iter()
        .map(str::to_owned)
        .collect();
    for intrinsic in &spec.extensions.custom_intrinsics {
        if !whitelisted_intrinsics.contains(intrinsic) {
            whitelisted_intrinsics.push(intrinsic.clone());
        }
    }
    whitelisted_intrinsics.sort_unstable();

    let cfg = ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1_000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 140_000,
        target_block_cpu_usage_pct: 1_000,
        max_transaction_cpu_usage: 105_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3_600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 4,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    let w = WasmConfig::SPRING_DEFAULT;
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: StateProducerAuthoritySchedule {
                version: 0,
                producers: Vec::new(),
            },
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: w.max_mutable_global_bytes,
                max_table_elements: w.max_table_elements,
                max_section_elements: w.max_section_elements,
                max_linear_memory_init: w.max_linear_memory_init,
                max_func_local_bytes: w.max_func_local_bytes,
                max_nested_structures: w.max_nested_structures,
                max_symbol_bytes: w.max_symbol_bytes,
                max_module_bytes: w.max_module_bytes,
                max_code_bytes: w.max_code_bytes,
                max_pages: w.max_pages,
                max_call_depth: w.max_call_depth,
            },
        })
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: Vec::new(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics,
            num_supported_key_types: 2,
        })
        .unwrap();
    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: genesis_id.0,
            },
        )
        .unwrap();

    let interval_ms = spec.timing.block_interval_ms.max(1);
    let periods = u32::try_from(60_000u64 / interval_ms).unwrap_or(120).max(1);
    let account_window = u32::try_from((24 * 3_600 * 1_000u64) / interval_ms)
        .unwrap_or(172_800)
        .max(1);
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    // Spring resource_limits_manager::initialize_database starts from SpringChainConfigV0 defaults.
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: account_window,
        account_net_usage_average_window: account_window,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
        })
        .unwrap();

    let sys = SystemAccounts::from_identity(&spec.identity).unwrap();
    state
        .set_snapshot_first_permission(sys.system_account.as_u64(), n("owner").as_u64())
        .unwrap();
    put_chain_permission(
        &mut state,
        &ChainPermissionRow {
            parent: 0,
            owner: 0,
            name: 0,
            last_updated: 0,
            last_used: updated_us,
            auth: Authority::default(),
        },
    )
    .unwrap();

    let sys_auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: initial_key,
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let unsatisfiable = Authority {
        threshold: 1,
        keys: Vec::new(),
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let prods_auth = Authority {
        threshold: 1,
        keys: Vec::new(),
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: sys.system_account,
                permission: n("active"),
            },
            weight: 1,
        }],
        waits: Vec::new(),
    };

    struct SeedAccount {
        acct: Name,
        privileged: bool,
        owner_auth: Authority,
        active_auth: Authority,
        extras: Vec<(Name, Name, Authority)>,
        abi: &'static [u8],
    }

    let accounts = [
        SeedAccount {
            acct: sys.system_account,
            privileged: true,
            owner_auth: sys_auth.clone(),
            active_auth: sys_auth,
            extras: vec![],
            abi: SPRING_EOSIO_ABI,
        },
        SeedAccount {
            acct: sys.null_account,
            privileged: false,
            owner_auth: unsatisfiable.clone(),
            active_auth: unsatisfiable.clone(),
            extras: vec![],
            abi: &[],
        },
        SeedAccount {
            acct: sys.prods_account,
            privileged: false,
            owner_auth: unsatisfiable,
            active_auth: prods_auth.clone(),
            extras: vec![
                (n("prod.major"), n("active"), prods_auth.clone()),
                (n("prod.minor"), n("prod.major"), prods_auth),
            ],
            abi: &[],
        },
    ];

    for SeedAccount {
        acct,
        privileged,
        owner_auth,
        active_auth,
        extras,
        abi,
    } in accounts
    {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: slot.as_u32(),
                abi: abi.to_vec(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: acct.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: [0u8; 32],
                last_code_update: 0,
                flags: if privileged {
                    ACCOUNT_FLAG_PRIVILEGED
                } else {
                    0
                },
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: updated_us,
                last_used: updated_us,
                auth: owner_auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: updated_us,
                last_used: updated_us,
                auth: active_auth.clone(),
            },
        )
        .unwrap();
        for (perm, parent, auth) in extras {
            put_chain_permission(
                &mut state,
                &ChainPermissionRow {
                    owner: acct.as_u64(),
                    name: perm.as_u64(),
                    parent: parent.as_u64(),
                    last_updated: updated_us,
                    last_used: updated_us,
                    auth,
                },
            )
            .unwrap();
        }
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();
        add_pending_ram_usage(
            &mut state,
            acct,
            chain_newaccount_ram_delta(&owner_auth, &active_auth),
            1,
        )
        .unwrap();
    }

    let bs = replay.encode_genesis_checkpoint().unwrap();
    state.put_block_state_raw_staged(bs).unwrap();
    state
        .put_checkpoint_v2_staged(FinalizedCheckpointV2 {
            block_num: 1,
            block_id: genesis_id.0,
            block_time_us: updated_us,
        })
        .unwrap();
    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);
    (state, replay)
}

fn decode_concat_blocks(bytes: &[u8]) -> Vec<SignedBlock> {
    let mut reader = FcReader::new(bytes);
    let mut blocks = Vec::new();
    while reader.remaining() != 0 {
        blocks.push(SignedBlock::fc_decode(&mut reader).expect("decode fixture block"));
    }
    blocks
}

#[test]
fn gate_alcor_legacy_to_savanna_handoff_and_features() {
    let spec = load_spec("alcor-testnet.toml");
    let legacy_blocks =
        decode_concat_blocks(include_bytes!("fixtures/alcor_legacy_blocks_1_to_33.fc"));
    let transition_blocks = decode_concat_blocks(include_bytes!(
        "fixtures/alcor_transition_blocks_34_to_86.fc"
    ));
    assert_eq!(legacy_blocks.len(), 33);
    assert_eq!(transition_blocks.len(), 53);

    let (mut db, mut legacy) = seed_alcor_legacy_genesis_state(&spec);
    assert_eq!(legacy_blocks[0].block_id().unwrap(), legacy.block_id());
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();

    let mut receipts_h = FcSha256Writer::new();
    receipts_h.write_raw(b"ANTELOPE-ALCOR-RECEIPTS-V1");
    let mut mroots_h = FcSha256Writer::new();
    mroots_h.write_raw(b"ANTELOPE-ALCOR-MROOTS-V1");

    let mut savanna_ctrl: Option<SavannaChainController<MemBackend>> = None;
    let mut handoff_block = None;
    let mut qcs_verified = 0u32;

    for blk in legacy_blocks[1..].iter().chain(transition_blocks.iter()) {
        if let Some(ctrl) = savanna_ctrl.as_mut() {
            let raw = blk.to_fc_bytes().unwrap();
            let out = ctrl
                .apply_block_detailed(&raw)
                .unwrap_or_else(|e| panic!("Alcor Savanna block #{} failed: {e}", blk.block_num()));
            if out.qc_verified {
                qcs_verified += 1;
            }
            mroots_h.write_u32(out.outcome.block_num);
            mroots_h.write_checksum(&out.outcome.action_mroot);
            hash_block_receipts(
                &mut receipts_h,
                out.outcome.block_num,
                out.outcome.block_id,
                out.outcome.action_mroot,
                out.onblock_trace.as_ref(),
                &out.transaction_traces,
                &out.action_receipt_digests,
            );
        } else {
            let (next, traces, _) = legacy
                .apply_block_with_history(&mut db, &mut executor, blk, false)
                .unwrap_or_else(|e| panic!("Alcor legacy block #{} failed: {e}", blk.block_num()));
            db.commit_irreversible_with_sync(next.last_irreversible_block_num(), false)
                .unwrap();

            let mut digests = Vec::new();
            for tr in traces
                .onblock_trace
                .iter()
                .chain(traces.transaction_traces.iter())
            {
                for at in &tr.action_traces {
                    digests.push(at.digest_legacy().unwrap());
                }
            }
            let block_id = next.block_id();
            let mroot = blk.signed_header.header.action_mroot;
            mroots_h.write_u32(blk.block_num());
            mroots_h.write_checksum(&mroot);
            hash_block_receipts(
                &mut receipts_h,
                blk.block_num(),
                block_id,
                mroot,
                traces.onblock_trace.as_ref(),
                &traces.transaction_traces,
                &digests,
            );

            legacy = next;
            if legacy.is_ready_for_savanna() {
                handoff_block = Some(blk.block_num());
                let ctrl = SavannaChainController::from_legacy_transition(
                    db,
                    legacy.into_savanna().unwrap(),
                    ExecutionTier::Wasmi,
                )
                .unwrap();
                savanna_ctrl = Some(ctrl);
                // `db` and `legacy` were moved into `savanna_ctrl`; loop continues in Savanna arm.
                break;
            }
        }
    }

    let handoff_height = handoff_block.expect("Alcor transition must hand off to Savanna");
    let mut ctrl = savanna_ctrl.expect("SavannaChainController after handoff");
    // Replay remaining proper Savanna blocks after handoff (`handoff_height + 1 ..= 86`).
    for blk in transition_blocks
        .iter()
        .filter(|b| b.block_num() > handoff_height)
    {
        let raw = blk.to_fc_bytes().unwrap();
        let out = ctrl
            .apply_block_detailed(&raw)
            .unwrap_or_else(|e| panic!("Alcor Savanna block #{} failed: {e}", blk.block_num()));
        if out.qc_verified {
            qcs_verified += 1;
        }
        mroots_h.write_u32(out.outcome.block_num);
        mroots_h.write_checksum(&out.outcome.action_mroot);
        hash_block_receipts(
            &mut receipts_h,
            out.outcome.block_num,
            out.outcome.block_id,
            out.outcome.action_mroot,
            out.onblock_trace.as_ref(),
            &out.transaction_traces,
            &out.action_receipt_digests,
        );
    }

    assert_eq!(ctrl.head().block_num, 86);
    assert_eq!(qcs_verified, 1);
    assert_eq!(
        ctrl.head().block_id.to_string(),
        "000000567be185fa3659a7eb779d17b92158a1bc71b7e40b14c227033e0a625c"
    );

    let state_sha = hash_canonical_state_all_slots(ctrl.state());
    let receipts_sha = receipts_h.finalize();
    let mroots_sha = mroots_h.finalize();
    let (v8_export_sha, export_summary) = export_v8_snapshot_and_verify_roundtrip(ctrl.state());
    assert_eq!(export_summary.head_block_num, Some(86));

    assert_eq!(state_sha.to_string(), ALCOR_STATE_SHA256);
    assert_eq!(receipts_sha.to_string(), ALCOR_RECEIPTS_SHA256);
    assert_eq!(mroots_sha.to_string(), ALCOR_ACTION_MROOTS_SHA256);
    assert_eq!(v8_export_sha.to_string(), ALCOR_V8_EXPORT_SHA256);
}

// =============================================================================
// Gate 4: Vaulta & Jungle4 Protocol Features, CFA, Compressed Empty CFD (#117),
//         and Deferred Lifecycle
// =============================================================================

/// Fixed deterministic `cpu_usage_us` stamped onto normalized test blocks before validator
/// replay so resource accumulators, transaction_mroot, and v8 snapshots are 100% deterministic
/// independent of host speed or debug/release profile.
const FIXED_TEST_CPU_USAGE_US: u32 = 250;
const GATE4_GENESIS_SLOT: BlockSlot = BlockSlot(1_000_000);

/// Privileged `eosio` contract:
/// - action `preact`: reads 32-byte digest from action data and calls `preactivate_feature`.
/// - action `cfacheck`: context-free action checking `get_context_free_data(0)` length > 0.
const GATE4_EOSIO_WAT: &str = r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "preactivate_feature" (func $preact (param i32)))
  (import "env" "get_context_free_data" (func $cfd (param i32 i32 i32) (result i32)))
  (import "env" "eosio_assert" (func $assert (param i32 i32)))
  (memory 1)
  (data (i32.const 1024) "expected non-empty cfd")
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (local $len i32)
    ;; `preact` == 0xad29463500000000? Dispatch on action data length:
    ;; 32 bytes -> preactivate_feature; 4 bytes -> CFA get_context_free_data check; else no-op (onblock).
    (local.set $len (call $read (i32.const 64) (i32.const 64)))
    (if (i32.eq (local.get $len) (i32.const 32))
      (then (call $preact (i32.const 64))))
    (if (i32.eq (local.get $len) (i32.const 4))
      (then
        (call $assert
          (i32.gt_s (call $cfd (i32.const 0) (i32.const 192) (i32.const 64)) (i32.const 0))
          (i32.const 1024))))))
"#;

/// User contract on `alice`:
/// - data len == 16: `cancel_deferred(sender_id)` and `set_action_return_value(1 byte)`.
/// - data len == 8: `db_store_i64(scope=alice, table=items, payer=alice, pk=u64, val=8 bytes)`
///   and `set_action_return_value(8 bytes)` (used by deferred execution).
/// - data len > 28: `send_deferred(sender_id[0..16], payer[16..24], trx[28..], replace[24..28])`.
const GATE4_ALICE_WAT: &str = r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "send_deferred" (func $send (param i32 i64 i32 i32 i32)))
  (import "env" "cancel_deferred" (func $cancel (param i32) (result i32)))
  (import "env" "set_action_return_value" (func $ret (param i32 i32)))
  (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
  (memory 1)
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (local $len i32)
    (local.set $len (call $read (i32.const 32) (i32.const 4096)))
    (if (i32.eq (local.get $len) (i32.const 16))
      (then
        (i32.store8 (i32.const 16) (call $cancel (i32.const 32)))
        (call $ret (i32.const 16) (i32.const 1))))
    (if (i32.eq (local.get $len) (i32.const 8))
      (then
        (drop (call $store (local.get $recv) (local.get $act) (local.get $recv)
                           (i64.load (i32.const 32)) (i32.const 32) (i32.const 8)))
        (call $ret (i32.const 32) (i32.const 8))))
    (if (i32.gt_s (local.get $len) (i32.const 28))
      (then
        (call $send (i32.const 32) (i64.load (i32.const 48))
                    (i32.const 60) (i32.sub (local.get $len) (i32.const 28))
                    (i32.load (i32.const 56)))))))
"#;

fn gate4_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x29u8; 32]).unwrap()
}

fn gate4_bootstrap_state(spec: &ChainSpec) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let key = gate4_key();
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: GATE4_GENESIS_SLOT,
        producer: EOSIO_ACCOUNT,
        schedule_version: 1 << 31,
        header_extensions: vec![
            HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: 1,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap(),
        ],
        ..Default::default()
    };
    let genesis_id = genesis_header.block_id().unwrap();
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "gate4-fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x42; 32]).unwrap())
                .unwrap(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: GATE4_GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    // Start with all Spring protocol features BEFORE `DisableDeferredTrxsStage1` so we can
    // exercise full deferred schedule/cancel/execute AND then activate the remaining features
    // (`DisableDeferredTrxsStage1`, `DisableDeferredTrxsStage2`, `Savanna`) live on-chain!
    let initial_features: Vec<ProtocolFeature> = ProtocolFeature::ALL
        .into_iter()
        .take_while(|f| *f != ProtocolFeature::DisableDeferredTrxsStage1)
        .collect();
    let initial_digests: Vec<Checksum256> = initial_features
        .iter()
        .copied()
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut wasm_mask = FEAT_GENESIS;
    for f in &initial_features {
        wasm_mask |= f.wasm_mask_bit();
    }
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(wasm_mask)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                GATE4_GENESIS_SLOT,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut w).unwrap();
    genesis_header.fc_encode(&mut w).unwrap();
    Some(initial_digests.clone()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, GATE4_GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    GATE4_GENESIS_SLOT.fc_encode(&mut w).unwrap();
    Some(valid).fc_encode(&mut w).unwrap();
    state.set_block_state_raw(w.into_bytes()).unwrap();

    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: genesis_id.0,
            },
        )
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 0,
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();
    let cfg = ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1_000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 500,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1_000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3_600,
        deferred_trx_expiration_window: 90,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65_536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
        })
        .unwrap();
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: 172_800,
        account_net_usage_average_window: 172_800,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
            ..Default::default()
        })
        .unwrap();

    let eosio_wasm = wat::parse_str(GATE4_EOSIO_WAT).unwrap();
    let eosio_hash = sha256(&eosio_wasm).0;
    let alice_wasm = wat::parse_str(GATE4_ALICE_WAT).unwrap();
    let alice_hash = sha256(&alice_wasm).0;
    for (hash, code) in [(eosio_hash, eosio_wasm), (alice_hash, alice_wasm)] {
        state
            .put_code(&CodeRow {
                code_hash: hash,
                code,
                code_ref_count: 1,
                first_block_used: 1,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
    }

    for (actor, code_hash, privileged) in [
        (EOSIO_ACCOUNT, eosio_hash, true),
        (n("eosio.prods"), [0u8; 32], false),
        (n("alice"), alice_hash, false),
        (n("bob"), [0u8; 32], false),
    ] {
        state
            .put_account(&AccountRow {
                name: actor.as_u64(),
                creation_date: GATE4_GENESIS_SLOT.as_u32(),
                abi: vec![],
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: actor.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: u64::from(code_hash != [0u8; 32]),
                abi_sequence: 0,
                code_hash,
                last_code_update: 0,
                flags: if privileged {
                    ACCOUNT_FLAG_PRIVILEGED
                } else {
                    0
                },
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        let mut auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: key.public_key(),
                weight: 1,
            }],
            accounts: Vec::new(),
            waits: Vec::new(),
        };
        if actor == n("alice") {
            auth.accounts.push(PermissionLevelWeight {
                permission: PermissionLevel {
                    actor,
                    permission: n("eosio.code"),
                },
                weight: 1,
            });
        }
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: actor.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: 0,
                last_used: 0,
                auth: auth.clone(),
            },
        )
        .unwrap();
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: actor.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth,
            },
        )
        .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: actor.as_u64(),
                cpu_usage: Default::default(),
                net_usage: Default::default(),
                ram_usage: 0,
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: actor.as_u64(),
                net_weight: -1,
                cpu_weight: -1,
                ram_bytes: -1,
            })
            .unwrap();
    }

    state
}

fn clone_controller_via_v8(
    spec: &ChainSpec,
    ctrl: &SavannaChainController<MemBackend>,
) -> SavannaChainController<MemBackend> {
    let mut snap = Vec::new();
    ctrl.state()
        .export_to_v8_snapshot_writer(&mut snap)
        .unwrap();
    let mut copy = ChainState::new_in_memory(ReversibleLimits::default());
    copy.load_from_v8_snapshot(SnapshotInput::Bytes(&snap))
        .unwrap();
    SavannaChainController::from_chain_state(spec.clone(), copy).unwrap()
}

/// Produces a block on a scratch clone, normalizes `cpu_usage_us` to `FIXED_TEST_CPU_USAGE_US`,
/// optionally appends scheduled deferred `Id` receipts, recomputes `transaction_mroot`, signs
/// deterministically, and replays onto `validator`!
fn apply_deterministic_savanna_block(
    spec: &ChainSpec,
    validator: &mut SavannaChainController<MemBackend>,
    slot: BlockSlot,
    candidates: Vec<PackedTransaction>,
    scheduled_ids: &[Checksum256],
) -> (Vec<u8>, antelope_chain::DetailedBlockOutcome) {
    let key = gate4_key();
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(key.clone());

    let mut scratch = clone_controller_via_v8(spec, validator);
    let produced = scratch
        .produce_block(
            ProduceBlockRequest {
                slot,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: candidates,
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: Some(150_000),
                production_deadline: None,
            },
            &signer,
            None,
        )
        .expect("scratch produce_block");
    assert!(
        produced.rejected_transactions.is_empty(),
        "unexpected rejected transactions: {:?}",
        produced.rejected_transactions
    );

    let mut blk = SignedBlock::from_fc_bytes(&produced.raw_signed_block).unwrap();
    for rcpt in &mut blk.transactions {
        rcpt.header.cpu_usage_us = FIXED_TEST_CPU_USAGE_US;
    }
    for &id in scheduled_ids {
        blk.transactions.push(TransactionReceipt {
            header: TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: FIXED_TEST_CPU_USAGE_US,
                net_usage_words: VarUint32(0),
            },
            trx: TransactionReceiptTrx::Id(id),
        });
    }
    blk.signed_header.header.transaction_mroot = blk.compute_transaction_mroot().unwrap();
    let bid = blk.block_id().unwrap();
    blk.signed_header.producer_signature = key.sign_digest(&bid).unwrap();
    let raw = blk.to_fc_bytes().unwrap();

    let detailed = validator
        .apply_block_detailed(&raw)
        .expect("validator apply deterministic block");
    (raw, detailed)
}

fn sign_tx_with_cfd(
    ctrl: &SavannaChainController<MemBackend>,
    mut trx: Transaction,
    context_free_data: Vec<Vec<u8>>,
    compression: CompressionType,
) -> PackedTransaction {
    let parent = ctrl.header_state();
    let parent_us = ctrl
        .spec()
        .timing
        .slot_to_timestamp_us(parent.timestamp())
        .unwrap();
    trx.header.expiration = (parent_us / 1_000_000) as u32 + 120;
    trx.header.set_reference_block(&parent.block_id());
    let digest = trx
        .sig_digest(&ctrl.chain_id(), &context_free_data)
        .unwrap();
    let sig = gate4_key().sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data,
        },
        compression,
    )
    .unwrap()
}

fn encode_send_deferred_data(
    sender_id: u128,
    payer: Name,
    replace: bool,
    inner_delay_sec: u32,
    kv_key: u64,
) -> Vec<u8> {
    let inner = Transaction {
        header: TransactionHeader {
            expiration: 1_000_000,
            ref_block_num: 1,
            ref_block_prefix: 2,
            delay_sec: VarUint32(inner_delay_sec),
            ..Default::default()
        },
        context_free_actions: Vec::new(),
        actions: vec![Action {
            account: n("alice"),
            name: n("storekv"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: kv_key.to_le_bytes().to_vec(),
        }],
        transaction_extensions: Vec::new(),
    };
    let mut data = Vec::new();
    data.extend_from_slice(&sender_id.to_le_bytes());
    data.extend_from_slice(&payer.as_u64().to_le_bytes());
    data.extend_from_slice(&u32::from(replace).to_le_bytes());
    data.extend_from_slice(&inner.to_fc_bytes().unwrap());
    data
}

struct NetworkGateDigests {
    state_sha256: Checksum256,
    receipts_sha256: Checksum256,
    mroots_sha256: Checksum256,
    v8_export_sha256: Checksum256,
}

fn run_vaulta_or_jungle4_scenario(spec_file: &str) -> NetworkGateDigests {
    let spec = load_spec(spec_file);
    let state = gate4_bootstrap_state(&spec);
    let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state).unwrap();

    let mut receipts_h = FcSha256Writer::new();
    receipts_h.write_raw(b"ANTELOPE-GATE4-RECEIPTS-V1");
    let mut mroots_h = FcSha256Writer::new();
    mroots_h.write_raw(b"ANTELOPE-GATE4-MROOTS-V1");

    let mut record = |out: &antelope_chain::DetailedBlockOutcome| {
        mroots_h.write_u32(out.outcome.block_num);
        mroots_h.write_checksum(&out.outcome.action_mroot);
        hash_block_receipts(
            &mut receipts_h,
            out.outcome.block_num,
            out.outcome.block_id,
            out.outcome.action_mroot,
            out.onblock_trace.as_ref(),
            &out.transaction_traces,
            &out.action_receipt_digests,
        );
    };

    // Block 2 (slot +1): CFA + non-empty CFD + schedule TWO deferred transactions
    // (`sender_id = 101` delay 2s -> executed; `sender_id = 202` delay 30s -> cancelled).
    let sid_exec: u128 = 101;
    let sid_cancel: u128 = 202;
    let tx_cfa_and_schedule = sign_tx_with_cfd(
        &ctrl,
        Transaction {
            header: TransactionHeader::default(),
            context_free_actions: vec![Action {
                account: EOSIO_ACCOUNT,
                name: n("cfacheck"),
                authorization: Vec::new(),
                data: 0x1234_5678u32.to_le_bytes().to_vec(),
            }],
            actions: vec![
                Action {
                    account: n("alice"),
                    name: n("schedexec"),
                    authorization: vec![PermissionLevel {
                        actor: n("alice"),
                        permission: n("active"),
                    }],
                    data: encode_send_deferred_data(sid_exec, n("alice"), false, 2, 0xCAFE_BABE),
                },
                Action {
                    account: n("alice"),
                    name: n("schedcan"),
                    authorization: vec![
                        PermissionLevel {
                            actor: n("alice"),
                            permission: n("active"),
                        },
                        PermissionLevel {
                            actor: n("bob"),
                            permission: n("active"),
                        },
                    ],
                    data: encode_send_deferred_data(sid_cancel, n("bob"), false, 30, 0xDEAD_BEEF),
                },
            ],
            transaction_extensions: Vec::new(),
        },
        vec![b"spring-gate-cfd-payload-0".to_vec()],
        CompressionType::None,
    );
    let (_, out2) = apply_deterministic_savanna_block(
        &spec,
        &mut ctrl,
        BlockSlot(GATE4_GENESIS_SLOT.0 + 1),
        vec![tx_cfa_and_schedule],
        &[],
    );
    assert_eq!(out2.transaction_traces[0].action_traces.len(), 3);
    assert!(out2.transaction_traces[0].action_traces[0].context_free);
    record(&out2);

    let exec_gto = ctrl
        .state()
        .get_generated_transaction_by_sender_id(n("alice").as_u64(), sid_exec)
        .unwrap()
        .expect("scheduled deferred tx 101 stored");
    let exec_trx_id = Checksum256(exec_gto.trx_id);

    // Block 3 (slot +2): Zlib-compressed empty CFD (`78 da 03 00 00 00 00 01`, PR #117)
    // cancelling `sid_cancel`! Also verify `PreRecoveryPool` + hints parity on a cloned peer.
    let mut tx_zlib_empty_cfd_cancel = sign_tx_with_cfd(
        &ctrl,
        Transaction {
            header: TransactionHeader::default(),
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: n("alice"),
                name: n("canceldef"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: sid_cancel.to_le_bytes().to_vec(),
            }],
            transaction_extensions: Vec::new(),
        },
        Vec::new(),
        CompressionType::Zlib,
    );
    let zlib_empty_cfd = hex::decode("78da030000000001").unwrap();
    tx_zlib_empty_cfd_cancel.packed_context_free_data = zlib_empty_cfd.clone();

    let mut pre_peer = clone_controller_via_v8(&spec, &ctrl);
    let (raw3, out3) = apply_deterministic_savanna_block(
        &spec,
        &mut ctrl,
        BlockSlot(GATE4_GENESIS_SLOT.0 + 2),
        vec![tx_zlib_empty_cfd_cancel],
        &[],
    );
    assert_eq!(
        out3.transaction_traces[0].action_traces[0].return_value,
        vec![1u8],
        "cancel_deferred must return 1"
    );
    assert!(
        ctrl.state()
            .get_generated_transaction_by_sender_id(n("alice").as_u64(), sid_cancel)
            .unwrap()
            .is_none()
    );
    let pre_block = PreRecoveryPool::new(1)
        .pre_recover_block_raw(ctrl.chain_id(), &spec, &raw3)
        .expect("PreRecoveryPool accepts zlib-empty-cfd");
    assert_eq!(pre_block.recovered_count(), 1);
    let pre_out3 = pre_peer
        .apply_block_detailed_with_hints(&raw3, None, Some(&pre_block))
        .expect("pre-recovered apply matches");
    assert_eq!(pre_out3.outcome.action_mroot, out3.outcome.action_mroot);
    assert_eq!(
        export_v8_snapshot_and_verify_roundtrip(pre_peer.state()).0,
        export_v8_snapshot_and_verify_roundtrip(ctrl.state()).0,
        "pre-recovered zlib-empty-cfd apply must yield byte-identical v8 snapshot"
    );
    record(&out3);

    // Block 4 (slot +6 = +3.0s > 2s delay): Execute scheduled deferred tx `exec_trx_id`!
    let (_, out4) = apply_deterministic_savanna_block(
        &spec,
        &mut ctrl,
        BlockSlot(GATE4_GENESIS_SLOT.0 + 6),
        Vec::new(),
        &[exec_trx_id],
    );
    assert!(out4.transaction_traces[0].scheduled);
    assert_eq!(
        out4.transaction_traces[0].action_traces[0].return_value,
        0xCAFE_BABEu64.to_le_bytes()
    );
    assert_eq!(
        ctrl.state()
            .kv_get_value(
                n("alice").as_u64(),
                n("alice").as_u64(),
                n("storekv").as_u64(),
                0xCAFE_BABE
            )
            .unwrap()
            .unwrap(),
        0xCAFE_BABEu64.to_le_bytes()
    );
    assert!(
        ctrl.state()
            .get_generated_transaction(&exec_trx_id.0)
            .unwrap()
            .is_none()
    );
    record(&out4);

    // Blocks 5..=10: Live protocol-feature activation chain:
    // `DisableDeferredTrxsStage1` -> `DisableDeferredTrxsStage2` -> `Savanna`.
    let mut next_slot = GATE4_GENESIS_SLOT.0 + 7;
    for feature in [
        ProtocolFeature::DisableDeferredTrxsStage1,
        ProtocolFeature::DisableDeferredTrxsStage2,
        ProtocolFeature::Savanna,
    ] {
        assert!(!ctrl.features().is_activated(feature));
        let preact_tx = sign_tx_with_cfd(
            &ctrl,
            Transaction {
                header: TransactionHeader::default(),
                context_free_actions: Vec::new(),
                actions: vec![Action {
                    account: EOSIO_ACCOUNT,
                    name: n("preact"),
                    authorization: vec![PermissionLevel {
                        actor: EOSIO_ACCOUNT,
                        permission: n("active"),
                    }],
                    data: feature.default_digest().0.to_vec(),
                }],
                transaction_extensions: Vec::new(),
            },
            Vec::new(),
            CompressionType::None,
        );
        let (_, pre_out) = apply_deterministic_savanna_block(
            &spec,
            &mut ctrl,
            BlockSlot(next_slot),
            vec![preact_tx],
            &[],
        );
        record(&pre_out);
        next_slot += 1;

        let (_, act_out) = apply_deterministic_savanna_block(
            &spec,
            &mut ctrl,
            BlockSlot(next_slot),
            Vec::new(),
            &[],
        );
        assert!(
            ctrl.features().is_activated(feature),
            "{spec_file}: expected {feature:?} activated"
        );
        record(&act_out);
        next_slot += 1;
    }

    assert_eq!(ctrl.head().block_num, 10);
    let state_sha256 = hash_canonical_state_all_slots(ctrl.state());
    let receipts_sha256 = receipts_h.finalize();
    let mroots_sha256 = mroots_h.finalize();
    let (v8_export_sha256, exp) = export_v8_snapshot_and_verify_roundtrip(ctrl.state());
    assert_eq!(exp.head_block_num, Some(10));

    NetworkGateDigests {
        state_sha256,
        receipts_sha256,
        mroots_sha256,
        v8_export_sha256,
    }
}

#[test]
fn gate_vaulta_and_jungle4_features_cfa_cfd_deferred() {
    let vaulta = run_vaulta_or_jungle4_scenario("vaulta.toml");
    let jungle4 = run_vaulta_or_jungle4_scenario("jungle4.toml");

    // Distinct ChainSpecs (`chain_id`) must yield distinct canonical digests!
    assert_ne!(vaulta.state_sha256, jungle4.state_sha256);
    assert_ne!(vaulta.v8_export_sha256, jungle4.v8_export_sha256);

    assert_eq!(vaulta.state_sha256.to_string(), VAULTA_STATE_SHA256);
    assert_eq!(vaulta.receipts_sha256.to_string(), VAULTA_RECEIPTS_SHA256);
    assert_eq!(
        vaulta.mroots_sha256.to_string(),
        VAULTA_ACTION_MROOTS_SHA256
    );
    assert_eq!(vaulta.v8_export_sha256.to_string(), VAULTA_V8_EXPORT_SHA256);

    assert_eq!(jungle4.state_sha256.to_string(), JUNGLE4_STATE_SHA256);
    assert_eq!(jungle4.receipts_sha256.to_string(), JUNGLE4_RECEIPTS_SHA256);
    assert_eq!(
        jungle4.mroots_sha256.to_string(),
        JUNGLE4_ACTION_MROOTS_SHA256
    );
    assert_eq!(
        jungle4.v8_export_sha256.to_string(),
        JUNGLE4_V8_EXPORT_SHA256
    );
}
