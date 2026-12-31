//! Spring-compatible in-memory transaction finality status tracker
//! (`POST /v1/chain/get_transaction_status`).
//!
//! Mirrors `AntelopeIO/spring` `plugins/chain_plugin/trx_finality_status_processing.{hpp,cpp}`,
//! `finality_status_object.hpp`, and `chain_plugin.cpp`:
//! - Opt-in via `[http].transaction_finality_status_max_storage_size_gb > 0` (permitted on any
//!   node role, including block producers and `read_mode = "irreversible"`).
//! - Thread-safe (`RwLock`-backed) so `POST /v1/chain/get_transaction_status` serves directly off
//!   the single-threaded chain writer on the HTTP blocking worker pool.
//! - Tracks exact Spring states (`LOCALLY_APPLIED`, `IN_BLOCK`, `IRREVERSIBLE`, `FORKED_OUT`,
//!   `FAILED`, `UNKNOWN`), secondary expiry and block-number indexes, fork rollback handling,
//!   time-based success/failure expiry sweeps, and 90% storage-cap eviction.
//! - Zero `unsafe` code.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use antelope_chain::TransactionTrace;
use antelope_primitives::{
    BlockHeader, Checksum256, CompressionType, Name, PackedTransaction, SignedBlock,
    TransactionReceiptTrx, TransactionStatus,
};
use serde::{Deserialize, Serialize};

use crate::http_api::format_time_point_us;
use crate::producer::current_unix_us;

/// Default storage budget in GiB for transaction finality status tracking (`0` = disabled).
pub const DEFAULT_TRX_FINALITY_STATUS_MAX_STORAGE_SIZE_GB: u64 = 0;

/// Default retention duration in seconds for tracked in-block transactions
/// (Spring `transaction-finality-status-success-duration-sec`).
pub const DEFAULT_TRX_FINALITY_STATUS_SUCCESS_DURATION_SEC: u64 = 180;

/// Default retention duration in seconds for tracked non-in-block transactions
/// (`LOCALLY_APPLIED`, `FORKED_OUT`, `FAILED`; Spring
/// `transaction-finality-status-failure-duration-sec`).
pub const DEFAULT_TRX_FINALITY_STATUS_FAILURE_DURATION_SEC: u64 = 180;

/// Deterministic estimated in-memory footprint per tracked entry in bytes, accounting for the
/// entry struct plus primary `HashMap` and secondary `BTreeSet` index overhead.
pub const ESTIMATED_ENTRY_BYTES: u64 = 256;

/// Error detail returned when `get_transaction_status` is called on a service without
/// transaction finality status tracking enabled.
pub const TRX_FINALITY_STATUS_DISABLED_MESSAGE: &str = "Transaction Status Interface not enabled. To enable, configure [http] transaction_finality_status_max_storage_size_gb > 0.";

/// Bytes per GiB (`2^30`).
const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;

/// Maximum 256-bit digest used as an inclusive upper bound in `BTreeSet` range queries.
const MAX_CHECKSUM256: Checksum256 = Checksum256([0xFF; 32]);

/// System `eosio` account name (for defensive `eosio::onblock` exclusion).
const SYSTEM_EOSIO_ACCOUNT: Name = Name::from_raw(Name::encode_unchecked("eosio"));

/// Implicit `onblock` action name (for defensive `eosio::onblock` exclusion).
const SYSTEM_ONBLOCK_ACTION: Name = Name::from_raw(Name::encode_unchecked("onblock"));

/// Wall-clock callback returning UTC Unix microseconds.
pub type StatusClock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// Configuration for [`TrxFinalityStatusTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrxFinalityStatusConfig {
    /// Hard estimated memory budget in bytes (`0` = disabled).
    pub max_storage_bytes: u64,
    /// Retention duration for tracked in-block transactions (`IN_BLOCK` / `IRREVERSIBLE`).
    pub success_duration: Duration,
    /// Retention duration for tracked non-in-block transactions (`LOCALLY_APPLIED` /
    /// `FORKED_OUT` / `FAILED`).
    pub failure_duration: Duration,
}

impl Default for TrxFinalityStatusConfig {
    fn default() -> Self {
        Self {
            max_storage_bytes: 0,
            success_duration: Duration::from_secs(DEFAULT_TRX_FINALITY_STATUS_SUCCESS_DURATION_SEC),
            failure_duration: Duration::from_secs(DEFAULT_TRX_FINALITY_STATUS_FAILURE_DURATION_SEC),
        }
    }
}

impl TrxFinalityStatusConfig {
    /// Returns `true` when transaction finality status tracking is enabled
    /// (`max_storage_bytes > 0`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.max_storage_bytes > 0
    }

    /// Resolves and validates `[http]` TOML/CLI settings for transaction finality status tracking.
    ///
    /// Unlike `trx_retry`, Spring permits enabling transaction finality status tracking on any
    /// node role (including block producers and `read_mode = "irreversible"`). Overflow in byte or
    /// microsecond conversion is rejected cleanly at startup.
    pub fn resolve(
        max_storage_size_gb: u64,
        success_duration_sec: u64,
        failure_duration_sec: u64,
    ) -> Result<Self, String> {
        let max_storage_bytes = max_storage_size_gb
            .checked_mul(BYTES_PER_GIB)
            .ok_or_else(|| {
                format!(
                    "transaction_finality_status_max_storage_size_gb ({max_storage_size_gb}) overflows byte count"
                )
            })?;
        validate_duration_sec_us(
            success_duration_sec,
            "transaction_finality_status_success_duration_sec",
        )?;
        validate_duration_sec_us(
            failure_duration_sec,
            "transaction_finality_status_failure_duration_sec",
        )?;
        Ok(Self {
            max_storage_bytes,
            success_duration: Duration::from_secs(success_duration_sec),
            failure_duration: Duration::from_secs(failure_duration_sec),
        })
    }

    /// Validates an already-constructed [`TrxFinalityStatusConfig`] for microsecond conversion
    /// safety at runtime startup.
    pub fn validate_runtime(&self) -> Result<(), String> {
        if i64::try_from(self.success_duration.as_micros()).is_err() {
            return Err(format!(
                "transaction_finality_status_success_duration_sec ({:?}) overflows microseconds",
                self.success_duration
            ));
        }
        if i64::try_from(self.failure_duration.as_micros()).is_err() {
            return Err(format!(
                "transaction_finality_status_failure_duration_sec ({:?}) overflows microseconds",
                self.failure_duration
            ));
        }
        Ok(())
    }

    /// Success retention duration in microseconds (clamped to `i64::MAX` if unvalidated).
    #[must_use]
    pub fn success_duration_us(&self) -> i64 {
        i64::try_from(self.success_duration.as_micros()).unwrap_or(i64::MAX)
    }

    /// Failure retention duration in microseconds (clamped to `i64::MAX` if unvalidated).
    #[must_use]
    pub fn failure_duration_us(&self) -> i64 {
        i64::try_from(self.failure_duration.as_micros()).unwrap_or(i64::MAX)
    }
}

fn validate_duration_sec_us(sec: u64, field_name: &str) -> Result<i64, String> {
    i64::try_from(sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000))
        .ok_or_else(|| format!("{field_name} ({sec}) overflows microseconds"))
}

/// Spring transaction finality status states (`chain_plugin.cpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FinalityStatus {
    /// Applied speculatively on this node, not yet included in a canonical block, and unexpired.
    LocallyApplied,
    /// Included in a reversible canonical block (`block_number > irreversible_number`).
    InBlock,
    /// Included in an irreversible canonical block (`block_number <= irreversible_number`).
    Irreversible,
    /// Previously included in a block that was rolled back by a fork switch, and not yet expired.
    ForkedOut,
    /// Not currently in a canonical block (`LOCALLY_APPLIED` or `FORKED_OUT`) and past expiration.
    Failed,
    /// Not present in the tracker (never seen, or already expired/evicted).
    Unknown,
}

impl FinalityStatus {
    /// Exact Spring wire string for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocallyApplied => "LOCALLY_APPLIED",
            Self::InBlock => "IN_BLOCK",
            Self::Irreversible => "IRREVERSIBLE",
            Self::ForkedOut => "FORKED_OUT",
            Self::Failed => "FAILED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for FinalityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exact Spring `chain_plugin::get_transaction_status_results` JSON response schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionStatusResponse {
    /// Derived status string (`"LOCALLY_APPLIED"`, `"IN_BLOCK"`, `"IRREVERSIBLE"`,
    /// `"FORKED_OUT"`, `"FAILED"`, or `"UNKNOWN"`).
    pub state: String,
    /// Block number containing the transaction (present whenever `block_id != ZERO`, including
    /// `FORKED_OUT` and expired-after-forked-out `FAILED`; omitted otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_number: Option<u32>,
    /// Block ID containing the transaction (present whenever `block_id != ZERO`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_id: Option<String>,
    /// Block timestamp in Spring ISO-8601 UTC format (`YYYY-MM-DDTHH:MM:SS.mmm`, present whenever
    /// `block_id != ZERO`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_timestamp: Option<String>,
    /// Transaction expiration in Spring ISO-8601 UTC format (`YYYY-MM-DDTHH:MM:SS.mmm`, omitted
    /// only when `state == "UNKNOWN"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiration: Option<String>,
    /// Head block number currently observed by the tracker.
    pub head_number: u32,
    /// Head block ID (64-char lowercase hex).
    pub head_id: String,
    /// Head block timestamp (`YYYY-MM-DDTHH:MM:SS.mmm` UTC).
    pub head_timestamp: String,
    /// Last irreversible block number currently observed by the tracker.
    pub irreversible_number: u32,
    /// Last irreversible block ID (64-char lowercase hex).
    pub irreversible_id: String,
    /// Last irreversible block timestamp (`YYYY-MM-DDTHH:MM:SS.mmm` UTC).
    pub irreversible_timestamp: String,
    /// Earliest block ID currently represented among in-block tracked transactions (or all-zero
    /// when none are tracked).
    pub earliest_tracked_block_id: String,
    /// Block number of `earliest_tracked_block_id` (`0` when all-zero).
    pub earliest_tracked_block_number: u32,
}

/// Compact per-transaction metadata extracted from an applied block for
/// [`TrxFinalityStatusTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedBlockTrxMeta {
    /// Canonical transaction ID.
    pub trx_id: Checksum256,
    /// Signed transaction expiration in UTC microseconds.
    pub expiry_us: i64,
    /// `true` iff the transaction receipt status is [`TransactionStatus::Executed`].
    pub executed: bool,
    /// `true` for deferred/scheduled transactions.
    pub scheduled: bool,
    /// `true` for the implicit `eosio::onblock` system transaction.
    pub is_onblock: bool,
}

/// Returns `true` when `trace` represents the implicit `eosio::onblock` system transaction.
#[must_use]
pub fn is_onblock_trace(trace: &TransactionTrace) -> bool {
    trace.action_traces.len() == 1
        && trace.action_traces[0].act.account == SYSTEM_EOSIO_ACCOUNT
        && trace.action_traces[0].act.name == SYSTEM_ONBLOCK_ACTION
}

/// Extracts the signed transaction's `expiration` header field in UTC microseconds directly from
/// a [`PackedTransaction`] without full action decoding when uncompressed.
#[must_use]
pub fn extract_packed_trx_expiration_us(pt: &PackedTransaction) -> Option<i64> {
    let sec = match pt.compression {
        CompressionType::None => {
            if pt.packed_trx.len() < 4 {
                return None;
            }
            u32::from_le_bytes([
                pt.packed_trx[0],
                pt.packed_trx[1],
                pt.packed_trx[2],
                pt.packed_trx[3],
            ])
        }
        CompressionType::Zlib => {
            let raw = pt.raw_transaction_bytes().ok()?;
            if raw.len() < 4 {
                return None;
            }
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        }
    };
    Some(i64::from(sec) * 1_000_000)
}

/// Collects compact per-transaction tracking metadata from a signed block and its aligned
/// execution traces (`traces[i]` corresponds 1:1 to `block.transactions[i]`).
#[must_use]
pub fn collect_applied_block_trx_metas(
    block: &SignedBlock,
    traces: &[TransactionTrace],
) -> Vec<AppliedBlockTrxMeta> {
    let mut metas = Vec::with_capacity(traces.len());
    for (receipt, trace) in block.transactions.iter().zip(traces.iter()) {
        let executed = trace
            .receipt
            .as_ref()
            .is_some_and(|r| r.status == TransactionStatus::Executed);
        let is_onblock = is_onblock_trace(trace);
        let expiry_us = match &receipt.trx {
            TransactionReceiptTrx::Packed(pt) => extract_packed_trx_expiration_us(pt).unwrap_or(0),
            TransactionReceiptTrx::Id(_) => 0,
        };
        metas.push(AppliedBlockTrxMeta {
            trx_id: trace.id,
            expiry_us,
            executed,
            scheduled: trace.scheduled,
            is_onblock,
        });
    }
    metas
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinalityStatusEntry {
    trx_id: Checksum256,
    trx_expiry_us: i64,
    received_us: i64,
    block_id: Checksum256,
    block_timestamp_us: i64,
    forked_out: bool,
}

impl FinalityStatusEntry {
    #[inline]
    fn is_in_block(&self) -> bool {
        !self.forked_out && self.block_id != Checksum256::ZERO
    }

    #[inline]
    fn block_num(&self) -> u32 {
        BlockHeader::num_from_id(&self.block_id)
    }

    #[inline]
    fn status_expiry_key(&self) -> (bool, i64, u32, Checksum256) {
        (
            self.is_in_block(),
            self.received_us,
            self.block_num(),
            self.trx_id,
        )
    }
}

#[derive(Debug, Default)]
struct TrackerState {
    entries: HashMap<Checksum256, FinalityStatusEntry>,
    /// Secondary index over currently in-block entries (`is_in_block() == true`), ordered by
    /// `(block_num, trx_id)` for fast fork rollback and oldest-block storage eviction.
    by_in_block_num: BTreeSet<(u32, Checksum256)>,
    /// Secondary index over all entries, ordered by `(is_in_block, received_us, block_num, trx_id)`
    /// matching Spring's `by_status_expiry` index for expiry sweeps, fallback eviction, and
    /// `earliest_tracked_block_id` determination.
    by_status_expiry: BTreeSet<(bool, i64, u32, Checksum256)>,
    /// Speculative transactions applied since the most recent `on_block_start`, awaiting
    /// promotion by `on_accepted_block`.
    speculative_trxs: VecDeque<Checksum256>,
    used_bytes: u64,
    head_id: Checksum256,
    head_timestamp_us: i64,
    irr_block_id: Checksum256,
    irr_block_timestamp_us: i64,
    earliest_tracked_block_id: Checksum256,
    last_proc_block_num: u32,
}

impl TrackerState {
    #[inline]
    fn insert_entry_indexes(&mut self, entry: &FinalityStatusEntry) {
        self.by_status_expiry.insert(entry.status_expiry_key());
        if entry.is_in_block() {
            self.by_in_block_num
                .insert((entry.block_num(), entry.trx_id));
        }
    }

    #[inline]
    fn remove_entry_indexes(&mut self, entry: &FinalityStatusEntry) {
        self.by_status_expiry.remove(&entry.status_expiry_key());
        if entry.is_in_block() {
            self.by_in_block_num
                .remove(&(entry.block_num(), entry.trx_id));
        }
    }

    fn remove_entry(&mut self, trx_id: &Checksum256) -> Option<FinalityStatusEntry> {
        let entry = self.entries.remove(trx_id)?;
        self.remove_entry_indexes(&entry);
        self.used_bytes = self.used_bytes.saturating_sub(ESTIMATED_ENTRY_BYTES);
        Some(entry)
    }

    /// Marks every currently in-block entry with `block_num >= from_block_num` as
    /// `forked_out = true`, preserving its prior `block_id` and `block_timestamp_us` (matching
    /// Spring `chain_plugin.cpp:1326`) and updating secondary indexes cleanly.
    fn handle_rollback(&mut self, from_block_num: u32) -> bool {
        let affected: Vec<(u32, Checksum256)> = self
            .by_in_block_num
            .range((from_block_num, Checksum256::ZERO)..)
            .copied()
            .collect();
        if affected.is_empty() {
            return false;
        }
        for (_, trx_id) in affected {
            if let Some(old) = self.entries.get(&trx_id).copied() {
                self.remove_entry_indexes(&old);
                let mut updated = old;
                updated.forked_out = true;
                self.insert_entry_indexes(&updated);
                self.entries.insert(trx_id, updated);
            }
        }
        self.determine_earliest_tracked_block_id();
        true
    }

    /// Evicts expired in-block entries (`received_us <= now_us - success_duration_us`) and
    /// expired non-in-block entries (`received_us <= now_us - failure_duration_us`).
    /// Returns `true` if any in-block entry was removed.
    fn status_expiry_of_trxs(
        &mut self,
        now_us: i64,
        success_duration_us: i64,
        failure_duration_us: i64,
    ) -> bool {
        let failure_cutoff = now_us.saturating_sub(failure_duration_us);
        let expired_failures: Vec<Checksum256> = self
            .by_status_expiry
            .range(
                (false, i64::MIN, 0, Checksum256::ZERO)
                    ..=(false, failure_cutoff, u32::MAX, MAX_CHECKSUM256),
            )
            .map(|&(_, _, _, id)| id)
            .collect();
        for id in expired_failures {
            self.remove_entry(&id);
        }

        let success_cutoff = now_us.saturating_sub(success_duration_us);
        let expired_successes: Vec<Checksum256> = self
            .by_status_expiry
            .range(
                (true, i64::MIN, 0, Checksum256::ZERO)
                    ..=(true, success_cutoff, u32::MAX, MAX_CHECKSUM256),
            )
            .map(|&(_, _, _, id)| id)
            .collect();
        let removed_in_block = !expired_successes.is_empty();
        for id in expired_successes {
            self.remove_entry(&id);
        }
        removed_in_block
    }

    /// Enforces `max_storage_bytes` before inserting a new entry: when inserting would exceed
    /// `max_storage_bytes` (or `used_bytes >= max_storage_bytes`), evicts down to 90% of
    /// `max_storage_bytes` (capped at `max_storage_bytes - ESTIMATED_ENTRY_BYTES`) by removing
    /// oldest `block_num` groups (and non-in-block entries with `received_us <= block_timestamp_us`),
    /// falling back to oldest non-in-block entries when no in-block entries remain.
    fn ensure_storage(&mut self, max_storage_bytes: u64) {
        if self.used_bytes.saturating_add(ESTIMATED_ENTRY_BYTES) <= max_storage_bytes {
            return;
        }
        let ninety_pct = ((u128::from(max_storage_bytes) * 9) / 10) as u64;
        let target_bytes = ninety_pct.min(max_storage_bytes.saturating_sub(ESTIMATED_ENTRY_BYTES));
        let mut removed_in_block = false;

        while self.used_bytes > target_bytes && !self.entries.is_empty() {
            if let Some(&(oldest_bn, _)) = self.by_in_block_num.first() {
                let group_ids: Vec<Checksum256> = self
                    .by_in_block_num
                    .range((oldest_bn, Checksum256::ZERO)..=(oldest_bn, MAX_CHECKSUM256))
                    .map(|&(_, id)| id)
                    .collect();
                let mut max_block_ts_us = i64::MIN;
                let mut saw_ts = false;
                for id in group_ids {
                    if let Some(removed) = self.remove_entry(&id)
                        && (!saw_ts || removed.block_timestamp_us > max_block_ts_us)
                    {
                        max_block_ts_us = removed.block_timestamp_us;
                        saw_ts = true;
                    }
                }
                if saw_ts {
                    let old_non_block_ids: Vec<Checksum256> = self
                        .by_status_expiry
                        .range(
                            (false, i64::MIN, 0, Checksum256::ZERO)
                                ..=(false, max_block_ts_us, u32::MAX, MAX_CHECKSUM256),
                        )
                        .map(|&(_, _, _, id)| id)
                        .collect();
                    for id in old_non_block_ids {
                        self.remove_entry(&id);
                    }
                }
                removed_in_block = true;
            } else if let Some(&(_, _, _, oldest_id)) = self.by_status_expiry.first() {
                self.remove_entry(&oldest_id);
            } else {
                break;
            }
        }

        if removed_in_block {
            self.determine_earliest_tracked_block_id();
        }
    }

    /// Updates `earliest_tracked_block_id` to the `block_id` of the oldest in-block entry
    /// (`min received_us`, tie-broken by `min block_num`, matching Spring's `by_status_expiry`
    /// `lower_bound((true, min))`).
    ///
    /// When no in-block entries remain (all expired, evicted, or rolled back), resets
    /// `earliest_tracked_block_id` to [`Checksum256::ZERO`] so the endpoint never reports an
    /// evicted or forked-out block ID as still tracked.
    fn determine_earliest_tracked_block_id(&mut self) {
        let earliest = self
            .by_status_expiry
            .range((true, i64::MIN, 0, Checksum256::ZERO)..)
            .next()
            .and_then(|&(_, _, _, id)| self.entries.get(&id))
            .map_or(Checksum256::ZERO, |entry| entry.block_id);
        self.earliest_tracked_block_id = earliest;
    }

    /// Inserts a new entry or updates an existing entry's block placement (`block_id`,
    /// `block_timestamp_us`, `forked_out = false`), keeping original `received_us`.
    /// Returns `true` if an existing entry was modified.
    fn upsert_entry(
        &mut self,
        trx_id: Checksum256,
        trx_expiry_us: i64,
        now_us: i64,
        block_id: Checksum256,
        block_timestamp_us: i64,
        max_storage_bytes: u64,
    ) -> bool {
        if let Some(old) = self.entries.get(&trx_id).copied() {
            self.remove_entry_indexes(&old);
            let updated = FinalityStatusEntry {
                trx_id,
                trx_expiry_us: if old.trx_expiry_us != 0 {
                    old.trx_expiry_us
                } else {
                    trx_expiry_us
                },
                received_us: old.received_us,
                block_id,
                block_timestamp_us,
                forked_out: false,
            };
            self.insert_entry_indexes(&updated);
            self.entries.insert(trx_id, updated);
            return true;
        }
        self.ensure_storage(max_storage_bytes);
        if max_storage_bytes < ESTIMATED_ENTRY_BYTES {
            return false;
        }
        let entry = FinalityStatusEntry {
            trx_id,
            trx_expiry_us,
            received_us: now_us,
            block_id,
            block_timestamp_us,
            forked_out: false,
        };
        self.insert_entry_indexes(&entry);
        self.entries.insert(trx_id, entry);
        self.used_bytes = self.used_bytes.saturating_add(ESTIMATED_ENTRY_BYTES);
        false
    }

    /// Promotes a previously tracked speculative transaction onto `(block_id, block_timestamp_us)`.
    /// Safely ignores IDs that were evicted prior to block acceptance.
    fn promote_speculative_to_block(
        &mut self,
        trx_id: Checksum256,
        block_id: Checksum256,
        block_timestamp_us: i64,
    ) -> bool {
        let Some(old) = self.entries.get(&trx_id).copied() else {
            return false;
        };
        self.remove_entry_indexes(&old);
        let updated = FinalityStatusEntry {
            block_id,
            block_timestamp_us,
            forked_out: false,
            ..old
        };
        self.insert_entry_indexes(&updated);
        self.entries.insert(trx_id, updated);
        true
    }

    fn derive_status(&self, trx_id: Checksum256, now_us: i64) -> TransactionStatusResponse {
        let head_number = BlockHeader::num_from_id(&self.head_id);
        let irreversible_number = BlockHeader::num_from_id(&self.irr_block_id);
        let earliest_tracked_block_number =
            BlockHeader::num_from_id(&self.earliest_tracked_block_id);

        let (status, block_number, block_id, block_timestamp, expiration) =
            match self.entries.get(&trx_id) {
                None => (FinalityStatus::Unknown, None, None, None, None),
                Some(entry) => {
                    let status = if !entry.is_in_block() {
                        if now_us >= entry.trx_expiry_us {
                            FinalityStatus::Failed
                        } else if entry.forked_out {
                            FinalityStatus::ForkedOut
                        } else {
                            FinalityStatus::LocallyApplied
                        }
                    } else if entry.block_num() > irreversible_number {
                        FinalityStatus::InBlock
                    } else {
                        FinalityStatus::Irreversible
                    };
                    // Exact Spring `chain_plugin.cpp:1326` wire detail:
                    // `trx_block_valid = trx_st && trx_st.block_id != ZERO`.
                    // A `FORKED_OUT` (or expired-after-forked-out `FAILED`) entry retains its
                    // prior non-zero `block_id` and emits `block_*`; a `LOCALLY_APPLIED` (or
                    // expired-while-speculative `FAILED`) entry omits `block_*` while emitting
                    // `expiration`.
                    let (bn, bid, bts) = if entry.block_id != Checksum256::ZERO {
                        (
                            Some(entry.block_num()),
                            Some(entry.block_id.to_string()),
                            Some(format_time_point_us(entry.block_timestamp_us)),
                        )
                    } else {
                        (None, None, None)
                    };
                    (
                        status,
                        bn,
                        bid,
                        bts,
                        Some(format_time_point_us(entry.trx_expiry_us)),
                    )
                }
            };

        TransactionStatusResponse {
            state: status.as_str().to_owned(),
            block_number,
            block_id,
            block_timestamp,
            expiration,
            head_number,
            head_id: self.head_id.to_string(),
            head_timestamp: format_time_point_us(self.head_timestamp_us),
            irreversible_number,
            irreversible_id: self.irr_block_id.to_string(),
            irreversible_timestamp: format_time_point_us(self.irr_block_timestamp_us),
            earliest_tracked_block_id: self.earliest_tracked_block_id.to_string(),
            earliest_tracked_block_number,
        }
    }

    #[cfg(test)]
    fn assert_index_invariants(&self) {
        assert_eq!(
            self.entries.len(),
            self.by_status_expiry.len(),
            "entries and by_status_expiry count mismatch"
        );
        assert_eq!(
            self.used_bytes,
            (self.entries.len() as u64) * ESTIMATED_ENTRY_BYTES,
            "used_bytes accounting mismatch"
        );
        let in_block_count = self.entries.values().filter(|e| e.is_in_block()).count();
        assert_eq!(
            in_block_count,
            self.by_in_block_num.len(),
            "by_in_block_num count mismatch"
        );
        for entry in self.entries.values() {
            assert!(
                self.by_status_expiry.contains(&entry.status_expiry_key()),
                "missing by_status_expiry key for {}",
                entry.trx_id
            );
            assert_eq!(
                self.by_in_block_num
                    .contains(&(entry.block_num(), entry.trx_id)),
                entry.is_in_block(),
                "by_in_block_num membership mismatch for {}",
                entry.trx_id
            );
        }
    }
}

/// Thread-safe Spring-compatible transaction finality status tracker shared between the chain
/// writer (mutating hooks) and the off-writer HTTP API pool (`get_transaction_status`).
pub struct TrxFinalityStatusTracker {
    config: TrxFinalityStatusConfig,
    success_duration_us: i64,
    failure_duration_us: i64,
    clock: StatusClock,
    inner: RwLock<TrackerState>,
}

impl fmt::Debug for TrxFinalityStatusTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.read_state();
        f.debug_struct("TrxFinalityStatusTracker")
            .field("config", &self.config)
            .field("tracked_entries", &state.entries.len())
            .field("used_bytes", &state.used_bytes)
            .field("head_id", &state.head_id)
            .field("irr_block_id", &state.irr_block_id)
            .field(
                "earliest_tracked_block_id",
                &state.earliest_tracked_block_id,
            )
            .finish()
    }
}

impl TrxFinalityStatusTracker {
    /// Creates a new [`TrxFinalityStatusTracker`] using the system UTC wall clock.
    #[must_use]
    pub fn new(config: TrxFinalityStatusConfig) -> Self {
        Self::with_clock(config, Arc::new(current_unix_us))
    }

    /// Creates a new [`TrxFinalityStatusTracker`] using an explicit injectable wall clock.
    #[must_use]
    pub fn with_clock(config: TrxFinalityStatusConfig, clock: StatusClock) -> Self {
        Self {
            success_duration_us: config.success_duration_us(),
            failure_duration_us: config.failure_duration_us(),
            config,
            clock,
            inner: RwLock::new(TrackerState::default()),
        }
    }

    /// Convenience constructor with an explicit byte storage ceiling and injectable wall clock
    /// (ideal for deterministic storage-eviction unit tests).
    #[must_use]
    pub fn with_max_storage_bytes(
        max_storage_bytes: u64,
        success_duration: Duration,
        failure_duration: Duration,
        clock: StatusClock,
    ) -> Self {
        Self::with_clock(
            TrxFinalityStatusConfig {
                max_storage_bytes,
                success_duration,
                failure_duration,
            },
            clock,
        )
    }

    #[inline]
    fn read_state(&self) -> RwLockReadGuard<'_, TrackerState> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[inline]
    fn write_state(&self) -> RwLockWriteGuard<'_, TrackerState> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the active [`TrxFinalityStatusConfig`].
    #[must_use]
    pub const fn config(&self) -> TrxFinalityStatusConfig {
        self.config
    }

    /// Returns the number of currently tracked transactions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read_state().entries.len()
    }

    /// Returns `true` when no transactions are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read_state().entries.is_empty()
    }

    /// Returns the current estimated storage usage in bytes.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.read_state().used_bytes
    }

    /// Returns the configured maximum storage budget in bytes.
    #[must_use]
    pub const fn max_storage_bytes(&self) -> u64 {
        self.config.max_storage_bytes
    }

    /// Returns the current `earliest_tracked_block_id`.
    #[must_use]
    pub fn earliest_tracked_block_id(&self) -> Checksum256 {
        self.read_state().earliest_tracked_block_id
    }

    /// Seeds initial head and irreversible block metadata at startup (or across consensus handoff)
    /// without clearing existing tracked entries, so `head_*` and `irreversible_*` are never
    /// zeroed before the first new block arrives.
    pub fn seed_chain_state(
        &self,
        head_id: Checksum256,
        head_timestamp_us: i64,
        irr_id: Checksum256,
        irr_timestamp_us: i64,
    ) {
        let mut state = self.write_state();
        state.head_id = head_id;
        state.head_timestamp_us = head_timestamp_us;
        state.irr_block_id = irr_id;
        state.irr_block_timestamp_us = irr_timestamp_us;
        state.last_proc_block_num = BlockHeader::num_from_id(&head_id);
    }

    /// Called at the start of a block (`block_start`), clearing the pending speculative deque so
    /// transactions from an earlier aborted or unincluded speculative session are never promoted
    /// into a different block.
    pub fn on_block_start(&self, _block_num: u32) {
        let mut state = self.write_state();
        state.speculative_trxs.clear();
    }

    /// Records a speculatively applied (`block == None`) or in-block (`block == Some((id, ts_us))`)
    /// transaction, matching Spring `trx_finality_status_processing::signal_applied_transaction`.
    pub fn on_applied_transaction(
        &self,
        trx_id: Checksum256,
        trx_expiry_us: i64,
        block: Option<(Checksum256, i64)>,
        executed: bool,
        scheduled: bool,
        is_onblock: bool,
    ) {
        let now_us = (self.clock)();
        let block = block.filter(|(id, _)| *id != Checksum256::ZERO);
        let mut state = self.write_state();
        if let Some((block_id, block_timestamp_us)) = block {
            let block_changed = block_id != state.head_id;
            if block_changed {
                state.head_id = block_id;
                state.head_timestamp_us = block_timestamp_us;
                let head_num = BlockHeader::num_from_id(&block_id);
                if head_num <= state.last_proc_block_num {
                    state.handle_rollback(head_num);
                }
                state.last_proc_block_num = head_num;
                if state.status_expiry_of_trxs(
                    now_us,
                    self.success_duration_us,
                    self.failure_duration_us,
                ) {
                    state.determine_earliest_tracked_block_id();
                }
            }
        }
        if !executed || scheduled || is_onblock {
            return;
        }
        let (entry_block_id, entry_block_ts_us) = match block {
            Some((bid, bts)) => (bid, bts),
            None => {
                state.speculative_trxs.push_back(trx_id);
                (Checksum256::ZERO, 0)
            }
        };
        let modified = state.upsert_entry(
            trx_id,
            trx_expiry_us,
            now_us,
            entry_block_id,
            entry_block_ts_us,
            self.config.max_storage_bytes,
        );
        if modified || state.earliest_tracked_block_id == Checksum256::ZERO {
            state.determine_earliest_tracked_block_id();
        }
    }

    /// Processes an accepted canonical block (`accepted_block`), advancing head metadata for empty
    /// or speculatively-assembled blocks, handling rollbacks, running expiry sweeps, and promoting
    /// any pending `speculative_trxs`.
    pub fn on_accepted_block(&self, block_id: Checksum256, block_timestamp_us: i64) {
        let now_us = (self.clock)();
        let mut state = self.write_state();
        if block_id == state.head_id {
            return;
        }
        state.head_id = block_id;
        state.head_timestamp_us = block_timestamp_us;
        let head_num = BlockHeader::num_from_id(&block_id);
        if head_num <= state.last_proc_block_num {
            state.handle_rollback(head_num);
        }
        if state.status_expiry_of_trxs(now_us, self.success_duration_us, self.failure_duration_us) {
            state.determine_earliest_tracked_block_id();
        }
        let mut promoted_any = false;
        while let Some(trx_id) = state.speculative_trxs.pop_front() {
            if state.promote_speculative_to_block(trx_id, block_id, block_timestamp_us) {
                promoted_any = true;
            }
        }
        if promoted_any || state.earliest_tracked_block_id == Checksum256::ZERO {
            state.determine_earliest_tracked_block_id();
        }
        state.last_proc_block_num = head_num;
    }

    /// Records last irreversible block advancement (`irreversible_block`).
    pub fn on_irreversible_block(&self, irr_id: Checksum256, irr_timestamp_us: i64) {
        let mut state = self.write_state();
        if BlockHeader::num_from_id(&irr_id) >= BlockHeader::num_from_id(&state.irr_block_id) {
            state.irr_block_id = irr_id;
            state.irr_block_timestamp_us = irr_timestamp_us;
        }
    }

    /// Explicit fork-switch rollback helper marking all currently in-block entries with
    /// `block_num >= rollback_from_block_num` as `forked_out = true` and updating indexes cleanly.
    pub fn on_rollback_to(&self, rollback_from_block_num: u32) {
        let mut state = self.write_state();
        state.handle_rollback(rollback_from_block_num);
        state.last_proc_block_num = state
            .last_proc_block_num
            .min(rollback_from_block_num.saturating_sub(1));
    }

    /// Derives the complete Spring [`TransactionStatusResponse`] for `trx_id` under a shared
    /// read lock (never blocking the chain writer queue).
    #[must_use]
    pub fn get_transaction_status(&self, trx_id: Checksum256) -> TransactionStatusResponse {
        let now_us = (self.clock)();
        let state = self.read_state();
        state.derive_status(trx_id, now_us)
    }

    /// Convenience helper returning just the derived [`FinalityStatus`] for `trx_id`.
    #[must_use]
    pub fn get_trx_state(&self, trx_id: Checksum256) -> FinalityStatus {
        match self.get_transaction_status(trx_id).state.as_str() {
            "LOCALLY_APPLIED" => FinalityStatus::LocallyApplied,
            "IN_BLOCK" => FinalityStatus::InBlock,
            "IRREVERSIBLE" => FinalityStatus::Irreversible,
            "FORKED_OUT" => FinalityStatus::ForkedOut,
            "FAILED" => FinalityStatus::Failed,
            _ => FinalityStatus::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn make_clock(initial_us: i64) -> (Arc<AtomicI64>, StatusClock) {
        let atom = Arc::new(AtomicI64::new(initial_us));
        let reader = Arc::clone(&atom);
        let clock: StatusClock = Arc::new(move || reader.load(Ordering::SeqCst));
        (atom, clock)
    }

    fn make_block_id(block_num: u32, salt: u8) -> Checksum256 {
        let mut bytes = [salt; 32];
        bytes[..4].copy_from_slice(&block_num.to_be_bytes());
        Checksum256(bytes)
    }

    fn make_trx_id(n: u32) -> Checksum256 {
        let mut bytes = [0xA5; 32];
        bytes[28..32].copy_from_slice(&n.to_be_bytes());
        Checksum256(bytes)
    }

    #[test]
    fn config_resolve_validates_defaults_and_overflows() {
        let def = TrxFinalityStatusConfig::default();
        assert!(!def.is_enabled());
        assert_eq!(def.max_storage_bytes, 0);
        assert_eq!(def.success_duration, Duration::from_secs(180));
        assert_eq!(def.failure_duration, Duration::from_secs(180));
        def.validate_runtime().unwrap();

        let enabled = TrxFinalityStatusConfig::resolve(2, 120, 60).unwrap();
        assert!(enabled.is_enabled());
        assert_eq!(enabled.max_storage_bytes, 2 * BYTES_PER_GIB);
        assert_eq!(enabled.success_duration_us(), 120_000_000);
        assert_eq!(enabled.failure_duration_us(), 60_000_000);
        enabled.validate_runtime().unwrap();

        // Zero durations are permitted.
        let zero_dur = TrxFinalityStatusConfig::resolve(1, 0, 0).unwrap();
        assert_eq!(zero_dur.success_duration_us(), 0);
        assert_eq!(zero_dur.failure_duration_us(), 0);

        // Byte multiplication overflow rejected cleanly.
        let gb_err = TrxFinalityStatusConfig::resolve(u64::MAX, 180, 180).unwrap_err();
        assert!(
            gb_err.contains("transaction_finality_status_max_storage_size_gb"),
            "{gb_err}"
        );

        // Success duration microsecond overflow rejected cleanly.
        let suc_err = TrxFinalityStatusConfig::resolve(1, u64::MAX, 180).unwrap_err();
        assert!(
            suc_err.contains("transaction_finality_status_success_duration_sec"),
            "{suc_err}"
        );

        // Failure duration microsecond overflow rejected cleanly.
        let fail_err = TrxFinalityStatusConfig::resolve(1, 180, u64::MAX).unwrap_err();
        assert!(
            fail_err.contains("transaction_finality_status_failure_duration_sec"),
            "{fail_err}"
        );

        // Runtime validation catches direct overflowed Duration construction.
        let bad_rt = TrxFinalityStatusConfig {
            max_storage_bytes: BYTES_PER_GIB,
            success_duration: Duration::MAX,
            failure_duration: Duration::from_secs(180),
        };
        assert!(bad_rt.validate_runtime().is_err());
    }

    #[test]
    fn startup_seed_populates_head_and_irreversible_for_unknown() {
        let t0 = 1_700_000_000_000_000i64;
        let (_clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 16,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );
        let head_id = make_block_id(100, 0x11);
        let irr_id = make_block_id(90, 0x22);
        tracker.seed_chain_state(head_id, t0, irr_id, t0 - 5_000_000);

        let resp = tracker.get_transaction_status(make_trx_id(1));
        assert_eq!(resp.state, "UNKNOWN");
        assert_eq!(resp.block_number, None);
        assert_eq!(resp.block_id, None);
        assert_eq!(resp.block_timestamp, None);
        assert_eq!(resp.expiration, None);
        assert_eq!(resp.head_number, 100);
        assert_eq!(resp.head_id, head_id.to_string());
        assert_eq!(resp.head_timestamp, format_time_point_us(t0));
        assert_eq!(resp.irreversible_number, 90);
        assert_eq!(resp.irreversible_id, irr_id.to_string());
        assert_eq!(
            resp.irreversible_timestamp,
            format_time_point_us(t0 - 5_000_000)
        );
        assert_eq!(
            resp.earliest_tracked_block_id,
            Checksum256::ZERO.to_string()
        );
        assert_eq!(resp.earliest_tracked_block_number, 0);

        // Serialized JSON omits all 4 optional fields for UNKNOWN.
        let val = serde_json::to_value(&resp).unwrap();
        let obj = val.as_object().unwrap();
        assert!(!obj.contains_key("block_number"));
        assert!(!obj.contains_key("block_id"));
        assert!(!obj.contains_key("block_timestamp"));
        assert!(!obj.contains_key("expiration"));
    }

    #[test]
    fn full_lifecycle_locally_applied_in_block_irreversible_and_failed_wire_fields() {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 32,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );
        let b9 = make_block_id(9, 0x09);
        let b8 = make_block_id(8, 0x08);
        tracker.seed_chain_state(b9, t0, b8, t0 - 500_000);

        // 1. Speculative tx1 -> LOCALLY_APPLIED (omits block_*, includes expiration).
        let tx1 = make_trx_id(1);
        let exp1 = t0 + 30_000_000;
        tracker.on_applied_transaction(tx1, exp1, None, true, false, false);
        tracker.read_state().assert_index_invariants();

        let st1 = tracker.get_transaction_status(tx1);
        assert_eq!(st1.state, "LOCALLY_APPLIED");
        assert_eq!(st1.block_number, None);
        assert_eq!(st1.block_id, None);
        assert_eq!(st1.block_timestamp, None);
        assert_eq!(st1.expiration, Some(format_time_point_us(exp1)));
        let j1 = serde_json::to_value(&st1).unwrap();
        assert!(!j1.as_object().unwrap().contains_key("block_number"));
        assert!(!j1.as_object().unwrap().contains_key("block_id"));
        assert!(!j1.as_object().unwrap().contains_key("block_timestamp"));
        assert!(j1.as_object().unwrap().contains_key("expiration"));

        // 2. Empty block #10 arrives after on_block_start -> tx1 is NOT falsely promoted!
        let b10 = make_block_id(10, 0x10);
        tracker.on_block_start(10);
        tracker.on_accepted_block(b10, t0 + 500_000);
        tracker.read_state().assert_index_invariants();
        assert_eq!(tracker.get_trx_state(tx1), FinalityStatus::LocallyApplied);
        assert_eq!(tracker.get_transaction_status(tx1).head_number, 10);

        // 3. Block #11 includes tx1 -> IN_BLOCK with block_* and expiration.
        let b11 = make_block_id(11, 0x11);
        let ts11 = t0 + 1_000_000;
        tracker.on_block_start(11);
        tracker.on_applied_transaction(tx1, exp1, Some((b11, ts11)), true, false, false);
        tracker.on_accepted_block(b11, ts11);
        tracker.read_state().assert_index_invariants();

        let st1_in = tracker.get_transaction_status(tx1);
        assert_eq!(st1_in.state, "IN_BLOCK");
        assert_eq!(st1_in.block_number, Some(11));
        assert_eq!(st1_in.block_id, Some(b11.to_string()));
        assert_eq!(st1_in.block_timestamp, Some(format_time_point_us(ts11)));
        assert_eq!(st1_in.expiration, Some(format_time_point_us(exp1)));
        assert_eq!(st1_in.earliest_tracked_block_id, b11.to_string());
        assert_eq!(st1_in.earliest_tracked_block_number, 11);

        // 4. Advance LIB to #11 -> IRREVERSIBLE!
        tracker.on_irreversible_block(b11, ts11);
        let st1_irr = tracker.get_transaction_status(tx1);
        assert_eq!(st1_irr.state, "IRREVERSIBLE");
        assert_eq!(st1_irr.irreversible_number, 11);
        assert_eq!(st1_irr.irreversible_id, b11.to_string());

        // 5. Speculative tx2 expires without block inclusion -> FAILED with block_* OMITTED and
        //    expiration INCLUDED.
        let tx2 = make_trx_id(2);
        let exp2 = t0 + 5_000_000;
        tracker.on_applied_transaction(tx2, exp2, None, true, false, false);
        clock_atom.store(exp2, Ordering::SeqCst);
        let st2_fail = tracker.get_transaction_status(tx2);
        assert_eq!(st2_fail.state, "FAILED");
        assert_eq!(st2_fail.block_number, None);
        assert_eq!(st2_fail.block_id, None);
        assert_eq!(st2_fail.block_timestamp, None);
        assert_eq!(st2_fail.expiration, Some(format_time_point_us(exp2)));
    }

    #[test]
    fn speculative_promotion_via_accepted_block_and_eviction_safety() {
        let t0 = 1_700_000_000_000_000i64;
        let (_clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 2,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );
        let tx1 = make_trx_id(1);
        let tx2 = make_trx_id(2);
        let tx3 = make_trx_id(3);

        // Start block #1, apply tx1 and tx2 speculatively, then push tx3 which evicts tx1.
        tracker.on_block_start(1);
        tracker.on_applied_transaction(tx1, t0 + 60_000_000, None, true, false, false);
        tracker.on_applied_transaction(tx2, t0 + 60_000_000, None, true, false, false);
        tracker.on_applied_transaction(tx3, t0 + 60_000_000, None, true, false, false);
        tracker.read_state().assert_index_invariants();

        // Accepting block #1 must promote surviving speculative txs and skip evicted tx1 without
        // panicking.
        let b1 = make_block_id(1, 0x01);
        tracker.on_accepted_block(b1, t0 + 500_000);
        tracker.read_state().assert_index_invariants();

        assert_eq!(tracker.get_trx_state(tx1), FinalityStatus::Unknown);
        assert_eq!(tracker.get_trx_state(tx3), FinalityStatus::InBlock);
        assert_eq!(tracker.earliest_tracked_block_id(), b1);
    }

    #[test]
    fn fork_rollback_preserves_block_fields_for_forked_out_and_subsequent_failed() {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 32,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );
        let b10 = make_block_id(10, 0x10);
        tracker.seed_chain_state(b10, t0, b10, t0);

        // Canonical blocks #11 (tx_a) and #12 (tx_b).
        let b11_old = make_block_id(11, 0xA1);
        let b12_old = make_block_id(12, 0xA2);
        let ts11 = t0 + 500_000;
        let ts12 = t0 + 1_000_000;
        let tx_a = make_trx_id(10);
        let tx_b = make_trx_id(11);
        let exp_a = t0 + 20_000_000;
        let exp_b = t0 + 20_000_000;

        tracker.on_block_start(11);
        tracker.on_applied_transaction(tx_a, exp_a, Some((b11_old, ts11)), true, false, false);
        tracker.on_accepted_block(b11_old, ts11);

        tracker.on_block_start(12);
        tracker.on_applied_transaction(tx_b, exp_b, Some((b12_old, ts12)), true, false, false);
        tracker.on_accepted_block(b12_old, ts12);
        tracker.read_state().assert_index_invariants();
        assert_eq!(tracker.earliest_tracked_block_id(), b11_old);

        // Fork switch: new empty block #11' triggers handle_rollback() via head_num (11) <= 12.
        let b11_new = make_block_id(11, 0xB1);
        let ts11_new = t0 + 1_500_000;
        tracker.on_block_start(11);
        tracker.on_accepted_block(b11_new, ts11_new);
        tracker.read_state().assert_index_invariants();

        // Both tx_a and tx_b are FORKED_OUT and STILL carry their original block_* fields!
        let st_a = tracker.get_transaction_status(tx_a);
        assert_eq!(st_a.state, "FORKED_OUT");
        assert_eq!(st_a.block_number, Some(11));
        assert_eq!(st_a.block_id, Some(b11_old.to_string()));
        assert_eq!(st_a.block_timestamp, Some(format_time_point_us(ts11)));
        assert_eq!(st_a.expiration, Some(format_time_point_us(exp_a)));

        let st_b = tracker.get_transaction_status(tx_b);
        assert_eq!(st_b.state, "FORKED_OUT");
        assert_eq!(st_b.block_number, Some(12));
        assert_eq!(st_b.block_id, Some(b12_old.to_string()));
        assert_eq!(st_b.block_timestamp, Some(format_time_point_us(ts12)));

        // No in-block entries remain -> earliest_tracked_block_id cleanly resets to ZERO.
        assert_eq!(tracker.earliest_tracked_block_id(), Checksum256::ZERO);

        // Re-include tx_b in new block #12' -> transitions back to IN_BLOCK with new block ID.
        let b12_new = make_block_id(12, 0xB2);
        let ts12_new = t0 + 2_000_000;
        tracker.on_block_start(12);
        tracker.on_applied_transaction(tx_b, exp_b, Some((b12_new, ts12_new)), true, false, false);
        tracker.on_accepted_block(b12_new, ts12_new);
        tracker.read_state().assert_index_invariants();

        let st_b_new = tracker.get_transaction_status(tx_b);
        assert_eq!(st_b_new.state, "IN_BLOCK");
        assert_eq!(st_b_new.block_number, Some(12));
        assert_eq!(st_b_new.block_id, Some(b12_new.to_string()));
        assert_eq!(st_b_new.earliest_tracked_block_id, b12_new.to_string());

        // Advance clock past tx_a expiration -> FAILED, STILL preserving old block_* fields
        // (Spring `chain_plugin.cpp:1326`).
        clock_atom.store(exp_a + 1_000_000, Ordering::SeqCst);
        let st_a_fail = tracker.get_transaction_status(tx_a);
        assert_eq!(st_a_fail.state, "FAILED");
        assert_eq!(st_a_fail.block_number, Some(11));
        assert_eq!(st_a_fail.block_id, Some(b11_old.to_string()));
        assert_eq!(st_a_fail.block_timestamp, Some(format_time_point_us(ts11)));
        assert_eq!(st_a_fail.expiration, Some(format_time_point_us(exp_a)));
    }

    #[test]
    fn non_executed_scheduled_and_onblock_are_filtered_out() {
        let t0 = 1_700_000_000_000_000i64;
        let (_clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 16,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );
        let b1 = make_block_id(1, 0x01);
        let tx_fail = make_trx_id(1);
        let tx_sched = make_trx_id(2);
        let tx_onblock = make_trx_id(3);

        tracker.on_applied_transaction(
            tx_fail,
            t0 + 60_000_000,
            Some((b1, t0)),
            false,
            false,
            false,
        );
        tracker.on_applied_transaction(
            tx_sched,
            t0 + 60_000_000,
            Some((b1, t0)),
            true,
            true,
            false,
        );
        tracker.on_applied_transaction(
            tx_onblock,
            t0 + 60_000_000,
            Some((b1, t0)),
            true,
            false,
            true,
        );
        tracker.read_state().assert_index_invariants();

        assert!(tracker.is_empty());
        assert_eq!(tracker.get_trx_state(tx_fail), FinalityStatus::Unknown);
        assert_eq!(tracker.get_trx_state(tx_sched), FinalityStatus::Unknown);
        assert_eq!(tracker.get_trx_state(tx_onblock), FinalityStatus::Unknown);
        // Head metadata still advanced from the in-block notifications.
        assert_eq!(tracker.get_transaction_status(tx_fail).head_number, 1);
    }

    #[test]
    fn expiry_sweeps_respect_separate_success_and_failure_durations() {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 32,
            Duration::from_secs(60),
            Duration::from_secs(20),
            clock,
        );
        let b1 = make_block_id(1, 0x01);
        let b2 = make_block_id(2, 0x02);
        let tx_ok1 = make_trx_id(1);
        let tx_spec = make_trx_id(2);
        let tx_ok2 = make_trx_id(3);

        // At t0: insert in-block tx_ok1 (b1) and speculative tx_spec.
        tracker.on_applied_transaction(
            tx_ok1,
            t0 + 100_000_000,
            Some((b1, t0)),
            true,
            false,
            false,
        );
        tracker.on_applied_transaction(tx_spec, t0 + 100_000_000, None, true, false, false);
        assert_eq!(tracker.earliest_tracked_block_id(), b1);

        // At t0 + 25s (> 20s failure_duration, < 60s success_duration): new block #2 sweeps
        // tx_spec while retaining tx_ok1.
        let t25 = t0 + 25_000_000;
        clock_atom.store(t25, Ordering::SeqCst);
        tracker.on_block_start(2);
        tracker.on_applied_transaction(
            tx_ok2,
            t25 + 100_000_000,
            Some((b2, t25)),
            true,
            false,
            false,
        );
        tracker.on_accepted_block(b2, t25);
        tracker.read_state().assert_index_invariants();

        assert_eq!(tracker.get_trx_state(tx_spec), FinalityStatus::Unknown);
        assert_eq!(tracker.get_trx_state(tx_ok1), FinalityStatus::InBlock);
        assert_eq!(tracker.get_trx_state(tx_ok2), FinalityStatus::InBlock);
        assert_eq!(tracker.earliest_tracked_block_id(), b1);

        // At t0 + 65s (> 60s from tx_ok1, < 60s from tx_ok2): empty block #3 sweeps tx_ok1 and
        // advances earliest_tracked_block_id to b2.
        let t65 = t0 + 65_000_000;
        clock_atom.store(t65, Ordering::SeqCst);
        let b3 = make_block_id(3, 0x03);
        tracker.on_block_start(3);
        tracker.on_accepted_block(b3, t65);
        tracker.read_state().assert_index_invariants();

        assert_eq!(tracker.get_trx_state(tx_ok1), FinalityStatus::Unknown);
        assert_eq!(tracker.get_trx_state(tx_ok2), FinalityStatus::InBlock);
        assert_eq!(tracker.earliest_tracked_block_id(), b2);

        // At t0 + 100s (> 60s from tx_ok2): empty block #4 sweeps tx_ok2 -> resets earliest to ZERO.
        let t100 = t0 + 100_000_000;
        clock_atom.store(t100, Ordering::SeqCst);
        let b4 = make_block_id(4, 0x04);
        tracker.on_block_start(4);
        tracker.on_accepted_block(b4, t100);
        tracker.read_state().assert_index_invariants();

        assert!(tracker.is_empty());
        assert_eq!(tracker.earliest_tracked_block_id(), Checksum256::ZERO);
    }

    #[test]
    fn ensure_storage_evicts_oldest_block_groups_and_old_non_block_entries_to_90_pct() {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        // Budget for 10 entries (2560 bytes); 90% target = 2304 bytes (9 entries).
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 10,
            Duration::from_secs(600),
            Duration::from_secs(600),
            clock,
        );

        let b1 = make_block_id(1, 0x01);
        let b2 = make_block_id(2, 0x02);
        let b3 = make_block_id(3, 0x03);
        let ts1 = t0 + 1_000_000;
        let ts2 = t0 + 2_000_000;
        let ts3 = t0 + 3_000_000;

        // Speculative entry received BEFORE b1 timestamp (should be swept alongside b1).
        clock_atom.store(t0 + 500_000, Ordering::SeqCst);
        let tx_spec_old = make_trx_id(100);
        tracker.on_applied_transaction(tx_spec_old, t0 + 60_000_000, None, true, false, false);

        // Block #1: 3 entries.
        clock_atom.store(ts1, Ordering::SeqCst);
        tracker.on_block_start(1);
        for i in 1..=3 {
            tracker.on_applied_transaction(
                make_trx_id(i),
                t0 + 60_000_000,
                Some((b1, ts1)),
                true,
                false,
                false,
            );
        }
        tracker.on_accepted_block(b1, ts1);

        // Speculative entry received AFTER b1 timestamp (must survive b1 eviction!).
        clock_atom.store(t0 + 1_500_000, Ordering::SeqCst);
        let tx_spec_new = make_trx_id(101);
        tracker.on_applied_transaction(tx_spec_new, t0 + 60_000_000, None, true, false, false);

        // Block #2: 5 entries -> total now 1 + 3 + 1 + 5 = 10 entries (at cap).
        clock_atom.store(ts2, Ordering::SeqCst);
        tracker.on_block_start(2);
        for i in 4..=8 {
            tracker.on_applied_transaction(
                make_trx_id(i),
                t0 + 60_000_000,
                Some((b2, ts2)),
                true,
                false,
                false,
            );
        }
        tracker.on_accepted_block(b2, ts2);
        assert_eq!(tracker.len(), 10);
        assert_eq!(tracker.used_bytes(), ESTIMATED_ENTRY_BYTES * 10);
        assert_eq!(tracker.earliest_tracked_block_id(), b1);

        // Block #3 adds 11th entry -> triggers ensure_storage(): evicts b1 (3 entries) +
        // tx_spec_old (1 entry, received <= ts1), leaving 6 entries (<= 9) + new entry = 7!
        clock_atom.store(ts3, Ordering::SeqCst);
        tracker.on_block_start(3);
        let tx_new = make_trx_id(9);
        tracker.on_applied_transaction(
            tx_new,
            t0 + 60_000_000,
            Some((b3, ts3)),
            true,
            false,
            false,
        );
        tracker.on_accepted_block(b3, ts3);
        tracker.read_state().assert_index_invariants();

        assert_eq!(tracker.len(), 7);
        assert_eq!(tracker.get_trx_state(tx_spec_old), FinalityStatus::Unknown);
        for i in 1..=3 {
            assert_eq!(
                tracker.get_trx_state(make_trx_id(i)),
                FinalityStatus::Unknown
            );
        }
        assert_eq!(
            tracker.get_trx_state(tx_spec_new),
            FinalityStatus::LocallyApplied
        );
        for i in 4..=9 {
            assert_eq!(
                tracker.get_trx_state(make_trx_id(i)),
                FinalityStatus::InBlock
            );
        }
        assert_eq!(tracker.earliest_tracked_block_id(), b2);
    }

    #[test]
    fn ensure_storage_falls_back_to_oldest_non_in_block_entries_and_handles_tiny_budget() {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 4,
            Duration::from_secs(600),
            Duration::from_secs(600),
            clock,
        );

        // Insert 5 speculative-only entries (no in-block entries at all).
        for i in 1..=5u32 {
            clock_atom.store(t0 + i64::from(i) * 1_000, Ordering::SeqCst);
            tracker.on_applied_transaction(
                make_trx_id(i),
                t0 + 60_000_000,
                None,
                true,
                false,
                false,
            );
        }
        tracker.read_state().assert_index_invariants();
        assert!(tracker.used_bytes() <= ESTIMATED_ENTRY_BYTES * 4);
        assert_eq!(
            tracker.get_trx_state(make_trx_id(1)),
            FinalityStatus::Unknown
        );
        assert_eq!(
            tracker.get_trx_state(make_trx_id(5)),
            FinalityStatus::LocallyApplied
        );

        // Degenerate zero-byte budget never panics and retains 0 entries.
        let (_zero_atom, zero_clock) = make_clock(t0);
        let tiny = TrxFinalityStatusTracker::with_max_storage_bytes(
            0,
            Duration::from_secs(180),
            Duration::from_secs(180),
            zero_clock,
        );
        tiny.on_applied_transaction(
            make_trx_id(1),
            t0 + 60_000_000,
            Some((make_block_id(1, 1), t0)),
            true,
            false,
            false,
        );
        assert!(tiny.is_empty());
    }

    #[test]
    fn earliest_tracked_block_refreshes_when_earlier_received_speculative_tx_lands_in_later_block()
    {
        let t0 = 1_700_000_000_000_000i64;
        let (clock_atom, clock) = make_clock(t0);
        let tracker = TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 16,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        );

        // tx_early received speculatively at t0.
        let tx_early = make_trx_id(1);
        tracker.on_applied_transaction(tx_early, t0 + 60_000_000, None, true, false, false);

        // tx_b10 received directly in block #10 at t0 + 5s -> earliest is b10.
        let b10 = make_block_id(10, 0x10);
        clock_atom.store(t0 + 5_000_000, Ordering::SeqCst);
        tracker.on_block_start(10);
        tracker.on_applied_transaction(
            make_trx_id(2),
            t0 + 60_000_000,
            Some((b10, t0 + 5_000_000)),
            true,
            false,
            false,
        );
        tracker.on_accepted_block(b10, t0 + 5_000_000);
        assert_eq!(tracker.earliest_tracked_block_id(), b10);

        // Now tx_early (received at t0 < t0 + 5s) lands in block #11 -> `modified == true`
        // refreshes earliest_tracked_block_id via `by_status_expiry` `(true, min received)`!
        let b11 = make_block_id(11, 0x11);
        clock_atom.store(t0 + 10_000_000, Ordering::SeqCst);
        tracker.on_block_start(11);
        tracker.on_applied_transaction(
            tx_early,
            t0 + 60_000_000,
            Some((b11, t0 + 10_000_000)),
            true,
            false,
            false,
        );
        tracker.on_accepted_block(b11, t0 + 10_000_000);
        tracker.read_state().assert_index_invariants();
        assert_eq!(tracker.earliest_tracked_block_id(), b11);
    }

    #[test]
    fn concurrent_readers_and_writer_are_race_free() {
        let t0 = 1_700_000_000_000_000i64;
        let (_clock_atom, clock) = make_clock(t0);
        let tracker = Arc::new(TrxFinalityStatusTracker::with_max_storage_bytes(
            ESTIMATED_ENTRY_BYTES * 64,
            Duration::from_secs(180),
            Duration::from_secs(180),
            clock,
        ));
        let mut readers = Vec::new();
        for r in 0..4u32 {
            let t = Arc::clone(&tracker);
            readers.push(std::thread::spawn(move || {
                for i in 0..200u32 {
                    let resp = t.get_transaction_status(make_trx_id((i + r) % 100));
                    assert!(matches!(
                        resp.state.as_str(),
                        "UNKNOWN"
                            | "LOCALLY_APPLIED"
                            | "IN_BLOCK"
                            | "IRREVERSIBLE"
                            | "FORKED_OUT"
                            | "FAILED"
                    ));
                }
            }));
        }
        for b in 1..=50u32 {
            let bid = make_block_id(b, (b & 0xFF) as u8);
            let ts = t0 + i64::from(b) * 500_000;
            tracker.on_block_start(b);
            tracker.on_applied_transaction(
                make_trx_id(b),
                t0 + 60_000_000,
                Some((bid, ts)),
                true,
                false,
                false,
            );
            tracker.on_accepted_block(bid, ts);
            if b > 5 {
                let irr = make_block_id(b - 5, ((b - 5) & 0xFF) as u8);
                tracker.on_irreversible_block(irr, ts - 2_500_000);
            }
        }
        for h in readers {
            h.join().unwrap();
        }
        tracker.read_state().assert_index_invariants();
    }
}
