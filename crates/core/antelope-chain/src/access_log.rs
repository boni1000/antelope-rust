//! Opt-in per-transaction read/write/scan access logging (`--tx-access-log`).
//!
//! Captures every primary KV and secondary-index **contract table** read, write, table scan,
//! and executed contract receiver per transaction without altering consensus execution or
//! adding overhead when disabled.
//!
//! # Scope & Limitations
//!
//! - **Contract table accesses only:** This log intentionally omits native chainbase state
//!   outside contract multi-index tables — including account, permission, code, and ABI rows
//!   mutated by native `eosio` actions, permission reads during authorization checks, RAM
//!   usage updates for non-billed payers, deferred-transaction rows, and block-wide elastic
//!   resource usage. It is suitable for workload and parallelism analysis, **not** a complete
//!   conflict graph for driving parallel execution.
//! - **Secondary-index representation:** Secondary-index reads, writes, and scans (`idx64`,
//!   `idx128`, `idx256`, `idx_double`, `idx_long_double`) are logged under the secondary
//!   index's own `table` name paired with the row's primary key (`pk`), allowing downstream
//!   tools to join secondary-index accesses to primary table rows.

use std::collections::BTreeSet;

use antelope_primitives::{Checksum256, Name, TransactionStatus};
use serde::{Deserialize, Serialize};

/// Canonical lowercase status string for [`TransactionStatus`].
#[inline]
#[must_use]
pub const fn transaction_status_str(status: TransactionStatus) -> &'static str {
    match status {
        TransactionStatus::Executed => "executed",
        TransactionStatus::SoftFail => "soft_fail",
        TransactionStatus::HardFail => "hard_fail",
        TransactionStatus::Delayed => "delayed",
        TransactionStatus::Expired => "expired",
    }
}

/// Per-transaction database access summary emitted as one NDJSON line when
/// `--tx-access-log` is enabled on `antelope-node replay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxAccessRecord {
    /// Block number containing this transaction receipt.
    pub block_num: u32,
    /// Zero-based receipt index inside `block.transactions`.
    pub tx_index: u32,
    /// Lowercase hex transaction ID.
    pub trx_id: String,
    /// Receipt status (`"executed"`, `"soft_fail"`, `"hard_fail"`, `"delayed"`, `"expired"`).
    pub status: String,
    /// Billed CPU usage in microseconds from the block receipt.
    pub cpu_usage_us: u32,
    /// Billed NET usage in 8-byte words from the block receipt.
    pub net_usage_words: u32,
    /// First authorizer account name, or empty string if the transaction has none.
    pub first_authorizer: String,
    /// Deduplicated, sorted account names billed for this transaction.
    pub billed_accounts: Vec<String>,
    /// Deduplicated, sorted receiver account names executed in this transaction
    /// (including inline actions and `require_recipient` notifications).
    pub contracts: Vec<String>,
    /// Deduplicated, sorted `(code, scope, table, pk)` row reads.
    pub reads: Vec<(String, String, String, u64)>,
    /// Deduplicated, sorted `(code, scope, table, pk)` row writes.
    pub writes: Vec<(String, String, String, u64)>,
    /// Deduplicated, sorted `(code, scope, table)` range/iterator table scans.
    pub table_scans: Vec<(String, String, String)>,
}

/// Per-transaction accumulator of raw `u64` Antelope names and primary keys.
///
/// Only constructed when `capture_tx_access_log` is explicitly enabled so the hot
/// execution path incurs zero heap allocations when disabled.
#[derive(Debug, Default, Clone)]
pub struct TxAccessCollector {
    reads: BTreeSet<(u64, u64, u64, u64)>,
    writes: BTreeSet<(u64, u64, u64, u64)>,
    table_scans: BTreeSet<(u64, u64, u64)>,
    contracts: BTreeSet<u64>,
}

impl TxAccessCollector {
    /// Creates an empty per-transaction collector.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a point read (hit or miss) of `(code, scope, table, pk)`.
    #[inline]
    pub fn record_read(&mut self, code: u64, scope: u64, table: u64, pk: u64) {
        self.reads.insert((code, scope, table, pk));
    }

    /// Records a mutation (`store`, `update`, or `remove`) of `(code, scope, table, pk)`.
    #[inline]
    pub fn record_write(&mut self, code: u64, scope: u64, table: u64, pk: u64) {
        self.writes.insert((code, scope, table, pk));
    }

    /// Records a range/iterator scan (`lowerbound`, `upperbound`, `find_secondary`, `next`,
    /// `previous`, or `end`) over `(code, scope, table)`.
    #[inline]
    pub fn record_table_scan(&mut self, code: u64, scope: u64, table: u64) {
        self.table_scans.insert((code, scope, table));
    }

    /// Records an executed action receiver account name.
    #[inline]
    pub fn record_contract(&mut self, receiver: u64) {
        self.contracts.insert(receiver);
    }

    /// Converts all collected raw `u64` identifiers into a canonical [`TxAccessRecord`].
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn into_record(
        self,
        block_num: u32,
        tx_index: u32,
        trx_id: Checksum256,
        status: TransactionStatus,
        cpu_usage_us: u32,
        net_usage_words: u32,
        first_authorizer: Option<Name>,
        billed_accounts: &[Name],
    ) -> TxAccessRecord {
        let mut billed: Vec<String> = billed_accounts.iter().map(ToString::to_string).collect();
        billed.sort();
        billed.dedup();

        let mut contracts: Vec<String> = self
            .contracts
            .into_iter()
            .map(|v| Name::from_raw(v).to_string())
            .collect();
        contracts.sort();
        contracts.dedup();

        let mut reads: Vec<(String, String, String, u64)> = self
            .reads
            .into_iter()
            .map(|(code, scope, table, pk)| {
                (
                    Name::from_raw(code).to_string(),
                    Name::from_raw(scope).to_string(),
                    Name::from_raw(table).to_string(),
                    pk,
                )
            })
            .collect();
        reads.sort();
        reads.dedup();

        let mut writes: Vec<(String, String, String, u64)> = self
            .writes
            .into_iter()
            .map(|(code, scope, table, pk)| {
                (
                    Name::from_raw(code).to_string(),
                    Name::from_raw(scope).to_string(),
                    Name::from_raw(table).to_string(),
                    pk,
                )
            })
            .collect();
        writes.sort();
        writes.dedup();

        let mut table_scans: Vec<(String, String, String)> = self
            .table_scans
            .into_iter()
            .map(|(code, scope, table)| {
                (
                    Name::from_raw(code).to_string(),
                    Name::from_raw(scope).to_string(),
                    Name::from_raw(table).to_string(),
                )
            })
            .collect();
        table_scans.sort();
        table_scans.dedup();

        TxAccessRecord {
            block_num,
            tx_index,
            trx_id: trx_id.to_string(),
            status: transaction_status_str(status).to_owned(),
            cpu_usage_us,
            net_usage_words,
            first_authorizer: first_authorizer.map_or_else(String::new, |n| n.to_string()),
            billed_accounts: billed,
            contracts,
            reads,
            writes,
            table_scans,
        }
    }
}
