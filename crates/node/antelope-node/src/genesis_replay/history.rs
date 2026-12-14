//! SHiP publication for offline genesis SHiP backfill (`antelope-node backfill-ship`).

use std::collections::VecDeque;

use antelope_primitives::{ChainSpec, Checksum256, SignedBlock};
use anyhow::{Context, Result};

use crate::{
    ship_server::{BlockPosition, ShipBlockRecord},
    ship_store::{ShipDiskStore, ShipStreamMask},
    ship_traces::{ShipBlockTraceInputs, pack_block_ship_traces},
};

use super::engine::{BlockHistory, Engine};

pub(super) struct ReplayShipWriter {
    store: Box<ShipDiskStore>,
    pending: VecDeque<ShipBlockRecord>,
    pub emit_deltas: bool,
    emit_traces: bool,
    emit_finality: bool,
    debug: bool,
    store_raw_block: bool,
}

impl ReplayShipWriter {
    pub fn for_backfill(store: ShipDiskStore, streams: ShipStreamMask, debug: bool) -> Self {
        Self {
            store: Box::new(store),
            pending: VecDeque::new(),
            emit_deltas: streams.deltas,
            emit_traces: streams.traces,
            emit_finality: streams.finality_data,
            debug,
            store_raw_block: streams.raw_block,
        }
    }

    pub fn write_genesis(&mut self, engine: &Engine, raw: &[u8], id: Checksum256) -> Result<()> {
        self.pending.push_back(ShipBlockRecord {
            block_num: 1,
            block_id: id,
            prev_block_id: Some(Checksum256::default()),
            raw_block: self.store_raw_block.then(|| raw.to_vec()),
            // Synthetic block #1 seeds the database and executes no transactions.
            traces: self.emit_traces.then(|| vec![0]),
            deltas: self
                .emit_deltas
                .then(|| engine.genesis_deltas())
                .transpose()?,
            finality_data: None,
        });
        self.flush_through(BlockPosition {
            block_num: 1,
            block_id: id,
        })
    }

    pub fn stage(
        &mut self,
        spec: &ChainSpec,
        raw: &[u8],
        block: &SignedBlock,
        id: Checksum256,
        effects: BlockHistory,
    ) -> Result<()> {
        let header = &block.signed_header.header;
        let traces = if self.emit_traces {
            Some(pack_block_ship_traces(
                &ShipBlockTraceInputs {
                    block,
                    block_time_us: spec.timing.slot_to_timestamp_us(header.timestamp)?,
                    prev_block_id: &header.previous,
                    no_dup_deferred_id_active: effects.traces.no_dup_deferred_id_active,
                    onblock: effects.traces.onblock_trace.as_ref(),
                    onblock_extras: effects.traces.onblock_trace_extras.as_ref(),
                    traces: &effects.traces.transaction_traces,
                    extras: Some(&effects.traces.ship_trace_extras),
                    deltas: effects.deltas.as_ref(),
                },
                self.debug,
            )?)
        } else {
            None
        };
        let finality_data = match (self.emit_finality, effects.finality_data) {
            (true, Some(data)) => Some(data.to_ship_finality_data_bytes()?),
            _ => None,
        };
        self.pending.push_back(ShipBlockRecord {
            block_num: block.block_num(),
            block_id: id,
            prev_block_id: Some(header.previous),
            raw_block: self.store_raw_block.then(|| raw.to_vec()),
            traces,
            deltas: effects
                .deltas
                .map(|deltas| deltas.to_ship_bytes())
                .transpose()?,
            finality_data,
        });
        Ok(())
    }

    pub fn flush_through(&mut self, lib: BlockPosition) -> Result<()> {
        while self
            .pending
            .front()
            .is_some_and(|record| record.block_num <= lib.block_num)
        {
            let record = self.pending.pop_front().expect("front checked above");
            let block_num = record.block_num;
            self.store
                .replace_or_append_with_lib(&record, lib)
                .with_context(|| format!("writing genesis SHiP block #{block_num}"))?;
        }
        Ok(())
    }

    /// Sync the finalized prefix before closing the backfill store.
    pub fn finish(mut self, lib: u32) -> Result<()> {
        self.store.flush_irreversible(lib)?;
        self.store.sync_all()?;
        Ok(())
    }
}
