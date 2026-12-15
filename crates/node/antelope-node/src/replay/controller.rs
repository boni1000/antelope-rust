//! Single-branch validation shared by all snapshot-forward replay transports.

use std::sync::Arc;

use antelope_chain::{
    ChainController, HeadState, ProtocolFeatureRegistry, SavannaChainController, ShipTableRegistry,
    TxAccessRecord,
    exec::LegacyBlockExecutor,
    legacy_dpos::LegacyReplayState,
    ship::{ShipBlockDeltas, ShipTraceExtras},
};
use antelope_primitives::{Checksum256, FcDecode, SignedBlock};
use antelope_state::{BlockWriteSet, ChainState, FinalizedBackend};
use antelope_wasm_frontend::WasmConfig;
use anyhow::{Context, Result, bail, ensure};

use super::{BlockShipDeltas, ReplayConfig, ReplayMetrics, accumulate_block_tx_exec_us};

struct Legacy<B: FinalizedBackend> {
    head: LegacyReplayState,
    executor: LegacyBlockExecutor,
    state: ChainState<B>,
}

enum Phase<B: FinalizedBackend> {
    Legacy(Box<Legacy<B>>),
    Savanna(Box<SavannaChainController<B>>),
}

pub(super) struct ReplayController<'a, B: FinalizedBackend> {
    pub(super) cfg: &'a ReplayConfig,
    // Handoff consumes the database. A failed transition must not be retried.
    phase: Option<Phase<B>>,
    need_deltas: bool,
    need_tx_access_log: bool,
    ship_table_registry: Arc<ShipTableRegistry>,
}

impl<'a, B: FinalizedBackend + Send> ReplayController<'a, B> {
    pub(super) fn new(
        cfg: &'a ReplayConfig,
        mut state: ChainState<B>,
        wasm_cfg: &WasmConfig,
        feature_registry: Arc<ProtocolFeatureRegistry>,
        ship_table_registry: Arc<ShipTableRegistry>,
    ) -> Result<Self> {
        let need_deltas = cfg.deltas_out.is_some() || cfg.verify_ship_deltas.is_some();
        let need_tx_access_log = cfg.tx_access_log.is_some();
        let mut spec = cfg.spec.clone();
        // run_replay checked the explicit override and the snapshot chain ID. Legacy
        // transaction authentication, including through handoff, uses the spec's ID.
        spec.network.chain_id = cfg.chain_id;
        // As in the live writer, only a legacy-only checkpoint selects DPoS. Never
        // reinterpret a malformed Savanna or dual-state row as a legacy snapshot.
        let phase = if state
            .get_block_state()?
            .is_some_and(|bs| bs.legacy.is_some() && bs.savanna.is_none())
        {
            let head = LegacyReplayState::from_chain_state_with_feature_registry(
                spec,
                &mut state,
                feature_registry,
            )
            .context("failed to initialize legacy DPoS replay from loaded snapshot")?;
            let mut executor = LegacyBlockExecutor::new(cfg.engine, wasm_cfg, None)?;
            executor.set_contracts_console(cfg.contracts_console);
            executor.set_capture_tx_access_log(need_tx_access_log);
            state.set_capture_last_write_set(need_deltas);
            Phase::Legacy(Box::new(Legacy {
                head,
                executor,
                state,
            }))
        } else {
            let ctrl = SavannaChainController::from_chain_state_with_feature_registry(
                spec,
                state,
                cfg.engine,
                None,
                feature_registry,
            )
            .context("failed to initialize SavannaChainController from loaded snapshot")?;
            Self::savanna(
                ctrl,
                cfg,
                need_deltas,
                need_tx_access_log,
                &ship_table_registry,
            )?
        };
        Ok(Self {
            cfg,
            phase: Some(phase),
            need_deltas,
            need_tx_access_log,
            ship_table_registry,
        })
    }

    fn savanna(
        mut ctrl: SavannaChainController<B>,
        cfg: &ReplayConfig,
        need_deltas: bool,
        need_tx_access_log: bool,
        ship_table_registry: &Arc<ShipTableRegistry>,
    ) -> Result<Phase<B>> {
        ctrl.set_contracts_console(cfg.contracts_console);
        ctrl.set_emit_ship_deltas(need_deltas);
        ctrl.set_ship_table_registry(Arc::clone(ship_table_registry))
            .context("failed configuring SHiP table registry on replay controller")?;
        ctrl.set_capture_tx_access_log(need_tx_access_log);
        Ok(Phase::Savanna(Box::new(ctrl)))
    }

    fn phase(&self) -> Result<&Phase<B>> {
        self.phase
            .as_ref()
            .context("replay stopped during Savanna handoff")
    }

    pub(super) fn state(&self) -> Result<&ChainState<B>> {
        Ok(match self.phase()? {
            Phase::Legacy(legacy) => &legacy.state,
            Phase::Savanna(ctrl) => ctrl.state(),
        })
    }

    pub(super) fn head(&self) -> Result<HeadState> {
        Ok(match self.phase()? {
            Phase::Legacy(legacy) => HeadState {
                block_num: legacy.head.header().block_num(),
                block_id: legacy.head.block_id(),
                slot: legacy.head.header().timestamp,
                last_irreversible_block_num: legacy.head.last_irreversible_block_num(),
            },
            Phase::Savanna(ctrl) => ctrl.head(),
        })
    }

    pub(super) fn handshake_lib(&self) -> Result<(u32, Checksum256)> {
        match self.phase()? {
            Phase::Legacy(legacy) => {
                // The trusted snapshot root can be ahead of the votes at that height.
                // Advertise the actual finalized root, without rewriting those votes.
                let root = legacy
                    .state
                    .get_finalized_checkpoint()?
                    .context("missing finalized legacy replay checkpoint")?;
                Ok((root.block_num, Checksum256(root.block_id)))
            }
            Phase::Savanna(ctrl) => {
                let head = ctrl.head();
                let lib = head.last_irreversible_block_num;
                let id = if lib == head.block_num {
                    head.block_id
                } else {
                    ctrl.header_state()
                        .core()
                        .get_block_reference(lib)?
                        .block_id
                };
                Ok((lib, id))
            }
        }
    }

    pub(super) fn validate_export_head(&self) -> Result<()> {
        // Both controllers stage block_state alongside the matching execution rows.
        // Never overwrite the durable LIB with a reversible head just to export it.
        let bs = self.state()?.get_block_state()?.context(
            "cannot export a snapshot during the DPoS transition; replay through the first proper Savanna block",
        )?;
        let head = self.head()?;
        let id = bs
            .savanna
            .as_ref()
            .map(|s| s.block_id)
            .or_else(|| bs.legacy.as_ref().map(|l| l.id));
        ensure!(
            bs.block_num() == Some(head.block_num) && id == Some(head.block_id.0),
            "snapshot block_state does not match verified replay head #{}",
            head.block_num
        );
        Ok(())
    }

    pub(super) fn apply(&mut self, raw: &[u8], metrics: &mut ReplayMetrics) -> Result<HeadState> {
        let parent = self.head()?.block_num;
        self.apply_inner(raw, metrics)
            .with_context(|| format!("consensus validation failed after head block #{parent}"))?;
        self.head()
    }

    fn apply_inner(&mut self, raw: &[u8], metrics: &mut ReplayMetrics) -> Result<()> {
        let block = SignedBlock::from_fc_bytes_exact(raw, "replay block")?;
        match self
            .phase
            .as_mut()
            .context("replay stopped during Savanna handoff")?
        {
            Phase::Legacy(legacy) => {
                let (next, traces, deltas) = legacy.head.apply_block_with_history(
                    &mut legacy.state,
                    &mut legacy.executor,
                    &block,
                    self.need_deltas,
                )?;
                // IF genesis invalidates the legacy snapshot row. As in the live writer,
                // leave it reversible for Savanna to commit after the verified handoff.
                let ready = next.is_ready_for_savanna();
                let lib = next.last_irreversible_block_num() - u32::from(ready);
                if lib > legacy.state.committed_lib_block_num() {
                    legacy.state.commit_irreversible_with_sync(lib, true)?;
                }
                if self.need_deltas {
                    let writes = legacy
                        .state
                        .take_last_write_set()
                        .context("missing legacy block write set")?;
                    metrics
                        .record_deltas(&writes, &deltas.context("missing legacy SHiP deltas")?)?;
                }
                if self.need_tx_access_log {
                    metrics.record_tx_access_records(&traces.tx_access_records)?;
                }
                metrics.record_execution(
                    block.transactions.len() as u32,
                    next.actions_executed(),
                    &traces.ship_trace_extras,
                    0,
                );
                if !ready {
                    legacy.head = next;
                    return Ok(());
                }
                let handoff = next.into_savanna()?;
                let Some(Phase::Legacy(legacy)) = self.phase.take() else {
                    bail!("Savanna handoff requires a legacy replay state");
                };
                let Legacy { mut state, .. } = *legacy;
                state.set_capture_last_write_set(false);
                let ctrl = SavannaChainController::from_legacy_transition(
                    state,
                    handoff,
                    self.cfg.engine,
                )?;
                self.phase = Some(Self::savanna(
                    ctrl,
                    self.cfg,
                    self.need_deltas,
                    self.need_tx_access_log,
                    &self.ship_table_registry,
                )?);
            }
            Phase::Savanna(ctrl) => {
                ensure!(
                    block.is_proper_svnn_block(),
                    "expected a proper Savanna block"
                );
                let out =
                    ctrl.apply_signed_block_with_sink_and_hints(&block, raw, None, None, None)?;
                if self.need_deltas {
                    metrics.record_deltas(&out.write_set, &out.ship_deltas)?;
                }
                if self.need_tx_access_log {
                    metrics.record_tx_access_records(&out.tx_access_records)?;
                }
                metrics.record_execution(
                    out.outcome.transactions_applied,
                    out.outcome.actions_executed,
                    &out.ship_trace_extras,
                    out.profile.trx_exec_us,
                );
                metrics.qcs_verified += u64::from(out.qc_verified);
            }
        }
        Ok(())
    }
}

impl ReplayMetrics {
    fn record_execution(
        &mut self,
        txs: u32,
        actions: u32,
        extras: &[ShipTraceExtras],
        profile_us: u64,
    ) {
        self.blocks_replayed += 1;
        self.txs_applied += u64::from(txs);
        self.actions_executed += u64::from(actions);
        let elapsed =
            accumulate_block_tx_exec_us(txs, extras.iter().map(|e| e.elapsed_us), profile_us);
        self.tx_exec_us_total = self.tx_exec_us_total.saturating_add(elapsed);
    }

    fn record_deltas(&mut self, writes: &BlockWriteSet, deltas: &ShipBlockDeltas) -> Result<()> {
        let bytes = deltas
            .to_ship_bytes()
            .context("failed encoding Spring SHiP table_delta_v0 wire bytes")?;
        self.emitted_deltas
            .push(BlockShipDeltas::from_write_set_with_ship_bytes(
                writes,
                Some(&bytes),
            ));
        Ok(())
    }

    fn record_tx_access_records(&mut self, records: &[TxAccessRecord]) -> Result<()> {
        if let Some(writer) = self.tx_access_writer.as_mut() {
            writer.write_records(records)?;
        }
        Ok(())
    }
}
