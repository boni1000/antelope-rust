//! Single-branch validation shared by all snapshot-forward replay transports.

use std::path::PathBuf;
use std::sync::Arc;

use antelope_chain::{
    ChainController, CodeCacheBinding, HeadState, ProtocolFeatureRegistry, SavannaChainController,
    ShipTableRegistry, TxAccessRecord,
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
    code_binding: CodeCacheBinding,
    cranelift_cache_dir: Option<PathBuf>,
    need_deltas: bool,
    need_tx_access_log: bool,
    ship_table_registry: Arc<ShipTableRegistry>,
    native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
    action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
}

impl<'a, B: FinalizedBackend + Send> ReplayController<'a, B> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cfg: &'a ReplayConfig,
        mut state: ChainState<B>,
        wasm_cfg: &WasmConfig,
        feature_registry: Arc<ProtocolFeatureRegistry>,
        ship_table_registry: Arc<ShipTableRegistry>,
        native_action_registry: Arc<antelope_chain::NativeActionRegistry>,
        action_admission_registry: Arc<antelope_chain::ActionAdmissionRegistry>,
        code_binding: CodeCacheBinding,
        cranelift_cache_dir: Option<PathBuf>,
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
            let mut executor =
                LegacyBlockExecutor::new(cfg.engine, wasm_cfg, cranelift_cache_dir.clone())?;
            executor
                .set_code_cache_binding(code_binding.clone())
                .context("failed binding legacy replay executor compiled-code cache")?;
            executor.set_native_action_registry(Arc::clone(&native_action_registry));
            executor.set_action_admission_registry(Arc::clone(&action_admission_registry));
            executor.set_contracts_console(cfg.contracts_console);
            executor.set_capture_tx_access_log(need_tx_access_log);
            state.set_capture_last_write_set(need_deltas);
            Phase::Legacy(Box::new(Legacy {
                head,
                executor,
                state,
            }))
        } else {
            let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
                spec,
                state,
                cfg.engine,
                cranelift_cache_dir.clone(),
                feature_registry,
            )
            .context("failed to initialize SavannaChainController from loaded snapshot")?;
            ctrl.set_code_cache_binding(code_binding.clone())
                .context("failed binding Savanna replay controller compiled-code cache")?;
            ctrl.set_native_action_registry(Arc::clone(&native_action_registry))
                .context("failed binding Savanna replay controller native action registry")?;
            ctrl.set_action_admission_registry(Arc::clone(&action_admission_registry))
                .context("failed binding Savanna replay controller action admission registry")?;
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
            code_binding,
            cranelift_cache_dir,
            need_deltas,
            need_tx_access_log,
            ship_table_registry,
            native_action_registry,
            action_admission_registry,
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
                let mut ctrl = SavannaChainController::from_legacy_transition(
                    state,
                    handoff,
                    self.cfg.engine,
                )?;
                if let Some(ref dir) = self.cranelift_cache_dir {
                    ctrl.set_cranelift_cache_dir(dir.clone())?;
                }
                ctrl.set_code_cache_binding(self.code_binding.clone())
                    .context("failed binding post-handoff Savanna replay compiled-code cache")?;
                ctrl.set_native_action_registry(Arc::clone(&self.native_action_registry))
                    .context("failed binding post-handoff Savanna replay native action registry")?;
                ctrl.set_action_admission_registry(Arc::clone(&self.action_admission_registry))
                    .context(
                        "failed binding post-handoff Savanna replay action admission registry",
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use antelope_chain::{
        ACCOUNT_FLAG_PRIVILEGED, EOSIO_ACCOUNT, ExecutionTier, ProduceBlockRequest, ProtocolFeature,
    };
    use antelope_crypto::{
        LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    };
    use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
    use antelope_primitives::{
        BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
        FcEncode, FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight,
        ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    };
    use antelope_state::types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, CodeRow,
        DynamicGlobalPropertyRow, GlobalPropertyRow, ProtocolStateRow,
    };
    use antelope_state::{MemBackend, ReversibleLimits};
    use antelope_wasm_wasmtime::oop_protocol::parse_compile_response;
    use sha2::{Digest, Sha256};

    use crate::replay::ReplayBackendKind;

    const MINIMAL_APPLY_WASM: &[u8] = &[
        0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x07, 0x01, 0x60, 0x03, 0x7e, 0x7e, 0x7e, 0x00, // type 0: (i64,i64,i64)->()
        0x03, 0x02, 0x01, 0x00, // func 0: type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // memory 0: min 1 page
        0x07, 0x12, 0x02, // 2 exports
        0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" -> mem 0
        0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00, // "apply" -> func 0
        0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty apply
    ];

    fn synthetic_test_v0_spec() -> ChainSpec {
        ChainSpec::from_toml_str(
            r#"
[network]
name = "spring-test"
chain_id = "1111111111111111111111111111111111111111111111111111111111111111"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
profile = "test_v0"
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#,
        )
        .expect("parse synthetic test_v0 spec")
    }

    fn build_savanna_state_with_eosio_contract(
        spec: &ChainSpec,
        key: &PrivateKey,
        slot: BlockSlot,
    ) -> ChainState<MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let genesis_header = BlockHeader {
            previous: Checksum256::ZERO,
            timestamp: slot,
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
                .expect("finality ext"),
            ],
            ..Default::default()
        };
        let genesis_id = genesis_header.block_id().expect("block_id");
        let finalizers = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "test-v0-fin-0".into(),
                public_key: bls_public_key_from_secret(
                    &bls_secret_key_from_seed(&[0x66; 32]).unwrap(),
                )
                .unwrap(),
                weight: 1,
            }],
        };
        let proposers = ProposerPolicy {
            proposal_time: slot,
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
        let initial_digests: Vec<Checksum256> = ProtocolFeature::ALL
            .into_iter()
            .map(ProtocolFeature::default_digest)
            .collect();
        let valid = SavannaValidState::default()
            .advance(
                1,
                1,
                &FinalityLeafNode::new(1, slot, BlockSlot(0), Checksum256::ZERO, Checksum256::ZERO),
            )
            .expect("valid state");

        let mut w = FcWriter::new();
        w.write_raw(&[0, 1]);
        genesis_id.fc_encode(&mut w).unwrap();
        genesis_header.fc_encode(&mut w).unwrap();
        Some(initial_digests.clone()).fc_encode(&mut w).unwrap();
        FinalityCore::create_for_genesis_block(genesis_id, slot)
            .fc_encode(&mut w)
            .unwrap();
        let policy_digest = finalizers.digest().unwrap();
        Some(finalizers).fc_encode(&mut w).unwrap();
        Some(proposers).fc_encode(&mut w).unwrap();
        w.write_raw(&[0; 5]);
        1u32.fc_encode(&mut w).unwrap();
        policy_digest.fc_encode(&mut w).unwrap();
        slot.fc_encode(&mut w).unwrap();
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
        let wc = WasmConfig::SPRING_DEFAULT;
        state
            .put_global_property(&GlobalPropertyRow {
                chain_id: spec.network.chain_id.0,
                wasm_configuration: antelope_state::types::WasmConfig {
                    max_mutable_global_bytes: wc.max_mutable_global_bytes,
                    max_table_elements: wc.max_table_elements,
                    max_section_elements: wc.max_section_elements,
                    max_linear_memory_init: wc.max_linear_memory_init,
                    max_func_local_bytes: wc.max_func_local_bytes,
                    max_nested_structures: wc.max_nested_structures,
                    max_symbol_bytes: wc.max_symbol_bytes,
                    max_module_bytes: wc.max_module_bytes,
                    max_code_bytes: wc.max_code_bytes,
                    max_pages: wc.max_pages,
                    max_call_depth: wc.max_call_depth,
                },
                ..Default::default()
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
                whitelisted_intrinsics: Vec::new(),
                num_supported_key_types: 3,
            })
            .unwrap();
        let code_hash: [u8; 32] = Sha256::digest(MINIMAL_APPLY_WASM).into();
        state
            .put_account(&AccountRow {
                name: EOSIO_ACCOUNT.as_u64(),
                creation_date: 0,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_code(&CodeRow {
                code_hash,
                vm_type: 0,
                vm_version: 0,
                code: MINIMAL_APPLY_WASM.to_vec(),
                code_ref_count: 1,
                first_block_used: 1,
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: EOSIO_ACCOUNT.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 1,
                abi_sequence: 0,
                code_hash,
                last_code_update: 0,
                flags: ACCOUNT_FLAG_PRIVILEGED,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        state
    }

    #[test]
    fn step3_pr4_replay_controller_test_v0_writes_bound_aclr_and_refuses_mismatched_binding()
    -> Result<()> {
        let spec = synthetic_test_v0_spec();
        let key = PrivateKey::from_k1_bytes([0x47u8; 32]).unwrap();
        let slot = BlockSlot(3_000_000);
        struct TestV0Module;
        impl crate::profile_registry::ProfileModule for TestV0Module {
            fn descriptor(&self) -> crate::profile_registry::ProfileModuleDescriptor {
                crate::profile_registry::ProfileModuleDescriptor {
                    profile_id: "test_v0",
                    module_name: "antelope-profile-test-v0",
                    module_version: "0.1.0",
                    interface_version: antelope_primitives::PROFILE_INTERFACE_VERSION,
                    storage_schema_version: 1,
                }
            }
            fn storage_schema(&self) -> antelope_state::ProfileStorageSchema {
                antelope_state::ProfileStorageSchema::SPRING
            }
            fn snapshot_schema(&self) -> antelope_state::ProfileSnapshotSchema {
                antelope_state::ProfileSnapshotSchema::SPRING
            }
            fn validate_spec(
                &self,
                spec: &ChainSpec,
            ) -> std::result::Result<(), crate::profile_registry::ProfileValidationError>
            {
                crate::profile_registry::reject_unclaimed_extension_keys("test_v0", spec, &[])
            }
            fn register_protocol_features(
                &self,
                _registry: &mut antelope_chain::ProtocolFeatureRegistryBuilder,
            ) -> std::result::Result<(), antelope_chain::FeatureRegistryError> {
                Ok(())
            }
            fn custom_feature_policy(&self) -> antelope_chain::CustomFeaturePolicy {
                antelope_chain::CustomFeaturePolicy::InheritDeclared
            }
            fn ship_tables(&self) -> antelope_chain::ProfileShipTables {
                antelope_chain::ProfileShipTables::NONE
            }
            fn native_action_overrides(&self) -> antelope_chain::ProfileNativeActionOverrides {
                antelope_chain::ProfileNativeActionOverrides::NONE
            }
            fn action_hooks(&self) -> antelope_chain::ProfileActionHooks {
                antelope_chain::ProfileActionHooks::NONE
            }
        }
        let profile_registry = crate::profile_registry::ProfileRegistry::new(&[&TestV0Module])?;
        let resolved_profile = profile_registry.resolve_spec(&spec)?;
        let feature_registry = profile_registry.build_feature_registry(resolved_profile, &spec)?;
        let tv0_binding = resolved_profile.default_code_cache_binding()?;

        // Produce one valid signed block #2 that runs `eosio::onblock` WASM.
        let prod_state = build_savanna_state_with_eosio_contract(&spec, &key, slot);
        let mut producer = SavannaChainController::from_chain_state_with_feature_registry(
            spec.clone(),
            prod_state,
            ExecutionTier::Wasmi,
            None,
            Arc::clone(&feature_registry),
        )?;
        producer.set_code_cache_binding(tv0_binding.clone())?;
        producer.set_ship_table_registry(Arc::clone(resolved_profile.ship_registry().tables()))?;
        producer.set_native_action_registry(resolved_profile.native_action_registry())?;
        producer.set_action_admission_registry(resolved_profile.action_admission_registry())?;
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(key.clone());
        let produced = producer.produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(slot.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: Vec::new(),
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )?;

        let cfg = ReplayConfig {
            spec: spec.clone(),
            chain_id: spec.network.chain_id,
            allow_chain_id_override: false,
            snapshot: String::new(),
            snapshot_sha256: None,
            allow_insecure_http: false,
            backend: ReplayBackendKind::Mem,
            redb_path: None,
            mdbx_path: None,
            temp_dir: None,
            snapshot_sort_memory_mb: None,
            engine: ExecutionTier::Cranelift,
            source: None,
            max_blocks: Some(1),
            end_block: None,
            export_snapshot: None,
            compare_snapshot: None,
            strict_code_meta: false,
            deltas_out: None,
            tx_access_log: None,
            verify_ship_deltas: None,
            json_report: None,
            timeout: Duration::from_secs(5),
            max_frame_bytes: 1024 * 1024,
            max_rpc_response_bytes: Some(16 * 1024 * 1024),
            sync_batch_size: 1,
            contracts_console: false,
            disk_guard: crate::disk_guard::DiskGuardConfig::disabled(),
        };

        // 1. Mismatched `"spring"` binding on a `test_v0` spec MUST fail closed at
        //    `ReplayController::new`.
        let bad_state = build_savanna_state_with_eosio_contract(&spec, &key, slot);
        let bad_err = ReplayController::new(
            &cfg,
            bad_state,
            &WasmConfig::SPRING_DEFAULT,
            Arc::clone(&feature_registry),
            ShipTableRegistry::spring_shared(),
            resolved_profile.native_action_registry(),
            resolved_profile.action_admission_registry(),
            CodeCacheBinding::spring_builtin(),
            None,
        )
        .err()
        .expect("mismatched spring binding must be refused for test_v0 replay");
        assert!(
            format!("{bad_err:#}").contains("spring") && format!("{bad_err:#}").contains("test_v0"),
            "unexpected error: {bad_err:#}"
        );

        // 2. Properly bound `test_v0` ReplayController replays block #2 on Cranelift and
        //    persists an `.aclr` artifact bound to `test_v0`.
        let cache_dir = tempfile::tempdir()?;
        let replay_state = build_savanna_state_with_eosio_contract(&spec, &key, slot);
        let mut replay_ctrl = ReplayController::new(
            &cfg,
            replay_state,
            &WasmConfig::SPRING_DEFAULT,
            feature_registry,
            ShipTableRegistry::spring_shared(),
            resolved_profile.native_action_registry(),
            resolved_profile.action_admission_registry(),
            tv0_binding.clone(),
            Some(cache_dir.path().to_path_buf()),
        )?;
        let mut metrics = ReplayMetrics {
            blocks_replayed: 0,
            txs_applied: 0,
            tx_exec_us_total: 0,
            actions_executed: 0,
            qcs_verified: 0,
            emitted_deltas: Vec::new(),
            tx_access_writer: None,
        };
        let head = replay_ctrl.apply(&produced.raw_signed_block, &mut metrics)?;
        assert_eq!(head.block_num, 2);

        let aclr_files: Vec<PathBuf> = std::fs::read_dir(cache_dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("aclr"))
            .collect();
        assert_eq!(
            aclr_files.len(),
            1,
            "bound test_v0 ReplayController must persist exactly one .aclr artifact, found {aclr_files:?}"
        );
        let env = parse_compile_response(&std::fs::read(&aclr_files[0])?)
            .map_err(|e| anyhow::anyhow!("failed parsing .aclr envelope: {e}"))?;
        assert_eq!(env.binding, tv0_binding);
        Ok(())
    }
}
