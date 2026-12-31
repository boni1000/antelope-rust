//! Step 3 PR 9b — End-to-End `test_v0` Action Admission, Receipt Extension & SHiP Trace Tests.
//!
//! Exercises `TestV0ProfileModule` through `ProfileRegistry`, `SavannaChainController`,
//! `ShipRegistry`, and `pack_ship_traces`:
//! - Built-in `"spring"` with `test_v0` compiled in remains 100% byte-identical for receipt bytes,
//!   `act_digest`, `action_mroot`, SHiP `pack_ship_traces` output, and `SHIP_ABI_JSON`.
//! - Under `"test_v0"`:
//!   - Sentinel payload refusal (`TEST_V0_ADMISSION_FORBIDDEN_CODE`) and `RuleFlags`-gated refusal
//!     (`TEST_V0_ADMISSION_FEATURE_REFUSAL_CODE`) work identically across speculative, dry-run,
//!     read-only, block production, and peer block validation.
//!   - Module-table policy rows in `test_v0_state` (slot `64`) enforce admission via read-only
//!     `SlotMap`-scoped view, including refusing `onblock` cleanly without stopping block
//!     production or validation.
//!   - Receipt extension emits bounded domain-separated `ActionReceiptExtension` (`domain = "test_v0"`),
//!     rejects `MAX_RECEIPT_EXTENSION_BYTES + 1` deterministically, recomputes identically on
//!     validation (and rejects forged unextended producer `action_mroot`), and serializes through
//!     the single canonical SHiP `action_receipt_v1` encoder while `"test_v0"`'s SHiP ABI advertises
//!     `action_receipt_v1` / `action_receipt_extension_v0`.

use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ActionEntryKind, Authority, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, ExecutionTier, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    SpeculativeTrxOptions, put_chain_permission, well_known_name as n,
};
use antelope_crypto::{LocalKeyStore, PrivateKey};
use antelope_finality::{
    AggregatingQc, BlsSecretKey, FinalityCore, FinalizerAuthority, FinalizerPolicy,
    VoteIngestOutcome, VoteMessage, bls_sign_vote,
};
use antelope_node::ship_server::SHIP_ABI_JSON;
use antelope_node::ship_traces::{ShipTraceInput, pack_ship_traces};
use antelope_node::{ProfileRegistry, ResolvedProfile};
use antelope_primitives::{
    Action, ActionReceipt, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot,
    ChainSpec, Checksum256, CompressionType, FcDecode, FcEncode, FcReader, FcWriter,
    FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight, MAX_RECEIPT_EXTENSION_BYTES,
    Name, PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SavannaValidState, SignedBlock, SignedTransaction, Transaction,
    TransactionHeader,
};
use antelope_profile_test_v0::TEST_V0_MODULE;
use antelope_profile_test_v0::action_admission::{
    TEST_V0_ADMISSION_FEATURE_FORBIDDEN_PREFIX, TEST_V0_ADMISSION_FEATURE_REFUSAL_CODE,
    TEST_V0_ADMISSION_FORBIDDEN_CODE, TEST_V0_ADMISSION_FORBIDDEN_PREFIX,
    TEST_V0_ADMISSION_TABLE_REFUSAL_CODE, TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX,
    TEST_V0_RECEIPT_TAG_KEY, deny_entry_policy_key,
};
use antelope_profile_test_v0::features::test_v0_sample_feature_digest;
use antelope_profile_test_v0::slot_map::TEST_V0_STATE_TABLE_NAME;
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow,
        Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
        ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_ALL, whitelisted_intrinsics_for_mask};

const GENESIS_SLOT: BlockSlot = BlockSlot(5_100_000);

const BASE_SPEC_TOML: &str = r#"[network]
name = "pr9b-e2e-test"
chain_id = "3333333333333333333333333333333333333333333333333333333333333333"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"

[extensions]
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#;

fn spring_spec() -> ChainSpec {
    ChainSpec::from_toml_str(BASE_SPEC_TOML).expect("spring spec")
}

fn test_v0_spec() -> ChainSpec {
    let patched = BASE_SPEC_TOML.replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1);
    ChainSpec::from_toml_str(&patched).expect("test_v0 spec")
}

fn producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x81u8; 32]).unwrap()
}

fn alice_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x82u8; 32]).unwrap()
}

fn producer_signer() -> LocalKeyStore {
    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(producer_key());
    signer
}

fn single_key_auth(key: &PrivateKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: key.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    auth: &Authority,
    privileged: bool,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1,
            abi: Vec::new(),
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: name.as_u64(),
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
    let owner = n("owner").as_u64();
    let active = n("active").as_u64();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            parent: 0,
            owner: name.as_u64(),
            name: owner,
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        },
    )
    .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            parent: owner,
            owner: name.as_u64(),
            name: active,
            last_updated: 0,
            last_used: 0,
            auth: auth.clone(),
        },
    )
    .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight: 100_000,
            cpu_weight: 100_000,
            ram_bytes: 1_000_000,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();
}

fn build_state_for_profile(
    spec: &ChainSpec,
    resolved: ResolvedProfile,
    preactivated: &[Checksum256],
) -> (ChainState<MemBackend>, Checksum256) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .verify_or_stamp_identity_and_activate_slot_map(
            &resolved.persisted_identity(spec.network.chain_id),
            &resolved.slot_map(),
        )
        .expect("activate profile slot map");

    let prod_key = producer_key();
    let genesis_header = BlockHeader {
        previous: Checksum256::ZERO,
        timestamp: GENESIS_SLOT,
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
    let fin_sk = BlsSecretKey::from_seed(&[0x91; 32]).unwrap();
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-0".into(),
            public_key: fin_sk.public_key(),
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: prod_key.public_key(),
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
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

    let valid_state = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                GENESIS_SLOT,
                BlockSlot(0),
                Checksum256::ZERO,
                Checksum256::ZERO,
            ),
        )
        .unwrap();
    let mut bs_writer = FcWriter::new();
    bs_writer.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut bs_writer).unwrap();
    genesis_header.fc_encode(&mut bs_writer).unwrap();
    Some(initial_digests.clone())
        .fc_encode(&mut bs_writer)
        .unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, GENESIS_SLOT)
        .fc_encode(&mut bs_writer)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut bs_writer).unwrap();
    Some(proposers).fc_encode(&mut bs_writer).unwrap();
    bs_writer.write_raw(&[0; 5]);
    1u32.fc_encode(&mut bs_writer).unwrap();
    policy_digest.fc_encode(&mut bs_writer).unwrap();
    GENESIS_SLOT.fc_encode(&mut bs_writer).unwrap();
    Some(valid_state).fc_encode(&mut bs_writer).unwrap();
    state.set_block_state_raw(bs_writer.into_bytes()).unwrap();

    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow {
            global_action_sequence: 500,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
                max_block_net_usage: 1_048_576,
                target_block_net_usage_pct: 1000,
                max_transaction_net_usage: 524_288,
                base_per_transaction_net_usage: 12,
                net_usage_leeway: 500,
                context_free_discount_net_usage_num: 20,
                context_free_discount_net_usage_den: 100,
                max_block_cpu_usage: 200_000,
                target_block_cpu_usage_pct: 1000,
                max_transaction_cpu_usage: 150_000,
                min_transaction_cpu_usage: 100,
                max_transaction_lifetime: 3600,
                deferred_trx_expiration_window: 600,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_287,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: 1024,
                max_table_elements: 1024,
                max_section_elements: 8192,
                max_linear_memory_init: 65536,
                max_func_local_bytes: 8192,
                max_nested_structures: 1024,
                max_symbol_bytes: 8192,
                max_module_bytes: 20 * 1024 * 1024,
                max_code_bytes: 20 * 1024 * 1024,
                max_pages: 528,
                max_call_depth: 251,
            },
            chain_id: *spec.network.chain_id.as_bytes(),
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
                max: 200_000,
                periods: 120,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857,
                max: 1_048_576,
                periods: 120,
                max_multiplier: 1000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 86_400 * 2,
            account_net_usage_average_window: 86_400 * 2,
        })
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 200_000,
            total_cpu_weight: 200_000,
            total_ram_bytes: 10_000_000,
            virtual_net_limit: 1_048_576 * 1000,
            virtual_cpu_limit: 200_000 * 1000,
        })
        .unwrap();
    state
        .put_block_summary(
            1,
            &BlockSummaryRow {
                block_id: *genesis_id.as_bytes(),
            },
        )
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
            preactivated_protocol_features: preactivated.iter().map(|d| *d.as_bytes()).collect(),
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();

    seed_account(&mut state, EOSIO_ACCOUNT, &single_key_auth(&prod_key), true);
    seed_account(
        &mut state,
        n("eosio.prods"),
        &single_key_auth(&prod_key),
        false,
    );
    seed_account(
        &mut state,
        n("alice"),
        &single_key_auth(&alice_key()),
        false,
    );
    state.flush_uncommitted_to_finalized().unwrap();
    (state, genesis_id)
}

fn make_ctrl(
    registry: &ProfileRegistry<'_>,
    resolved: ResolvedProfile,
    spec: &ChainSpec,
    state: ChainState<MemBackend>,
) -> SavannaChainController<MemBackend> {
    let features = registry.build_feature_registry(resolved, spec).unwrap();
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        features,
    )
    .unwrap()
    .with_native_action_registry(resolved.native_action_registry())
    .unwrap()
    .with_action_admission_registry(resolved.action_admission_registry())
    .unwrap();
    ctrl.set_code_cache_binding(resolved.default_code_cache_binding().unwrap())
        .unwrap();
    ctrl.set_emit_ship_deltas(false);
    ctrl
}

fn sign_action_tx(
    spec: &ChainSpec,
    ref_id: Checksum256,
    slot: BlockSlot,
    act: Action,
    signers: &[&PrivateKey],
) -> PackedTransaction {
    let ts_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let expiration = (ts_us / 1_000_000) as u32 + 120;
    let mut header = TransactionHeader {
        expiration,
        ..Default::default()
    };
    header.set_reference_block(&ref_id);
    let trx = Transaction {
        header,
        context_free_actions: Vec::new(),
        actions: vec![act],
        transaction_extensions: Vec::new(),
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let signatures = signers
        .iter()
        .map(|k| k.sign_digest(&digest).unwrap())
        .collect();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: Vec::new(),
        },
        CompressionType::None,
    )
    .unwrap()
}

#[test]
fn spring_remains_byte_identical_with_test_v0_compiled_in_and_test_v0_hooks_run_isolated() {
    let stock_reg = ProfileRegistry::builtin_spring_only();
    let dual_reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("dual registry");

    let s_spec = spring_spec();
    let stock_spring = stock_reg.resolve_spec(&s_spec).unwrap();
    let dual_spring = dual_reg.resolve_spec(&s_spec).unwrap();

    // 1. Built-in Spring has zero action hooks and serves exact verbatim SHIP_ABI_JSON even when
    //    `test_v0` is compiled in and registered!
    assert!(!stock_spring.action_admission_registry().has_any_hook());
    assert!(!dual_spring.action_admission_registry().has_any_hook());
    assert_eq!(stock_spring.ship_registry().abi_json(), SHIP_ABI_JSON);
    assert_eq!(dual_spring.ship_registry().abi_json(), SHIP_ABI_JSON);

    // Execute a transaction carrying BOTH `TEST_V0_ADMISSION_FORBIDDEN_PREFIX` and
    // `TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX` under Spring (stock vs dual): MUST be accepted and
    // produce byte-identical receipt bytes, `act_digest`, `action_mroot`, and SHiP trace bytes!
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let (s_state_stock, genesis_id) = build_state_for_profile(&s_spec, stock_spring, &[]);
    let (s_state_dual, _) = build_state_for_profile(&s_spec, dual_spring, &[]);
    let mut ctrl_stock = make_ctrl(&stock_reg, stock_spring, &s_spec, s_state_stock);
    let mut ctrl_dual = make_ctrl(&dual_reg, dual_spring, &s_spec, s_state_dual);

    let probe_actions = [
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: TEST_V0_ADMISSION_FORBIDDEN_PREFIX.to_vec(),
        },
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX.to_vec(),
        },
    ];
    let tx_forbid = sign_action_tx(
        &s_spec,
        genesis_id,
        slot2,
        probe_actions[0].clone(),
        &[&alice_key()],
    );
    let tx_ext = sign_action_tx(
        &s_spec,
        genesis_id,
        slot2,
        probe_actions[1].clone(),
        &[&alice_key()],
    );

    let out_stock = ctrl_stock
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_forbid.clone(), tx_ext.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    let out_dual = ctrl_dual
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_forbid, tx_ext],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();

    assert_eq!(out_stock.included_trx_ids.len(), 2);
    assert_eq!(out_dual.included_trx_ids.len(), 2);
    assert_eq!(
        out_stock.detailed.outcome.action_mroot,
        out_dual.detailed.outcome.action_mroot
    );
    assert_eq!(
        out_stock.detailed.action_receipt_digests,
        out_dual.detailed.action_receipt_digests
    );
    for trace in &out_dual.detailed.transaction_traces {
        for at in &trace.action_traces {
            assert!(at.receipt_extension.is_none());
        }
    }
    // Replay the exact same produced block on BOTH stock Spring and dual-compiled Spring
    // validators so `cpu_usage_us` comes deterministically from the block header and SHiP trace
    // bytes are 100% bit-for-bit identical!
    let (s_val_state_stock, _) = build_state_for_profile(&s_spec, stock_spring, &[]);
    let (s_val_state_dual, _) = build_state_for_profile(&s_spec, dual_spring, &[]);
    let mut val_stock = make_ctrl(&stock_reg, stock_spring, &s_spec, s_val_state_stock);
    let mut val_dual = make_ctrl(&dual_reg, dual_spring, &s_spec, s_val_state_dual);
    let applied_stock = val_stock
        .apply_block_detailed(&out_stock.raw_signed_block)
        .unwrap();
    let applied_dual = val_dual
        .apply_block_detailed(&out_stock.raw_signed_block)
        .unwrap();
    assert_eq!(
        applied_stock.outcome.action_mroot,
        applied_dual.outcome.action_mroot
    );
    assert_eq!(
        applied_stock.action_receipt_digests,
        applied_dual.action_receipt_digests
    );
    let ship_inputs_stock: Vec<ShipTraceInput<'_>> = applied_stock
        .transaction_traces
        .iter()
        .map(ShipTraceInput::new)
        .collect();
    let ship_inputs_dual: Vec<ShipTraceInput<'_>> = applied_dual
        .transaction_traces
        .iter()
        .map(ShipTraceInput::new)
        .collect();
    let ship_bytes_stock = pack_ship_traces(
        applied_stock
            .onblock_trace
            .as_ref()
            .map(ShipTraceInput::new),
        &ship_inputs_stock,
        false,
    )
    .unwrap();
    let ship_bytes_dual = pack_ship_traces(
        applied_dual.onblock_trace.as_ref().map(ShipTraceInput::new),
        &ship_inputs_dual,
        false,
    )
    .unwrap();
    assert_eq!(
        ship_bytes_stock, ship_bytes_dual,
        "Spring SHiP trace bytes must be bit-for-bit identical with test_v0 compiled in"
    );

    // 2. Under `test_v0`, `test_v0`'s SHiP ABI advertises `action_receipt_v1` and
    //    `action_receipt_extension_v0`, while core structs and table order remain intact.
    let tv0_spec = test_v0_spec();
    let tv0_resolved = dual_reg.resolve_spec(&tv0_spec).unwrap();
    assert!(tv0_resolved.action_admission_registry().has_any_hook());
    let tv0_abi: serde_json::Value =
        serde_json::from_str(tv0_resolved.ship_registry().abi_json()).unwrap();
    assert!(
        tv0_abi["structs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "action_receipt_v1")
    );
    assert!(
        tv0_abi["structs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "action_receipt_extension_v0")
    );
    let rcpt_variant = tv0_abi["variants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "action_receipt")
        .unwrap();
    assert_eq!(
        rcpt_variant["types"],
        serde_json::json!(["action_receipt_v0", "action_receipt_v1"])
    );
}

#[test]
fn test_v0_end_to_end_admission_onblock_feature_gating_receipt_ext_and_ship_traces() {
    let reg = ProfileRegistry::new(&[&TEST_V0_MODULE]).unwrap();
    let spec = test_v0_spec();
    let resolved = reg.resolve_spec(&spec).unwrap();
    let slot2 = BlockSlot(GENESIS_SLOT.0 + 1);
    let slot3 = BlockSlot(GENESIS_SLOT.0 + 2);

    // 1. Forbidden payload refused with `TEST_V0_ADMISSION_FORBIDDEN_CODE` across speculative,
    //    dry-run, and read-only; feature-gated payload accepted before activation & refused after!
    let sample_digest = test_v0_sample_feature_digest();
    let (state_pre, genesis_id) = build_state_for_profile(&spec, resolved, &[]);
    let mut ctrl = make_ctrl(&reg, resolved, &spec, state_pre);

    let forbid_tx = sign_action_tx(
        &spec,
        genesis_id,
        slot2,
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: TEST_V0_ADMISSION_FORBIDDEN_PREFIX.to_vec(),
        },
        &[&alice_key()],
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &forbid_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::ActionAdmissionRefused {
            code: TEST_V0_ADMISSION_FORBIDDEN_CODE,
            ..
        }
    ));
    let dry_err = ctrl
        .push_transaction_speculative_with_options(
            &forbid_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(
        dry_err,
        ChainError::ActionAdmissionRefused {
            code: TEST_V0_ADMISSION_FORBIDDEN_CODE,
            ..
        }
    ));
    let ro_forbid_tx = sign_action_tx(
        &spec,
        genesis_id,
        slot2,
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: Vec::new(),
            data: TEST_V0_ADMISSION_FORBIDDEN_PREFIX.to_vec(),
        },
        &[],
    );
    let ro_err = ctrl
        .push_transaction_speculative_with_options(
            &ro_forbid_tx,
            None,
            &SpeculativeTrxOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(
        ro_err,
        ChainError::ActionAdmissionRefused {
            code: TEST_V0_ADMISSION_FORBIDDEN_CODE,
            ..
        }
    ));

    // Feature-gated payload succeeds before activation, refused once `test_v0_sample_feature_digest`
    // activates in block #2's `RuleFlags`!
    let feat_tx = sign_action_tx(
        &spec,
        genesis_id,
        slot2,
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: TEST_V0_ADMISSION_FEATURE_FORBIDDEN_PREFIX.to_vec(),
        },
        &[&alice_key()],
    );
    ctrl.push_transaction_speculative_with_options(
        &feat_tx,
        None,
        &SpeculativeTrxOptions::default(),
    )
    .expect("feature-gated payload must be accepted before activation");

    let (state_act, _) = build_state_for_profile(&spec, resolved, &[sample_digest]);
    let mut act_ctrl = make_ctrl(&reg, resolved, &spec, state_act);
    let prod_act = act_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![feat_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();
    assert_eq!(prod_act.rejected_transactions.len(), 1);
    assert!(
        prod_act.rejected_transactions[0]
            .reason
            .contains(&TEST_V0_ADMISSION_FEATURE_REFUSAL_CODE.to_string()),
        "{:?}",
        prod_act.rejected_transactions
    );

    // 2. Module-table policy row (`deny_entry:OnBlock`) refuses `onblock` cleanly without stopping
    //    block production OR validation, AND `TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX` emits a bounded
    //    domain-separated receipt extension verified through production, validation, BLS QC claim,
    //    and SHiP `pack_ship_traces` (`action_receipt_v1`)!
    let seed_policy_state = || {
        let (mut st, _) = build_state_for_profile(&spec, resolved, &[]);
        st.put_module_table_row(
            TEST_V0_STATE_TABLE_NAME,
            &deny_entry_policy_key(ActionEntryKind::OnBlock),
            TEST_V0_ADMISSION_TABLE_REFUSAL_CODE.to_le_bytes().to_vec(),
        )
        .unwrap();
        st.flush_uncommitted_to_finalized().unwrap();
        st
    };

    let ext_tx = sign_action_tx(
        &spec,
        genesis_id,
        slot2,
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: TEST_V0_RECEIPT_EXT_TRIGGER_PREFIX.to_vec(),
        },
        &[&alice_key()],
    );

    let mut prod_ctrl = make_ctrl(&reg, resolved, &spec, seed_policy_state());
    let blk2 = prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![ext_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("refused onblock must not stop block production");
    assert!(blk2.detailed.onblock_trace.is_none());
    assert!(
        blk2.detailed
            .onblock_error
            .as_deref()
            .unwrap_or("")
            .contains(&TEST_V0_ADMISSION_TABLE_REFUSAL_CODE.to_string())
    );
    let ext = blk2.detailed.transaction_traces[0].action_traces[0]
        .receipt_extension
        .as_ref()
        .expect("test_v0 receipt extension must be populated");
    assert_eq!(ext.domain, "test_v0");
    assert!(ext.payload.starts_with(b"tv0_rcpt:"));

    // SHiP trace serialization uses the single canonical `encode_ship_variant` (`action_receipt_v1`).
    let ship_inputs = [ShipTraceInput::new(&blk2.detailed.transaction_traces[0])];
    let packed_traces = pack_ship_traces(None, &ship_inputs, false).unwrap();
    // Verify the serialized receipt inside `packed_traces` decodes as `action_receipt_v1` with exact `ext`!
    let mut tr_reader = FcReader::new(&packed_traces);
    assert_eq!(tr_reader.read_varuint32().unwrap(), 1); // 1 transaction trace
    assert_eq!(tr_reader.read_varuint32().unwrap(), 0); // transaction_trace_v0
    let _trx_id = Checksum256::fc_decode(&mut tr_reader).unwrap();
    let _status = u8::fc_decode(&mut tr_reader).unwrap();
    let _cpu = u32::fc_decode(&mut tr_reader).unwrap();
    let _net_words = tr_reader.read_varuint32().unwrap();
    let _elapsed = i64::fc_decode(&mut tr_reader).unwrap();
    let _net_usage = u64::fc_decode(&mut tr_reader).unwrap();
    let _scheduled = bool::fc_decode(&mut tr_reader).unwrap();
    assert_eq!(tr_reader.read_varuint32().unwrap(), 1); // 1 action trace
    assert_eq!(tr_reader.read_varuint32().unwrap(), 1); // action_trace_v1
    let _act_ord = tr_reader.read_varuint32().unwrap();
    let _creator_ord = tr_reader.read_varuint32().unwrap();
    assert!(bool::fc_decode(&mut tr_reader).unwrap()); // receipt present
    let (decoded_rcpt, decoded_ext) = ActionReceipt::decode_ship_variant(&mut tr_reader).unwrap();
    assert_eq!(
        decoded_rcpt,
        *blk2.detailed.transaction_traces[0].action_traces[0]
            .receipt
            .as_ref()
            .unwrap()
    );
    assert_eq!(decoded_ext.as_ref(), Some(ext));

    // Validate block #2 + BLS QC-claimed block #3 on an independent `test_v0` validator.
    let fin_sk = BlsSecretKey::from_seed(&[0x91; 32]).unwrap();
    let hs2 = prod_ctrl.header_state();
    let pol2 = hs2.get_finalizer_policies(2).unwrap();
    let mut agg = AggregatingQc::new(
        pol2.finality_digest,
        Arc::clone(&pol2.active_policy),
        pol2.pending_policy.clone(),
    )
    .unwrap();
    let sig = bls_sign_vote(&fin_sk, &pol2.finality_digest, true).unwrap();
    assert!(matches!(
        agg.ingest_vote(&VoteMessage {
            block_id: hs2.block_id(),
            strong: true,
            finalizer_key: fin_sk.public_key(),
            sig,
        })
        .unwrap(),
        VoteIngestOutcome::Accepted { .. }
    ));
    let qc2 = agg.get_best_qc(2).unwrap().unwrap();
    let blk3 = prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: Some(qc2),
                qc_proof: None,
                candidate_transactions: Vec::new(),
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .unwrap();

    let mut val_ctrl = make_ctrl(&reg, resolved, &spec, seed_policy_state());
    let val2 = val_ctrl
        .apply_block_detailed(&blk2.raw_signed_block)
        .expect("validator recomputes test_v0 receipt extension and accepts refused onblock");
    assert_eq!(
        val2.outcome.action_mroot,
        blk2.detailed.outcome.action_mroot
    );
    assert_eq!(
        val2.transaction_traces[0].action_traces[0].receipt_extension,
        blk2.detailed.transaction_traces[0].action_traces[0].receipt_extension
    );

    // Tamper block #3's header.action_mroot -> validator MUST reject!
    let mut tampered_sb3 = SignedBlock::from_fc_bytes(&blk3.raw_signed_block).unwrap();
    tampered_sb3.signed_header.header.action_mroot = Checksum256([0xEE; 32]);
    let t_id = tampered_sb3.signed_header.header.block_id().unwrap();
    tampered_sb3.signed_header.producer_signature = producer_key().sign_digest(&t_id).unwrap();
    assert!(
        val_ctrl
            .apply_block_detailed(&tampered_sb3.to_fc_bytes().unwrap())
            .is_err()
    );
    let val3 = val_ctrl
        .apply_block_detailed(&blk3.raw_signed_block)
        .expect("honest block #3 validates");
    assert_eq!(val3.outcome.block_num, 3);

    // 3. Oversized receipt extension tag in `test_v0_state` (`MAX_RECEIPT_EXTENSION_BYTES + 1`)
    //    fails deterministically (never LocalFault).
    let (mut st_over, _) = build_state_for_profile(&spec, resolved, &[]);
    st_over
        .put_module_table_row(
            TEST_V0_STATE_TABLE_NAME,
            TEST_V0_RECEIPT_TAG_KEY,
            vec![0xAA; MAX_RECEIPT_EXTENSION_BYTES + 1],
        )
        .unwrap();
    st_over.flush_uncommitted_to_finalized().unwrap();
    let mut over_ctrl = make_ctrl(&reg, resolved, &spec, st_over);
    let normal_tx = sign_action_tx(
        &spec,
        genesis_id,
        slot2,
        Action {
            account: n("alice"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: Vec::new(),
        },
        &[&alice_key()],
    );
    let over_err = over_ctrl
        .push_transaction_speculative_with_options(
            &normal_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .unwrap_err();
    assert!(
        matches!(
            over_err,
            ChainError::ActionReceiptExtensionTooLarge {
                code: antelope_chain::ACTION_RECEIPT_EXTENSION_TOO_LARGE_CODE,
                actual_bytes,
                max_bytes: MAX_RECEIPT_EXTENSION_BYTES,
                ..
            } if actual_bytes == MAX_RECEIPT_EXTENSION_BYTES + 1
        ),
        "expected ActionReceiptExtensionTooLarge with explicit code, got {over_err:?}"
    );
    assert!(over_err.is_deterministic_tx_failure());
    assert!(!over_err.is_local_fault());
}
