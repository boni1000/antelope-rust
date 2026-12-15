//! Step 3 PR 7c — Per-host-call `RuleFlags` sites, single-lookup `is_feature_activated`,
//! multi-engine parity (`Wasmi`, `Winch`, `Cranelift`), and profile-feature token gating.

use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainPermissionRow, EOSIO_ACCOUNT,
    ExecutionTier, ProduceBlockRequest, ProtocolFeature, ProtocolFeatureRegistration,
    ProtocolFeatureRegistry, RuleFlags, SavannaChainController, eos_percent, put_chain_permission,
    well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcEncode, FcWriter, FinalityExtension, FinalityLeafNode,
    HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel, ProducerAuthority,
    ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState, SignedTransaction,
    Transaction, TransactionHeader, VarUint32,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
        ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_ALL, WasmConfig, whitelisted_intrinsics_for_mask};

const BASE_GENESIS_SLOT: BlockSlot = BlockSlot(2_000_000);

fn test_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x7cu8; 32]).unwrap()
}

fn spring_test_spec() -> ChainSpec {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../specs/vaulta.toml");
    ChainSpec::from_toml_file(&path).expect("load spring spec")
}

fn name_i64(name: &str) -> i64 {
    n(name).as_u64() as i64
}

/// Privileged `eosio` probe contract exercising Step 3 PR 7c host-call sites:
/// - `preact`: calls `preactivate_feature(32B digest)`
/// - `chkfeat`: reads `(expected: i32, digest: [u8; 32])`, asserts
///   `is_feature_activated(digest) == expected`
/// - `getparam`: calls `get_parameters_packed([1, 17])` (gated by `ACTION_RETURN_VALUE`)
/// - `setemp`: calls `set_proposed_producers([0])` (empty schedule; gated by
///   `DISALLOW_EMPTY_PRODUCER_SCHEDULE`)
fn probe_eosio_wasm() -> Vec<u8> {
    let wat = format!(
        r#"
(module
  (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
  (import "env" "preactivate_feature" (func $preact (param i32)))
  (import "env" "is_feature_activated" (func $is_act (param i32) (result i32)))
  (import "env" "get_parameters_packed" (func $getp (param i32 i32 i32 i32) (result i32)))
  (import "env" "set_proposed_producers" (func $setp (param i32 i32) (result i64)))
  (import "env" "eosio_assert" (func $assert (param i32 i32)))
  (memory 1)
  (data (i32.const 0) "is_feature_activated mismatch\00")
  (data (i32.const 32) "\01\11")
  (data (i32.const 40) "\00")
  (func (export "apply") (param $recv i64) (param $code i64) (param $act i64)
    (if (i64.eq (local.get $act) (i64.const {preact}))
      (then
        (drop (call $read (i32.const 64) (i32.const 32)))
        (call $preact (i32.const 64))))
    (if (i64.eq (local.get $act) (i64.const {chkfeat}))
      (then
        (drop (call $read (i32.const 64) (i32.const 36)))
        (call $assert
          (i32.eq (call $is_act (i32.const 68)) (i32.load (i32.const 64)))
          (i32.const 0))))
    (if (i64.eq (local.get $act) (i64.const {getparam}))
      (then
        (drop (call $getp (i32.const 32) (i32.const 2) (i32.const 128) (i32.const 64)))))
    (if (i64.eq (local.get $act) (i64.const {setemp}))
      (then
        (drop (call $setp (i32.const 40) (i32.const 1)))))))
"#,
        preact = name_i64("preact"),
        chkfeat = name_i64("chkfeat"),
        getparam = name_i64("getparam"),
        setemp = name_i64("setemp"),
    );
    wat::parse_str(&wat).expect("compile pr7c probe wasm")
}

fn build_controller(
    tier: ExecutionTier,
    registry: Arc<ProtocolFeatureRegistry>,
    initial_digests: &[Checksum256],
) -> (SavannaChainController<MemBackend>, LocalKeyStore, ChainSpec) {
    let spec = spring_test_spec();
    let k1 = test_key();
    let k1_pub = k1.public_key();
    let bls_sk = bls_secret_key_from_seed(&[0x55u8; 32]).unwrap();
    let bls_pk = bls_public_key_from_secret(&bls_sk).unwrap();

    let mut ks = LocalKeyStore::new();
    ks.insert_block_key(k1.clone());

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());

    let genesis_header = BlockHeader {
        timestamp: BASE_GENESIS_SLOT,
        producer: EOSIO_ACCOUNT,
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
            description: "spring-test-fin-0".into(),
            public_key: bls_pk,
            weight: 1,
        }],
    };
    let proposers = ProposerPolicy {
        proposal_time: BASE_GENESIS_SLOT,
        proposer_schedule: ProducerAuthoritySchedule {
            version: 1,
            producers: vec![ProducerAuthority {
                producer_name: EOSIO_ACCOUNT,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: k1_pub.clone(),
                        weight: 1,
                    }],
                }),
            }],
        },
    };
    let valid = SavannaValidState::default()
        .advance(
            1,
            1,
            &FinalityLeafNode::new(
                1,
                BASE_GENESIS_SLOT,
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
    Some(initial_digests.to_vec()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, BASE_GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    BASE_GENESIS_SLOT.fc_encode(&mut w).unwrap();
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
            global_action_sequence: 10,
        })
        .unwrap();

    let mut wl: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    wl.sort_unstable();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: initial_digests
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: 1,
                })
                .collect(),
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: wl,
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
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 3_888_000,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 10,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    };
    let wcfg = WasmConfig::SPRING_DEFAULT;
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: cfg,
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig {
                max_mutable_global_bytes: wcfg.max_mutable_global_bytes,
                max_table_elements: wcfg.max_table_elements,
                max_section_elements: wcfg.max_section_elements,
                max_linear_memory_init: wcfg.max_linear_memory_init,
                max_func_local_bytes: wcfg.max_func_local_bytes,
                max_nested_structures: wcfg.max_nested_structures,
                max_symbol_bytes: wcfg.max_symbol_bytes,
                max_module_bytes: wcfg.max_module_bytes,
                max_code_bytes: wcfg.max_code_bytes,
                max_pages: wcfg.max_pages,
                max_call_depth: wcfg.max_call_depth,
            },
        })
        .unwrap();

    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate: Ratio {
                numerator: 99,
                denominator: 100,
            },
            expand_rate: Ratio {
                numerator: 1_000,
                denominator: 999,
            },
        },
        account_cpu_usage_average_window: 172_800,
        account_net_usage_average_window: 172_800,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            virtual_net_limit: rl_cfg.net_limit_parameters.max,
            virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 0,
            total_cpu_weight: 0,
            total_ram_bytes: 0,
        })
        .unwrap();

    let wasm = probe_eosio_wasm();
    let code_hash = sha256(&wasm);
    let updated_us = spec.timing.slot_to_timestamp_us(BASE_GENESIS_SLOT).unwrap();
    state
        .put_code(&CodeRow {
            code_hash: code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code_ref_count: 1,
            first_block_used: 1,
            code: wasm,
        })
        .unwrap();
    state
        .put_account(&AccountRow {
            name: EOSIO_ACCOUNT.as_u64(),
            creation_date: BASE_GENESIS_SLOT.as_u32(),
            abi: vec![],
        })
        .unwrap();
    state
        .put_account_metadata(&AccountMetadataRow {
            name: EOSIO_ACCOUNT.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 1,
            abi_sequence: 0,
            code_hash: code_hash.0,
            last_code_update: updated_us,
            flags: ACCOUNT_FLAG_PRIVILEGED,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    let auth = Authority {
        threshold: 1,
        keys: vec![KeyWeight {
            key: k1_pub,
            weight: 1,
        }],
        accounts: vec![],
        waits: vec![],
    };
    for perm in [n("owner"), n("active")] {
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: EOSIO_ACCOUNT.as_u64(),
                name: perm.as_u64(),
                parent: if perm == n("owner") {
                    Name::EMPTY.as_u64()
                } else {
                    n("owner").as_u64()
                },
                auth: auth.clone(),
                last_updated: 0,
                last_used: 0,
            },
        )
        .unwrap();
    }
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            net_weight: -1,
            cpu_weight: -1,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: EOSIO_ACCOUNT.as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 0,
        })
        .unwrap();

    state.flush_uncommitted_to_finalized().unwrap();
    state.set_committed_lib_block_num(1);

    let ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        tier,
        None,
        registry,
    )
    .expect("construct controller");
    (ctrl, ks, spec)
}

fn sign_eosio_tx(
    spec: &ChainSpec,
    head_id: Checksum256,
    slot: BlockSlot,
    nonce: u32,
    actions: Vec<Action>,
) -> PackedTransaction {
    let now_sec = (spec.timing.slot_to_timestamp_us(slot).unwrap() / 1_000_000) as u32;
    let mut header = TransactionHeader {
        expiration: now_sec + 600 + nonce,
        ref_block_num: 0,
        ref_block_prefix: 0,
        max_net_usage_words: VarUint32(0),
        max_cpu_usage_ms: 0,
        delay_sec: VarUint32(0),
    };
    header.set_reference_block(&head_id);
    let trx = Transaction {
        header,
        context_free_actions: vec![],
        actions,
        transaction_extensions: vec![],
    };
    let digest = trx.sig_digest(&spec.network.chain_id, &[]).unwrap();
    let sig = test_key().sign_digest(&digest).unwrap();
    PackedTransaction::from_signed_transaction(
        &SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        },
        CompressionType::None,
    )
    .unwrap()
}

fn eosio_action(name: &str, data: Vec<u8>) -> Action {
    Action {
        account: EOSIO_ACCOUNT,
        name: n(name),
        authorization: vec![PermissionLevel {
            actor: EOSIO_ACCOUNT,
            permission: n("active"),
        }],
        data,
    }
}

fn chkfeat_data(expected: i32, digest: Checksum256) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&expected.to_le_bytes());
    out.extend_from_slice(digest.as_bytes());
    out
}

/// Verifies `is_feature_activated` (known inactive -> preactivate -> active ON the activation
/// block itself, plus unknown digest == 0) across all three execution tiers: `Wasmi`, `Winch`,
/// and `Cranelift`, AND verifies `get_parameters_packed` id 17 flips cleanly on the exact
/// activation block.
#[test]
fn host_call_is_feature_activated_and_rules_flip_on_activation_block_all_tiers() {
    let target_digest = ProtocolFeature::ActionReturnValue.default_digest();
    let unknown_digest = Checksum256::from_bytes([0xde; 32]);
    let initial: Vec<Checksum256> = [
        ProtocolFeature::PreactivateFeature,
        ProtocolFeature::BlockchainParameters,
    ]
    .into_iter()
    .map(ProtocolFeature::default_digest)
    .collect();

    for tier in [
        ExecutionTier::Wasmi,
        ExecutionTier::Winch,
        ExecutionTier::Cranelift,
    ] {
        let registry = ProtocolFeatureRegistry::spring_shared();
        let (mut prod, ks, spec) = build_controller(tier, Arc::clone(&registry), &initial);
        let (mut foll, _, _) = build_controller(tier, Arc::clone(&registry), &initial);

        // Block #2 (N - 1): preactivate ACTION_RETURN_VALUE; inside the same block,
        // `is_feature_activated(target)` MUST be 0, `is_feature_activated(unknown)` MUST be 0,
        // and `getparam` MUST be rejected!
        let slot2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
        let tx_preact_and_chk = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot2,
            1,
            vec![
                eosio_action("preact", target_digest.as_bytes().to_vec()),
                eosio_action("chkfeat", chkfeat_data(0, target_digest)),
                eosio_action("chkfeat", chkfeat_data(0, unknown_digest)),
            ],
        );
        let tx_getparam_before = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot2,
            2,
            vec![eosio_action("getparam", vec![])],
        );
        let out2 = prod
            .produce_block(
                ProduceBlockRequest {
                    slot: slot2,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx_preact_and_chk, tx_getparam_before],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce block #2");
        assert_eq!(out2.detailed.outcome.transactions_applied, 1, "{tier:?}");
        assert_eq!(
            out2.rejected_transactions.len(),
            1,
            "{tier:?}: getparam before activation must fail"
        );
        let foll2 = foll
            .apply_block_detailed(&out2.raw_signed_block)
            .expect("follower block #2");
        assert_eq!(foll2.rule_flags, out2.detailed.rule_flags, "{tier:?}");
        assert!(!foll2.rule_flags.action_return_value_enabled(), "{tier:?}");

        // Block #3 (N): producer auto-activates the preactivated `ACTION_RETURN_VALUE` in header.
        // Inside block #3 itself, `is_feature_activated(target)` MUST return 1,
        // `is_feature_activated(unknown)` MUST return 0, and `getparam` MUST succeed!
        let slot3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
        let tx_after = sign_eosio_tx(
            &spec,
            prod.head().block_id,
            slot3,
            3,
            vec![
                eosio_action("chkfeat", chkfeat_data(1, target_digest)),
                eosio_action("chkfeat", chkfeat_data(0, unknown_digest)),
                eosio_action("getparam", vec![]),
            ],
        );
        let out3 = prod
            .produce_block(
                ProduceBlockRequest {
                    slot: slot3,
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx_after],
                    additional_protocol_feature_activations: vec![],
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &ks,
                None,
            )
            .expect("produce block #3");
        assert_eq!(out3.detailed.outcome.transactions_applied, 1, "{tier:?}");
        assert!(
            out3.rejected_transactions.is_empty(),
            "{tier:?}: {:?}",
            out3.rejected_transactions
        );
        let foll3 = foll
            .apply_block_detailed(&out3.raw_signed_block)
            .expect("follower block #3");
        assert_eq!(foll3.rule_flags, out3.detailed.rule_flags, "{tier:?}");
        assert!(foll3.rule_flags.action_return_value_enabled(), "{tier:?}");

        // Independent shadow-style verification from committed `protocol_state_object`.
        let ps = foll.state().get_protocol_state().unwrap().unwrap();
        let state_digests: Vec<Checksum256> = ps
            .activated_protocol_features
            .iter()
            .map(|f| Checksum256::from_bytes(f.feature_digest))
            .collect();
        let recomputed =
            RuleFlags::compute_from_digests(foll.feature_registry(), &state_digests, &[]).unwrap();
        assert_eq!(recomputed, foll3.rule_flags, "{tier:?}");
    }
}

/// Verifies `set_proposed_producers` empty-schedule gating flips cleanly on the exact activation
/// block of `DISALLOW_EMPTY_PRODUCER_SCHEDULE`, and verifies a profile-registered feature digest
/// flips `is_feature_activated` + `RuleFlagToken` cleanly across competing forks at the same height.
#[test]
fn disallow_empty_schedule_and_profile_feature_competing_forks() {
    let disallow_digest = ProtocolFeature::DisallowEmptyProducerSchedule.default_digest();
    let profile_digest = Checksum256::from_bytes([0x6b; 32]);

    let mut builder = ProtocolFeatureRegistry::builder();
    let profile_token = builder
        .register(ProtocolFeatureRegistration::new(
            profile_digest,
            "PR7C_PROFILE_FEATURE",
        ))
        .expect("register profile feature");
    let registry = Arc::new(builder.build().expect("build registry"));

    let initial = [ProtocolFeature::PreactivateFeature.default_digest()];
    let (mut fork_a, ks, spec) =
        build_controller(ExecutionTier::Wasmi, Arc::clone(&registry), &initial);
    let (mut fork_b, _, _) =
        build_controller(ExecutionTier::Wasmi, Arc::clone(&registry), &initial);

    // Block #2: preactivate both `DISALLOW_EMPTY_PRODUCER_SCHEDULE` and `profile_digest` on fork_a,
    // verify empty producer schedule is STILL allowed (`setemp` succeeds) and `profile_digest` is
    // still inactive (`is_feature_activated == 0`).
    let slot2 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 1);
    let tx2 = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot2,
        1,
        vec![
            eosio_action("preact", disallow_digest.as_bytes().to_vec()),
            eosio_action("preact", profile_digest.as_bytes().to_vec()),
            eosio_action("setemp", vec![]),
            eosio_action("chkfeat", chkfeat_data(0, profile_digest)),
        ],
    );
    let out_a2 = fork_a
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx2],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_a block #2");
    assert_eq!(out_a2.detailed.outcome.transactions_applied, 1);
    assert!(!out_a2.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        !out_a2
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );

    // Block #3 on fork_a activates both digests -> `profile_digest` returns 1 and `setemp` FAILS!
    let slot3 = BlockSlot(BASE_GENESIS_SLOT.as_u32() + 2);
    let tx_a3_chk = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot3,
        2,
        vec![eosio_action("chkfeat", chkfeat_data(1, profile_digest))],
    );
    let tx_a3_empty = sign_eosio_tx(
        &spec,
        fork_a.head().block_id,
        slot3,
        3,
        vec![eosio_action("setemp", vec![])],
    );
    let out_a3 = fork_a
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_a3_chk, tx_a3_empty],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_a block #3");
    assert_eq!(out_a3.detailed.outcome.transactions_applied, 1);
    assert_eq!(out_a3.rejected_transactions.len(), 1);
    assert!(out_a3.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        out_a3
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );

    // Competing fork_b at the EXACT same heights (#2 and #3) never activates either feature:
    // at height #3, `is_feature_activated(profile_digest) == 0` and `setemp` STILL succeeds!
    let out_b2 = fork_b
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_b block #2");
    assert_eq!(out_b2.detailed.outcome.block_num, 2);

    let tx_b3 = sign_eosio_tx(
        &spec,
        fork_b.head().block_id,
        slot3,
        4,
        vec![
            eosio_action("chkfeat", chkfeat_data(0, profile_digest)),
            eosio_action("setemp", vec![]),
        ],
    );
    let out_b3 = fork_b
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_b3],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &ks,
            None,
        )
        .expect("produce fork_b block #3");
    assert_eq!(out_b3.detailed.outcome.block_num, 3);
    assert_eq!(out_b3.detailed.outcome.transactions_applied, 1);
    assert!(out_b3.rejected_transactions.is_empty());
    assert!(!out_b3.detailed.rule_flags.is_token_active(profile_token));
    assert!(
        !out_b3
            .detailed
            .rule_flags
            .disallow_empty_producer_schedule_enabled()
    );
}
