//! End-to-end integration tests for Spring-compatible subjective CPU billing,
//! the SB-08 verified-authorization anti-griefing guard, per-account subjective
//! billing whitelists, lane toggles, live-update preservation, and consensus safety.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, ProduceBlockRequest, ProtocolFeature, SavannaChainController,
    SpeculativeTrxOptions, SubjectiveBillingConfig, SubjectiveBillingLane, SubjectiveBillingUpdate,
    put_chain_permission, well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed, sha256,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy, SavannaBootstrapState};
use antelope_primitives::codec::{FcEncode, FcWriter};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FinalityExtension, FinalityLeafNode, ForkExtensions,
    HeaderExtension, IdentitySpec, IncrementalMerkleTree, KeyWeight, Name, NetworkSpec,
    PackedTransaction, PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule,
    ProposerPolicy, QcClaim, SignedTransaction, TimingSpec, Transaction, TransactionHeader,
    VarUint32, WireBlsPublicKey, WirePublicKey,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    CodeRow, DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow,
    Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{ChainState, MemBackend, ReversibleLimits, SINGLETON_KEY, StorageSlot};

const PROPER_SVNN_SCHEDULE_VERSION: u32 = 1u32 << 31;

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid antelope name")
}

fn deterministic_scalar(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag
            .wrapping_mul(17)
            .wrapping_add((i as u8).wrapping_mul(31))
            .wrapping_add(1);
    }
    s[0] &= 0x3F;
    s[31] |= 1;
    s
}

fn default_test_spec(chain_tag: u8) -> ChainSpec {
    ChainSpec {
        network: NetworkSpec {
            name: "subjective-billing-test".to_string(),
            chain_id: Checksum256::from_bytes([chain_tag; 32]),
        },
        timing: TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        },
        identity: IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_string(),
            default_key_prefix: "EOS".to_string(),
        },
        extensions: ForkExtensions::default(),
    }
}

fn default_chain_config() -> ChainConfig {
    ChainConfig {
        max_block_net_usage: 1_048_576,
        target_block_net_usage_pct: 1000,
        max_transaction_net_usage: 524_288,
        base_per_transaction_net_usage: 12,
        net_usage_leeway: 0,
        context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100,
        max_block_cpu_usage: 200_000,
        target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 150_000,
        min_transaction_cpu_usage: 100,
        max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600,
        max_transaction_delay: 45 * 86_400,
        max_inline_action_size: 524_288,
        max_inline_action_depth: 6,
        max_authority_depth: 6,
        max_action_return_value_size: 256,
    }
}

fn single_key_auth(pk: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![],
        waits: vec![],
    }
}

fn test_contract_wat() -> String {
    let fail_act = n("fail").as_u64() as i64;
    format!(
        r#"
(module
  (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "intentional test failure\00")
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (if (i64.eq (local.get $action) (i64.const {fail_act}))
      (then
        (call $eosio_assert (i32.const 0) (i32.const 0))
      )
    )
  )
)
"#
    )
}

fn deploy_wat(state: &mut ChainState<MemBackend>, account: Name, wat_src: &str, block_num: u32) {
    let wasm = wat::parse_str(wat_src).expect("valid WAT");
    let hash = *sha256(&wasm).as_bytes();
    state
        .put_code(&CodeRow {
            code_hash: hash,
            code: wasm,
            code_ref_count: 1,
            first_block_used: block_num,
            vm_type: 0,
            vm_version: 0,
        })
        .unwrap();
    let mut meta = state
        .get_account_metadata(account.as_u64())
        .unwrap()
        .expect("account metadata seeded");
    meta.code_hash = hash;
    meta.code_sequence = 1;
    state.put_account_metadata(&meta).unwrap();
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    privileged: bool,
    net_weight: i64,
    cpu_weight: i64,
) {
    state
        .put_account(&AccountRow {
            name: name.as_u64(),
            creation_date: 1000,
            abi: vec![],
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
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("owner").as_u64(),
            parent: 0,
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("owner").as_u64(), 0)
        .unwrap();
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: single_key_auth(pk.clone()),
        },
    )
    .unwrap();
    state
        .put_permission_usage(name.as_u64(), well_known_name("active").as_u64(), 0)
        .unwrap();
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: name.as_u64(),
            net_weight,
            cpu_weight,
            ram_bytes: -1,
        })
        .unwrap();
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: name.as_u64(),
            net_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 0,
                value_ex: 0,
                consumed: 0,
            },
            ram_usage: 4096,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0);
    bs.write_u8(1);
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1);
    bs.write_varuint32(u32::try_from(bootstrap.activated_protocol_features.len()).unwrap());
    for d in &bootstrap.activated_protocol_features {
        d.fc_encode(&mut bs).unwrap();
    }
    let links = bootstrap.core.links().to_vec();
    bs.write_varuint32(u32::try_from(links.len()).unwrap());
    for l in &links {
        bs.write_raw(&l.source_block_num.to_le_bytes());
        bs.write_raw(&l.target_block_num.to_le_bytes());
        bs.write_u8(u8::from(l.is_strong));
    }
    let refs = bootstrap.core.refs().to_vec();
    bs.write_varuint32(u32::try_from(refs.len()).unwrap());
    for r in &refs {
        r.block_id.fc_encode(&mut bs).unwrap();
        r.timestamp.fc_encode(&mut bs).unwrap();
        r.finality_digest.fc_encode(&mut bs).unwrap();
        bs.write_raw(&r.active_policy_generation.to_le_bytes());
        bs.write_raw(&r.pending_policy_generation.to_le_bytes());
    }
    bootstrap
        .core
        .genesis_timestamp()
        .fc_encode(&mut bs)
        .unwrap();

    bs.write_u8(1);
    bs.write_raw(&bootstrap.active_finalizer_policy.generation.to_le_bytes());
    bs.write_raw(&bootstrap.active_finalizer_policy.threshold.to_le_bytes());
    bs.write_varuint32(u32::try_from(bootstrap.active_finalizer_policy.finalizers.len()).unwrap());
    for f in &bootstrap.active_finalizer_policy.finalizers {
        bs.write_str(&f.description).unwrap();
        bs.write_raw(&f.weight.to_le_bytes());
        WireBlsPublicKey(*f.public_key.as_bytes())
            .fc_encode(&mut bs)
            .unwrap();
    }
    bs.write_u8(1);
    bootstrap.active_proposer_policy.fc_encode(&mut bs).unwrap();
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_varuint32(0);
    bs.write_u8(0);
    bs.write_u8(0);
    bs.write_raw(&bootstrap.finalizer_policy_generation.to_le_bytes());
    bootstrap
        .last_pending_finalizer_policy_digest
        .fc_encode(&mut bs)
        .unwrap();
    bootstrap
        .last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut bs)
        .unwrap();

    let mut tree = IncrementalMerkleTree::default();
    let genesis_leaf = FinalityLeafNode::new(
        genesis_block_num,
        bootstrap.header.timestamp,
        BlockSlot::new(0),
        Checksum256::ZERO,
        Checksum256::ZERO,
    );
    tree.append(genesis_leaf.digest().unwrap());
    let root = tree.root();
    bs.write_u8(1);
    tree.fc_encode(&mut bs).unwrap();
    bs.write_varuint32(1);
    root.fc_encode(&mut bs).unwrap();
    bs.into_bytes()
}

struct TestCluster {
    spec: ChainSpec,
    genesis_slot: BlockSlot,
    genesis_block_num: u32,
    genesis_id: Checksum256,
    producer_signer: LocalKeyStore,
    alice_sk: PrivateKey,
    bob_sk: PrivateKey,
    smallcpu_sk: PrivateKey,
    peer_ctrl: SavannaChainController<MemBackend>,
    local_ctrl: SavannaChainController<MemBackend>,
}

impl TestCluster {
    fn new() -> Self {
        let spec = default_test_spec(0x94);
        let genesis_slot = BlockSlot::new(20_000);
        let genesis_block_num = 100u32;

        let prod_sk = PrivateKey::K1(deterministic_scalar(1));
        let prod_pk = prod_sk.public_key();
        let alice_sk = PrivateKey::K1(deterministic_scalar(2));
        let bob_sk = PrivateKey::K1(deterministic_scalar(3));
        let carol_sk = PrivateKey::K1(deterministic_scalar(4));
        let smallcpu_sk = PrivateKey::K1(deterministic_scalar(5));
        let contract_sk = PrivateKey::K1(deterministic_scalar(6));

        let mut producer_signer = LocalKeyStore::new();
        producer_signer.insert_block_key(prod_sk);

        let bls_pk = bls_public_key_from_secret(
            &bls_secret_key_from_seed(b"subjective-billing-test-bls-seed-0001").unwrap(),
        )
        .unwrap();

        let producers = vec![ProducerAuthority {
            producer_name: n("proda"),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: prod_pk.clone(),
                    weight: 1,
                }],
            }),
        }];
        let active_finalizer_policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".to_string(),
                weight: 1,
                public_key: bls_pk,
            }],
        };

        let accounts: Vec<(Name, WirePublicKey, bool, i64, i64)> = vec![
            (EOSIO_ACCOUNT, prod_pk.clone(), true, -1, -1),
            (n("eosio.prods"), prod_pk.clone(), false, -1, -1),
            (n("proda"), prod_pk, false, -1, -1),
            (n("alice"), alice_sk.public_key(), false, -1, -1),
            (n("bob"), bob_sk.public_key(), false, -1, -1),
            (n("carol"), carol_sk.public_key(), false, -1, -1),
            // Finite-CPU account: cpu_weight = 50 / 100_000_000_000 =>
            // virtual_cpu_limit = 200_000 * 1000, window = 172_800 =>
            // avail = (172_800 * 200_000_000 * 50) / 100_000_000_000 = 17_280 us
            // (plenty for valid txs in debug builds, deterministically exhaustible via subjective billing).
            (n("smallcpu"), smallcpu_sk.public_key(), false, -1, 50),
            (n("testcontract"), contract_sk.public_key(), false, -1, -1),
        ];

        let contract_wat = test_contract_wat();
        let build_one = || -> (SavannaChainController<MemBackend>, Checksum256) {
            let chain_id = spec.network.chain_id;
            let fin_policy_digest = active_finalizer_policy.digest().unwrap();
            let active_proposer_policy = ProposerPolicy {
                proposal_time: genesis_slot,
                proposer_schedule: ProducerAuthoritySchedule {
                    version: 1,
                    producers: producers.clone(),
                },
            };
            let mut prev_99 = [0u8; 32];
            prev_99[0..4].copy_from_slice(&99u32.to_be_bytes());
            let genesis_header = BlockHeader {
                timestamp: genesis_slot,
                producer: producers[0].producer_name,
                confirmed: 0,
                previous: Checksum256::from_bytes(prev_99),
                transaction_mroot: Checksum256::ZERO,
                action_mroot: Checksum256::ZERO,
                schedule_version: PROPER_SVNN_SCHEDULE_VERSION,
                new_producers: None,
                header_extensions: vec![
                    HeaderExtension::Finality(FinalityExtension {
                        qc_claim: QcClaim {
                            block_num: genesis_block_num,
                            is_strong_qc: false,
                        },
                        new_finalizer_policy_diff: None,
                        new_proposer_policy_diff: None,
                    })
                    .to_extension()
                    .unwrap(),
                ],
            };
            let genesis_id = genesis_header.block_id().unwrap();
            let core = FinalityCore::create_for_genesis_block(genesis_id, genesis_slot);
            let activated = [
                ProtocolFeature::OnlyBillFirstAuthorizer,
                ProtocolFeature::Savanna,
            ];
            let activated_set: BTreeSet<Checksum256> =
                activated.iter().map(|f| f.default_digest()).collect();
            let bootstrap = SavannaBootstrapState {
                block_id: genesis_id,
                header: genesis_header,
                activated_protocol_features: activated_set,
                core,
                active_finalizer_policy: active_finalizer_policy.clone(),
                active_proposer_policy,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: vec![],
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: active_finalizer_policy.generation,
                last_pending_finalizer_policy_digest: fin_policy_digest,
                last_pending_finalizer_policy_start_timestamp: genesis_slot,
            };

            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let raw_bs = encode_v8_savanna_state_bytes(&bootstrap, genesis_block_num);
            state
                .put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)
                .unwrap();
            let cfg = default_chain_config();
            state
                .put_global_property(&GlobalPropertyRow {
                    proposed_schedule_block_num: None,
                    proposed_schedule: antelope_state::types::ProducerAuthoritySchedule {
                        version: 1,
                        producers: vec![],
                    },
                    configuration: cfg,
                    chain_id: *chain_id.as_bytes(),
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
            state
                .put_protocol_state(&ProtocolStateRow {
                    activated_protocol_features: activated
                        .iter()
                        .map(|f| ActivatedProtocolFeature {
                            feature_digest: *f.default_digest().as_bytes(),
                            activation_block_num: genesis_block_num,
                        })
                        .collect(),
                    preactivated_protocol_features: vec![],
                    whitelisted_intrinsics: vec![],
                    num_supported_key_types: 3,
                })
                .unwrap();
            state
                .put_dynamic_global_property(&DynamicGlobalPropertyRow {
                    global_action_sequence: 1,
                })
                .unwrap();
            state
                .put_block_summary(
                    (genesis_block_num & 0xFFFF) as u16,
                    &BlockSummaryRow {
                        block_id: *genesis_id.as_bytes(),
                    },
                )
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
                    account_cpu_usage_average_window: 172_800,
                    account_net_usage_average_window: 172_800,
                })
                .unwrap();
            state
                .put_resource_limits_state(&ResourceLimitsStateRow {
                    average_block_net_usage: UsageAccumulator {
                        last_ordinal: 0,
                        value_ex: 0,
                        consumed: 0,
                    },
                    average_block_cpu_usage: UsageAccumulator {
                        last_ordinal: 0,
                        value_ex: 0,
                        consumed: 0,
                    },
                    pending_net_usage: 0,
                    pending_cpu_usage: 0,
                    total_net_weight: 100_000_000_000,
                    total_cpu_weight: 100_000_000_000,
                    total_ram_bytes: 1_000_000_000,
                    virtual_net_limit: 1_048_576 * 1000,
                    virtual_cpu_limit: 200_000 * 1000,
                })
                .unwrap();

            for (name, pk, privileged, net_w, cpu_w) in &accounts {
                seed_account(&mut state, *name, pk, *privileged, *net_w, *cpu_w);
            }
            deploy_wat(
                &mut state,
                n("testcontract"),
                &contract_wat,
                genesis_block_num,
            );

            let blk = state.open_block_session().unwrap();
            blk.commit_block(genesis_block_num, genesis_id).unwrap();
            state
                .commit_irreversible_with_sync(genesis_block_num, false)
                .unwrap();

            let ctrl = SavannaChainController::from_chain_state(spec.clone(), state).unwrap();
            (ctrl, genesis_id)
        };

        let (peer_ctrl, genesis_id) = build_one();
        let (local_ctrl, _) = build_one();
        Self {
            spec,
            genesis_slot,
            genesis_block_num,
            genesis_id,
            producer_signer,
            alice_sk,
            bob_sk,
            smallcpu_sk,
            peer_ctrl,
            local_ctrl,
        }
    }

    fn make_trx(
        &self,
        actor: Name,
        action: Name,
        signer: Option<&PrivateKey>,
        nonce: u32,
        slot_offset: u32,
    ) -> PackedTransaction {
        let target_slot = BlockSlot::new(self.genesis_slot.as_u32() + slot_offset);
        let target_sec =
            (self.spec.timing.slot_to_timestamp_us(target_slot).unwrap() / 1_000_000) as u32;
        let prefix = u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let trx = Transaction {
            header: TransactionHeader {
                expiration: target_sec + 600,
                ref_block_num: (self.genesis_block_num & 0xFFFF) as u16,
                ref_block_prefix: prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![Action {
                account: n("testcontract"),
                name: action,
                authorization: vec![PermissionLevel {
                    actor,
                    permission: n("active"),
                }],
                data: nonce.to_le_bytes().to_vec(),
            }],
            transaction_extensions: vec![],
        };
        let signatures = match signer {
            Some(sk) => {
                let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
                vec![sk.sign_digest(&digest).unwrap()]
            }
            None => vec![],
        };
        let stx = SignedTransaction {
            transaction: trx,
            signatures,
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }

    fn api_opts() -> SpeculativeTrxOptions {
        SpeculativeTrxOptions {
            subjective_billing_lane: SubjectiveBillingLane::Api,
            ..SpeculativeTrxOptions::default()
        }
    }

    fn p2p_opts() -> SpeculativeTrxOptions {
        SpeculativeTrxOptions {
            subjective_billing_lane: SubjectiveBillingLane::P2p,
            ..SpeculativeTrxOptions::default()
        }
    }

    fn produce_on(
        ctrl: &mut SavannaChainController<MemBackend>,
        signer: &LocalKeyStore,
        slot: BlockSlot,
        candidates: Vec<PackedTransaction>,
    ) -> antelope_chain::ProducedBlockOutcome {
        ctrl.produce_block(
            ProduceBlockRequest {
                slot,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: candidates,
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            signer,
            None,
        )
        .expect("produce_block succeeds")
    }
}

/// Test #1 (SB-08 Anti-Griefing + non-vacuous back-to-back pairing):
/// On the SAME victim account `alice`:
/// 1) Unsigned AND wrong-signature transactions naming `alice` (on both API and Producing lanes)
///    are rejected before execution with ZERO subjective CPU charged and ZERO failure count added.
/// 2) Back-to-back, a properly signed (`authorization_verified == true`) failing transaction from
///    `alice` actively charges subjective CPU and increments `failures_in_window` — proving
///    subjective billing was enabled during step 1.
#[test]
fn sb08_anti_griefing_unverified_auth_zero_bill_then_verified_failure_bills() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 3,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // Step 1a: Unsigned txs naming victim `alice` on API lane -> rejected with ZERO bill/failures.
    for nonce in 1..=5 {
        let unsigned = cluster.make_trx(alice, n("fail"), None, nonce, 1);
        let err = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&unsigned, None, &TestCluster::api_opts())
            .expect_err("unsigned tx must fail auth");
        assert!(
            !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
            "unsigned tx must fail auth, not subjective throttle: {err}"
        );
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // Step 1b: Wrong-signature txs (signed by bob_sk) naming victim `alice` -> ZERO bill/failures.
    for nonce in 10..=14 {
        let wrong_sig = cluster.make_trx(alice, n("fail"), Some(&cluster.bob_sk), nonce, 1);
        let err = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&wrong_sig, None, &TestCluster::api_opts())
            .expect_err("wrong-sig tx must fail auth");
        assert!(
            !matches!(err, ChainError::TxCpuUsageExceeded { .. }),
            "wrong-sig tx must fail auth, not subjective throttle: {err}"
        );
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);

    // Step 1c: Unsigned & wrong-sig txs naming `alice` during block production -> ZERO bill/failures.
    let unsigned_prod = cluster.make_trx(alice, n("fail"), None, 20, 1);
    let wrong_sig_prod = cluster.make_trx(alice, n("fail"), Some(&cluster.bob_sk), 21, 1);
    let produced = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![unsigned_prod, wrong_sig_prod],
    );
    assert_eq!(produced.rejected_transactions.len(), 2);
    assert!(produced.rejected_transactions.iter().all(|r| r.permanent));
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert_eq!(acct.subjective_cpu_bill_us, 0);
    assert_eq!(acct.failures_in_window, 0);

    // Step 2 (non-vacuous proof): Back-to-back on the SAME `alice` account, a properly signed
    // failing tx DOES charge subjective CPU and increment failures_in_window!
    let signed_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 30, 2);
    cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&signed_fail, None, &TestCluster::api_opts())
        .expect_err("WASM eosio_assert must fail");

    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let acct = snap.account.as_ref().unwrap();
    assert!(
        acct.subjective_cpu_bill_us >= 100,
        "verified failure must charge subjective CPU (>= min 100us), got {}",
        acct.subjective_cpu_bill_us
    );
    assert_eq!(acct.failures_in_window, 1);
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice),
        acct.subjective_cpu_bill_us
    );
}

/// Test #2: Verified failure billing + decay + max-failures throttle + permanent mempool drop
/// during block production + finite-CPU deduction exhaustion.
#[test]
fn verified_failure_billing_decay_max_failures_throttle_and_cpu_deduction() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 3,
            subjective_account_max_failures_window_size: 1,
            subjective_account_decay_time_minutes: 2,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");

    // Trigger 3 verified failures on pending block 101.
    for nonce in 1..=3 {
        let fail_tx = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fail_tx, None, &TestCluster::api_opts())
            .expect_err("failing action");
    }
    let snap = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    let initial_bill = snap.account.as_ref().unwrap().subjective_cpu_bill_us;
    assert!(initial_bill >= 300, "expected >= 300us, got {initial_bill}");
    assert_eq!(snap.account.as_ref().unwrap().failures_in_window, 3);
    assert!(snap.account.as_ref().unwrap().throttled);

    // 4th tx (even valid `ok`) is throttled with TxCpuUsageExceeded (3080004).
    let valid_tx = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 4, 1);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&valid_tx, None, &TestCluster::api_opts())
        .expect_err("throttled account must be rejected");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded (3080004), got {err}"
    );

    // During local block production for block 101, throttled candidate is dropped PERMANENTLY
    // from mempool so it doesn't re-run every block.
    let produced_101 = TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![valid_tx],
    );
    assert!(produced_101.included_trx_ids.is_empty());
    assert_eq!(produced_101.rejected_transactions.len(), 1);
    assert!(
        produced_101.rejected_transactions[0].permanent,
        "throttled account rejection during production must be permanent mempool drop"
    );
    assert!(
        produced_101.rejected_transactions[0]
            .reason
            .contains("tx_cpu_usage_exceeded"),
        "{}",
        produced_101.rejected_transactions[0].reason
    );

    // Advance 1 minute (120 slots @ 500ms) -> failure window (1 block) expired AND bill decayed ~50%.
    let slot_half = BlockSlot::new(cluster.genesis_slot.as_u32() + 1 + 120);
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        slot_half,
        vec![],
    );
    let half_bill = cluster.local_ctrl.subjective_cpu_bill_for_account(alice);
    assert!(
        half_bill > 0 && half_bill < initial_bill,
        "expected decayed bill in (0, {initial_bill}), got {half_bill}"
    );
    let snap_half = cluster.local_ctrl.subjective_billing_snapshot(Some(alice));
    assert_eq!(snap_half.account.as_ref().unwrap().failures_in_window, 0);
    assert!(!snap_half.account.as_ref().unwrap().throttled);

    // Advance another 1 minute (total >= 2 minutes) -> bill decays completely to 0 and table prunes.
    let slot_full = BlockSlot::new(slot_half.as_u32() + 120);
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        slot_full,
        vec![],
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);
    assert_eq!(
        cluster
            .local_ctrl
            .subjective_billing()
            .tracked_account_count(),
        0
    );

    // Finite-CPU subjective deduction test on `smallcpu` (avail ~17_280 us):
    // Raise max_failures so CPU deduction exhaustion triggers before failure throttle.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_account_max_failures: Some(500),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let smallcpu = n("smallcpu");
    let offset = slot_full.as_u32() - cluster.genesis_slot.as_u32() + 1;
    for nonce in 100..400 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 {
            break;
        }
        let f = cluster.make_trx(
            smallcpu,
            n("fail"),
            Some(&cluster.smallcpu_sk),
            nonce,
            offset,
        );
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&f, None, &TestCluster::api_opts());
    }
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280,
        "smallcpu should have accrued >= 17_280 us subjective bill"
    );
    let ok_small = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 500, offset);
    let err = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&ok_small, None, &TestCluster::api_opts())
        .expect_err("subjectively exhausted finite-CPU account must fail");
    assert!(
        matches!(err, ChainError::TxCpuUsageExceeded { .. }),
        "expected TxCpuUsageExceeded after subjective deduction, got {err}"
    );
}

/// Test #3: Per-account whitelist (`disable_subjective_account_billing`), lane toggles
/// (`disable_subjective_api_billing`, `disable_subjective_p2p_billing`), and master switch
/// (`disable_subjective_billing`).
#[test]
fn whitelists_and_lane_toggles_match_spring_semantics() {
    let mut cluster = TestCluster::new();
    let alice = n("alice");
    let bob = n("bob");

    // Default config: disable_subjective_api_billing = true, disable_subjective_p2p_billing = true,
    // disable_subjective_billing = false.
    let cfg = cluster.local_ctrl.subjective_billing_config();
    assert!(!cfg.disable_subjective_billing);
    assert!(cfg.disable_subjective_api_billing);
    assert!(cfg.disable_subjective_p2p_billing);

    // API lane skipped while disable_subjective_api_billing == true.
    let api_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 1, 1);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&api_fail, None, &TestCluster::api_opts());
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // P2P lane skipped while disable_subjective_p2p_billing == true.
    let p2p_fail = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 2, 1);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail, None, &TestCluster::p2p_opts());
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);

    // Producing lane STILL charges verified failures even when API & P2P billing are disabled!
    let prod_fail_alice = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 3, 1);
    let prod_fail_bob = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), 4, 1);
    // Exempt bob via `disable_subjective_account_billing`.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            add_exempt_accounts: vec![bob],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![prod_fail_alice, prod_fail_bob],
    );
    assert!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 100,
        "non-exempt alice must be billed during production"
    );
    assert_eq!(
        cluster.local_ctrl.subjective_cpu_bill_for_account(bob),
        0,
        "exempt bob must NOT be billed during production"
    );

    // Enable P2P billing -> P2P failures now charge alice, still skip exempt bob.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            disable_subjective_p2p_billing: Some(false),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let p2p_fail_a = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 10, 2);
    let p2p_fail_b = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), 11, 2);
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail_a, None, &TestCluster::p2p_opts());
    let _ = cluster
        .local_ctrl
        .push_transaction_speculative_with_options(&p2p_fail_b, None, &TestCluster::p2p_opts());
    assert!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice) >= 100);
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(bob), 0);

    // Master kill switch `disable_subjective_billing = true` disables all charging & reporting.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            disable_subjective_billing: Some(true),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    let prod_fail_disabled = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), 12, 2);
    TestCluster::produce_on(
        &mut cluster.local_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 2),
        vec![prod_fail_disabled],
    );
    assert_eq!(cluster.local_ctrl.subjective_cpu_bill_for_account(alice), 0);
}

/// Test #4 (Live Update Preservation):
/// Accrue subjective bills on accounts A (`alice`) and B (`bob`); add account C (`carol`) to
/// `disable_subjective_account_billing`, toggle settings, and clear ONLY A -> verify B's accrued
/// subjective CPU bill and failure count are 100% preserved!
#[test]
fn live_update_preserves_unrelated_accounts_bills_and_failure_counts() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 5,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");
    let bob = n("bob");
    let carol = n("carol");

    for nonce in 1..=2 {
        let fa = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        let fb = cluster.make_trx(bob, n("fail"), Some(&cluster.bob_sk), nonce + 10, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fa, None, &TestCluster::api_opts());
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fb, None, &TestCluster::api_opts());
    }

    let bob_before = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(bob))
        .account
        .unwrap();
    assert!(bob_before.subjective_cpu_bill_us >= 200);
    assert_eq!(bob_before.failures_in_window, 2);

    // Live update: add carol exemption, adjust leeway & max_failures, selectively clear alice.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            add_exempt_accounts: vec![carol],
            subjective_cpu_leeway_us: Some(50_000),
            subjective_account_max_failures: Some(4),
            clear_accounts: vec![alice],
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

    // Alice cleared, Carol exempt, Bob 100% preserved!
    let alice_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(alice))
        .account
        .unwrap();
    assert_eq!(alice_after.subjective_cpu_bill_us, 0);
    assert_eq!(alice_after.failures_in_window, 0);

    let carol_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(carol))
        .account
        .unwrap();
    assert!(carol_after.exempt);

    let bob_after = cluster
        .local_ctrl
        .subjective_billing_snapshot(Some(bob))
        .account
        .unwrap();
    assert_eq!(
        bob_after.subjective_cpu_bill_us,
        bob_before.subjective_cpu_bill_us
    );
    assert_eq!(bob_after.failures_in_window, bob_before.failures_in_window);
}

/// Test #5 (Consensus Safety & Read Isolation):
/// A peer-received block (and fork switch / replay) containing transactions from accounts that are
/// subjectively throttled AND subjectively CPU-exhausted locally MUST still validate and commit
/// cleanly with identical `action_mroot`, and read-only transactions + `get_account_info` remain
/// completely unaffected.
#[test]
fn consensus_safety_peer_block_fork_switch_and_read_isolation() {
    let mut cluster = TestCluster::new();
    cluster
        .local_ctrl
        .set_subjective_billing_config(SubjectiveBillingConfig {
            disable_subjective_api_billing: false,
            subjective_account_max_failures: 3,
            ..SubjectiveBillingConfig::default()
        })
        .unwrap();

    let alice = n("alice");
    let smallcpu = n("smallcpu");

    // Throttle `alice` (3 verified failures) and exhaust `smallcpu` subjectively on `local_ctrl`.
    for nonce in 1..=3 {
        let fa = cluster.make_trx(alice, n("fail"), Some(&cluster.alice_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fa, None, &TestCluster::api_opts());
    }
    // Exhaust `smallcpu` subjectively on `local_ctrl` (with high max_failures first), then restore max_failures = 3.
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_account_max_failures: Some(500),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();
    for nonce in 10..300 {
        if cluster.local_ctrl.subjective_cpu_bill_for_account(smallcpu) >= 17_280 {
            break;
        }
        let fs = cluster.make_trx(smallcpu, n("fail"), Some(&cluster.smallcpu_sk), nonce, 1);
        let _ = cluster
            .local_ctrl
            .push_transaction_speculative_with_options(&fs, None, &TestCluster::api_opts());
    }
    cluster
        .local_ctrl
        .update_subjective_billing(&SubjectiveBillingUpdate {
            subjective_account_max_failures: Some(3),
            ..SubjectiveBillingUpdate::default()
        })
        .unwrap();

    // Confirm both are rejected locally on speculative admission.
    let valid_alice = cluster.make_trx(alice, n("ok"), Some(&cluster.alice_sk), 50, 1);
    let valid_small = cluster.make_trx(smallcpu, n("ok"), Some(&cluster.smallcpu_sk), 51, 1);
    assert!(matches!(
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(
                &valid_alice,
                None,
                &TestCluster::api_opts()
            ),
        Err(ChainError::TxCpuUsageExceeded { .. })
    ));
    assert!(matches!(
        cluster
            .local_ctrl
            .push_transaction_speculative_with_options(
                &valid_small,
                None,
                &TestCluster::api_opts()
            ),
        Err(ChainError::TxCpuUsageExceeded { .. })
    ));

    // Read isolation: read-only transaction & get_account_info are completely unaffected!
    let ro_trx = {
        let mut t = cluster
            .make_trx(alice, n("ok"), None, 52, 1)
            .unpack_transaction()
            .unwrap();
        t.actions[0].authorization.clear();
        let stx = SignedTransaction {
            transaction: t,
            signatures: vec![],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    };
    cluster
        .local_ctrl
        .push_transaction_speculative(&ro_trx, true)
        .expect("read-only transaction must bypass subjective billing");
    let acct_info = cluster
        .local_ctrl
        .get_account_info(alice)
        .unwrap()
        .expect("alice account info");
    assert_eq!(acct_info.account_name, alice);

    // Policy-free peer produces block 101 containing BOTH `valid_alice` and `valid_small`.
    let peer_block_101 = TestCluster::produce_on(
        &mut cluster.peer_ctrl,
        &cluster.producer_signer,
        BlockSlot::new(cluster.genesis_slot.as_u32() + 1),
        vec![valid_alice.clone(), valid_small.clone()],
    );
    assert_eq!(peer_block_101.included_trx_ids.len(), 2);

    // Local node (with both accounts throttled & exhausted!) MUST apply the peer block cleanly
    // with exact consensus equivalence (`action_mroot`).
    let applied_101 = cluster
        .local_ctrl
        .apply_block_detailed(&peer_block_101.raw_signed_block)
        .expect("peer block must bypass subjective billing");
    assert_eq!(applied_101.outcome.transactions_applied, 2);
    assert_eq!(
        applied_101.outcome.action_mroot,
        peer_block_101.detailed.outcome.action_mroot
    );

    // Fork switch / replay test: pop head block 101 and re-apply the same block -> still commits!
    cluster
        .local_ctrl
        .pop_head_block()
        .expect("pop head block for fork switch");
    assert_eq!(
        cluster.local_ctrl.head().block_num,
        cluster.genesis_block_num
    );
    let reapplied_101 = cluster
        .local_ctrl
        .apply_block_detailed(&peer_block_101.raw_signed_block)
        .expect("fork switch / replay must bypass subjective billing");
    assert_eq!(
        reapplied_101.outcome.action_mroot,
        peer_block_101.detailed.outcome.action_mroot
    );
}
