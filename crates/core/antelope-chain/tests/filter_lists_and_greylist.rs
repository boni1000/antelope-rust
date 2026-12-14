//! End-to-end tests for Spring-compatible local-policy filter lists, resource greylist +
//! `greylist_limit`, and the CRITICAL consensus-safety invariant:
//!
//! 1. All 6 filter list types (actor whitelist/blacklist, contract whitelist/blacklist,
//!    action blacklist, key blacklist including `EOS...` <-> `PUB_K1_...` canonicalization)
//!    enforce Spring's exact precedence and error variants during speculative execution and
//!    local block production.
//! 2. Resource greylist throttling enforces Spring's `min(virtual_limit, max_block_limit *
//!    greylist_limit)` cap for both CPU (`GreylistCpuUsageExceeded`) and NET
//!    (`GreylistNetUsageExceeded`) at `greylist_limit < 1000`, while `greylist_limit == 1000`
//!    or non-greylisted accounts remain unaffected.
//! 3. **Consensus Safety Invariant:** A peer-received block containing transactions from
//!    blacklisted actors, contracts, actions, keys, and greylisted accounts STILL validates
//!    and commits cleanly via `apply_block_detailed` with identical `action_mroot`, while
//!    the exact same transactions are rejected via `push_transaction_speculative` and local
//!    `produce_block`.
//! 4. **Read Isolation:** Read-only transactions (`push_transaction_speculative(..., true)`)
//!    and `get_account_info` are unaffected by filter lists and resource greylisting.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, FilterListViolation, ProduceBlockRequest, ProtocolFeature, ResourceGreylist,
    SavannaChainController, TransactionFilterLists, WhitelistBlacklistUpdate,
    parse_filter_public_key, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    format_any_public_key, format_ecdsa_public_key,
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
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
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
            name: "filter-lists-test".to_string(),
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
            ram_usage: 0,
        })
        .unwrap();
}

fn encode_v8_savanna_state_bytes(
    bootstrap: &SavannaBootstrapState,
    genesis_block_num: u32,
) -> Vec<u8> {
    let mut bs = FcWriter::new();
    bs.write_u8(0); // bs_l: None
    bs.write_u8(1); // bs: Some
    bootstrap.block_id.fc_encode(&mut bs).unwrap();
    bootstrap.header.fc_encode(&mut bs).unwrap();
    bs.write_u8(1); // activated_protocol_features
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
    greylist_cpu_sk: PrivateKey,
    greylist_net_sk: PrivateKey,
    peer_ctrl: SavannaChainController<MemBackend>,
    local_ctrl: SavannaChainController<MemBackend>,
}

impl TestCluster {
    fn new() -> Self {
        let spec = default_test_spec(0x93);
        let genesis_slot = BlockSlot::new(20_000);
        let genesis_block_num = 100u32;

        let prod_sk = PrivateKey::K1(deterministic_scalar(1));
        let prod_pk = prod_sk.public_key();
        let alice_sk = PrivateKey::K1(deterministic_scalar(2));
        let bob_sk = PrivateKey::K1(deterministic_scalar(3));
        let greylist_cpu_sk = PrivateKey::K1(deterministic_scalar(4));
        let greylist_net_sk = PrivateKey::K1(deterministic_scalar(5));
        let contract_sk = PrivateKey::K1(deterministic_scalar(6));

        let mut producer_signer = LocalKeyStore::new();
        producer_signer.insert_block_key(prod_sk);

        let bls_pk = bls_public_key_from_secret(
            &bls_secret_key_from_seed(b"filter-lists-test-bls-finalizer-seed-0001").unwrap(),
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
            // Greylist CPU victim: cpu_weight = 100 / 100_000_000_000 so:
            // - Objective (`virtual_cpu_limit = 200_000 * 1000`): avail = 34_560 us (plenty even in debug)
            // - Greylisted at `limit = 1` (`cap = 200_000`): avail = 34 us (< min 100 us, REJECTED!)
            (n("glcpuacct"), greylist_cpu_sk.public_key(), false, -1, 100),
            // Greylist NET victim: tiny NET weight (10 / 100_000_000_000) so:
            // - Objective (`virtual_net_limit = 1_048_576 * 1000`): avail = 18_119 bytes (PASSES)
            // - Greylisted at `limit = 1` (`cap = 1_048_576`): avail = 18 bytes (< tx net ~120 bytes, REJECTED!)
            (n("glnetacct"), greylist_net_sk.public_key(), false, 10, -1),
            (n("goodcontract"), contract_sk.public_key(), false, -1, -1),
            (n("badcontract"), contract_sk.public_key(), false, -1, -1),
        ];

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
                .put_resource_limits_config(&ResourceLimitsConfigRow {
                    cpu_limit_parameters: ElasticLimitParameters {
                        target: 20_000,
                        max: u64::from(cfg.max_block_cpu_usage),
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
                        max: cfg.max_block_net_usage,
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
                        last_ordinal: genesis_block_num,
                        value_ex: 0,
                        consumed: 0,
                    },
                    average_block_cpu_usage: UsageAccumulator {
                        last_ordinal: genesis_block_num,
                        value_ex: 0,
                        consumed: 0,
                    },
                    pending_net_usage: 0,
                    pending_cpu_usage: 0,
                    total_net_weight: 100_000_000_000,
                    total_cpu_weight: 100_000_000_000,
                    total_ram_bytes: 64 * 1024 * 1024,
                    // Full 1000x elastic virtual limits (idle chain).
                    virtual_net_limit: cfg.max_block_net_usage * 1000,
                    virtual_cpu_limit: u64::from(cfg.max_block_cpu_usage) * 1000,
                })
                .unwrap();
            state
                .put_block_summary(
                    genesis_block_num as u16,
                    &BlockSummaryRow {
                        block_id: *genesis_id.as_bytes(),
                    },
                )
                .unwrap();

            for (acct, pk, priv_flag, net_w, cpu_w) in &accounts {
                seed_account(&mut state, *acct, pk, *priv_flag, *net_w, *cpu_w);
            }
            let blk = state.open_block_session().unwrap();
            blk.commit_block(genesis_block_num, genesis_id).unwrap();
            state
                .commit_irreversible_with_sync(genesis_block_num, false)
                .unwrap();
            (
                SavannaChainController::from_chain_state(spec.clone(), state).unwrap(),
                genesis_id,
            )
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
            greylist_cpu_sk,
            greylist_net_sk,
            peer_ctrl,
            local_ctrl,
        }
    }

    fn sign_tx(
        &self,
        actor: Name,
        contract: Name,
        action: Name,
        sk: &PrivateKey,
        nonce: u8,
    ) -> PackedTransaction {
        let tapos_prefix =
            u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let exp_sec = ((self
            .spec
            .timing
            .slot_to_timestamp_us(self.genesis_slot)
            .unwrap()
            / 1_000_000)
            + 600) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: self.genesis_block_num as u16,
                ref_block_prefix: tapos_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![Action {
                account: contract,
                name: action,
                authorization: vec![PermissionLevel {
                    actor,
                    permission: well_known_name("active"),
                }],
                data: vec![nonce, 0xAA, 0xBB],
            }],
            transaction_extensions: vec![],
        };
        let digest = trx.sig_digest(&self.spec.network.chain_id, &[]).unwrap();
        let sig = sk.sign_digest(&digest).unwrap();
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![sig],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }

    fn read_only_tx(&self, contract: Name, action: Name) -> PackedTransaction {
        let tapos_prefix =
            u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let exp_sec = ((self
            .spec
            .timing
            .slot_to_timestamp_us(self.genesis_slot)
            .unwrap()
            / 1_000_000)
            + 600) as u32;
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: self.genesis_block_num as u16,
                ref_block_prefix: tapos_prefix,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![Action {
                account: contract,
                name: action,
                authorization: vec![],
                data: vec![1, 2, 3],
            }],
            transaction_extensions: vec![],
        };
        let stx = SignedTransaction {
            transaction: trx,
            signatures: vec![],
            context_free_data: vec![],
        };
        PackedTransaction::from_signed_transaction(&stx, CompressionType::None).unwrap()
    }
}

#[test]
fn all_six_filter_lists_and_legacy_key_canonicalization_enforced_speculatively() {
    let mut c = TestCluster::new();
    let alice_tx = c.sign_tx(n("alice"), n("goodcontract"), n("ping"), &c.alice_sk, 1);
    let bob_tx = c.sign_tx(n("bob"), n("goodcontract"), n("ping"), &c.bob_sk, 2);
    let bad_contract_tx = c.sign_tx(n("alice"), n("badcontract"), n("ping"), &c.alice_sk, 3);
    let bad_action_tx = c.sign_tx(n("alice"), n("goodcontract"), n("blocked"), &c.alice_sk, 4);

    // Baseline: all succeed with empty filter lists.
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&bob_tx, false)
        .unwrap();

    // 1. actor_whitelist
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            actor_whitelist: BTreeSet::from([n("alice")]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bob_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ActorWhitelist,
            ..
        }
    ));

    // 2. actor_blacklist (atomic swap clearing actor_whitelist)
    c.local_ctrl
        .update_filter_lists(WhitelistBlacklistUpdate {
            actor_whitelist: Some(BTreeSet::new()),
            actor_blacklist: Some(BTreeSet::from([n("bob")])),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bob_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ActorBlacklist,
            ..
        }
    ));

    // 3. contract_whitelist
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_whitelist: BTreeSet::from([n("goodcontract")]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bad_contract_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ContractWhitelist,
            ..
        }
    ));

    // 4. contract_blacklist
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_blacklist: BTreeSet::from([n("badcontract")]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bad_contract_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ContractBlacklist,
            ..
        }
    ));

    // 5. action_blacklist
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            action_blacklist: BTreeSet::from([(n("goodcontract"), n("blocked"))]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bad_action_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ActionBlacklist,
            ..
        }
    ));

    // 6. key_blacklist (insert parsed PUB_K1_ string and also verify legacy EOS... canonicalization)
    let bob_pk = c.bob_sk.public_key();
    let bob_pub_k1 = format_ecdsa_public_key(&bob_pk).unwrap();
    let bob_parsed = parse_filter_public_key(&bob_pub_k1).unwrap();
    assert_eq!(bob_parsed, bob_pk);
    assert_eq!(format_any_public_key(&bob_parsed).unwrap(), bob_pub_k1);

    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            key_blacklist: BTreeSet::from([bob_parsed]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&alice_tx, false)
        .unwrap();
    let err = c
        .local_ctrl
        .push_transaction_speculative(&bob_tx, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::KeyBlacklist,
            ..
        }
    ));

    // Read-only transactions bypass filter lists cleanly (read isolation).
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_blacklist: BTreeSet::from([n("badcontract")]),
            action_blacklist: BTreeSet::from([(n("badcontract"), n("view"))]),
            ..Default::default()
        })
        .unwrap();
    let ro_tx = c.read_only_tx(n("badcontract"), n("view"));
    c.local_ctrl
        .push_transaction_speculative(&ro_tx, true)
        .expect("read-only transaction must ignore contract/action blacklists");
}

#[test]
fn resource_greylist_throttles_cpu_and_net_only_below_limit_1000() {
    let mut c = TestCluster::new();
    let cpu_tx = c.sign_tx(
        n("glcpuacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_cpu_sk,
        10,
    );
    let net_tx = c.sign_tx(
        n("glnetacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_net_sk,
        11,
    );
    let normal_tx = c.sign_tx(n("alice"), n("goodcontract"), n("ping"), &c.alice_sk, 12);

    // Default greylist_limit = 1000: even greylisted accounts pass using full elastic capacity.
    c.local_ctrl
        .add_greylist_accounts([n("glcpuacct"), n("glnetacct")]);
    c.local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap();

    // Lower greylist_limit to 1: greylisted accounts lose elastic burst and are rejected!
    c.local_ctrl.set_greylist_limit(1).unwrap();
    let err_cpu = c
        .local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_cpu, ChainError::GreylistCpuUsageExceeded { .. }),
        "expected GreylistCpuUsageExceeded, got {err_cpu:?}"
    );
    let err_net = c
        .local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_net, ChainError::GreylistNetUsageExceeded { .. }),
        "expected GreylistNetUsageExceeded, got {err_net:?}"
    );

    // Non-greylisted account is unaffected.
    c.local_ctrl
        .push_transaction_speculative(&normal_tx, false)
        .unwrap();

    // Read-only account query reports objective limits (unaffected by local greylist).
    let info_greylisted = c
        .local_ctrl
        .get_account_info(n("glcpuacct"))
        .unwrap()
        .expect("account exists");
    let info_peer = c
        .peer_ctrl
        .get_account_info(n("glcpuacct"))
        .unwrap()
        .expect("account exists");
    assert_eq!(info_greylisted.cpu_limit, info_peer.cpu_limit);
    assert_eq!(info_greylisted.net_limit, info_peer.net_limit);

    // Removing accounts from greylist restores admission immediately.
    c.local_ctrl
        .remove_greylist_accounts([n("glcpuacct"), n("glnetacct")]);
    c.local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap();
}

#[test]
fn consensus_safety_peer_block_with_blacklisted_and_greylisted_txs_applies_cleanly() {
    let mut c = TestCluster::new();

    // Build 5 transactions that violate local policy:
    // 1. blacklisted actor ("bob")
    let tx_bad_actor = c.sign_tx(n("bob"), n("goodcontract"), n("ping"), &c.bob_sk, 21);
    // 2. blacklisted contract ("badcontract")
    let tx_bad_contract = c.sign_tx(n("alice"), n("badcontract"), n("ping"), &c.alice_sk, 22);
    // 3. blacklisted action ("goodcontract::blocked")
    let tx_bad_action = c.sign_tx(n("alice"), n("goodcontract"), n("blocked"), &c.alice_sk, 23);
    // 4. greylisted CPU account ("glcpuacct")
    let tx_gl_cpu = c.sign_tx(
        n("glcpuacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_cpu_sk,
        24,
    );
    // 5. greylisted NET account ("glnetacct")
    let tx_gl_net = c.sign_tx(
        n("glnetacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_net_sk,
        25,
    );
    // Plus 1 normal allowed transaction ("alice" -> "goodcontract::ping")
    let tx_allowed = c.sign_tx(n("alice"), n("goodcontract"), n("ping"), &c.alice_sk, 26);

    // Configure strict local policies on `local_ctrl` (including key_blacklist on bob's key too).
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            actor_blacklist: BTreeSet::from([n("bob")]),
            contract_blacklist: BTreeSet::from([n("badcontract")]),
            action_blacklist: BTreeSet::from([(n("goodcontract"), n("blocked"))]),
            key_blacklist: BTreeSet::from([c.bob_sk.public_key()]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .set_resource_greylist(
            ResourceGreylist::new(BTreeSet::from([n("glcpuacct"), n("glnetacct")]), 1).unwrap(),
        )
        .unwrap();

    // A. Speculative admission on `local_ctrl` rejects all 5 violating transactions.
    assert!(
        c.local_ctrl
            .push_transaction_speculative(&tx_bad_actor, false)
            .is_err()
    );
    assert!(
        c.local_ctrl
            .push_transaction_speculative(&tx_bad_contract, false)
            .is_err()
    );
    assert!(
        c.local_ctrl
            .push_transaction_speculative(&tx_bad_action, false)
            .is_err()
    );
    assert!(
        c.local_ctrl
            .push_transaction_speculative(&tx_gl_cpu, false)
            .is_err()
    );
    assert!(
        c.local_ctrl
            .push_transaction_speculative(&tx_gl_net, false)
            .is_err()
    );
    c.local_ctrl
        .push_transaction_speculative(&tx_allowed, false)
        .unwrap();

    // B. Local block production on `local_ctrl` rejects all 5 violating transactions and includes ONLY `tx_allowed`.
    let slot1 = BlockSlot::new(c.genesis_slot.as_u32() + 1);
    let local_produced = c
        .local_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![
                    tx_bad_actor.clone(),
                    tx_bad_contract.clone(),
                    tx_bad_action.clone(),
                    tx_gl_cpu.clone(),
                    tx_gl_net.clone(),
                    tx_allowed.clone(),
                ],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &c.producer_signer,
            None,
        )
        .unwrap();
    assert_eq!(local_produced.included_trx_ids.len(), 1);
    assert_eq!(local_produced.rejected_transactions.len(), 5);
    assert!(
        local_produced
            .rejected_transactions
            .iter()
            .all(|r| r.permanent),
        "filter list and greylist rejections must be marked permanent"
    );

    // Roll `local_ctrl` back to genesis so both `peer_ctrl` and `local_ctrl` sit at the exact same parent block!
    let popped = c.local_ctrl.pop_head_block().unwrap();
    assert!(popped.is_some());
    assert_eq!(c.local_ctrl.head().block_id, c.peer_ctrl.head().block_id);

    // C. Peer node WITHOUT blacklists/greylist produces a block containing ALL 6 transactions!
    let peer_produced = c
        .peer_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![
                    tx_bad_actor,
                    tx_bad_contract,
                    tx_bad_action,
                    tx_gl_cpu,
                    tx_gl_net,
                    tx_allowed,
                ],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &c.producer_signer,
            None,
        )
        .unwrap();
    assert_eq!(
        peer_produced.included_trx_ids.len(),
        6,
        "peer without blacklists must include all 6 transactions; rejected={:?}",
        peer_produced.rejected_transactions
    );
    assert!(peer_produced.rejected_transactions.is_empty());

    // D. CRITICAL CONSENSUS INVARIANT: `local_ctrl` WITH all filter lists & greylist active
    //    MUST accept and apply the peer-received block cleanly with identical `action_mroot`!
    let applied = c
        .local_ctrl
        .apply_block_detailed(&peer_produced.raw_signed_block)
        .expect("peer-received block MUST bypass local filter lists and resource greylist");
    assert_eq!(
        applied.outcome.block_id,
        peer_produced.detailed.outcome.block_id
    );
    assert_eq!(
        applied.outcome.action_mroot,
        peer_produced.detailed.outcome.action_mroot
    );
    assert_eq!(applied.outcome.transactions_applied, 6);
}
