//! End-to-end tests for Spring-compatible local-policy filter lists, resource greylist +
//! `greylist_limit`, and the CRITICAL consensus-safety invariant:
//!
//! 1. All 6 filter list types (actor whitelist/blacklist, contract whitelist/blacklist,
//!    action blacklist, key blacklist including `EOS...` <-> `PUB_K1_...` canonicalization)
//!    enforce Spring's exact semantics during speculative execution and local block production:
//!    - Simultaneous whitelist + blacklist is allowed, with non-empty whitelist taking precedence.
//!    - `contract_whitelist` / `contract_blacklist` apply ONLY to native handlers and receivers
//!      with deployed WASM code (`apply_context.cpp:86-104`), so codeless notification receivers
//!      (`require_recipient`) are NOT rejected.
//!    - `key_blacklist` applies to public keys written into authorities by `eosio::newaccount`
//!      and `eosio::updateauth` (`eosio_contract.cpp:56-60`), NOT to recovered signing keys.
//! 2. Resource greylist throttling enforces Spring's exact multiplier model
//!    (`transaction_context.cpp:688-692`, `resource_limits.cpp`):
//!    - Accounts in `resource_greylist` are always capped at multiplier `1` (even when
//!      `greylist_limit == 1000`).
//!    - Every other account is capped at `greylist_limit` whenever `greylist_limit < 1000`.
//!    - Exceeding the cap fails permanently with `GreylistNetUsageExceeded` (`3080007`) /
//!      `GreylistCpuUsageExceeded` (`3080008`).
//! 3. **Consensus Safety Invariant:** Peer-received blocks, fork switches, and block-log replay
//!    containing transactions from blacklisted actors, contracts, actions, authority keys, and
//!    greylisted accounts STILL validate and commit cleanly with identical `action_mroot`, while
//!    blocks produced under local policy also apply cleanly on policy-free peers.
//! 4. **Read Isolation:** Read-only transactions (`push_transaction_speculative(..., true)`)
//!    and `get_account_info` are unaffected by filter lists and resource greylisting.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, Authority, ChainController, ChainError, ChainPermissionRow,
    EOSIO_ACCOUNT, FilterListViolation, PermissionLevelWeight, ProduceBlockRequest,
    ProtocolFeature, ResourceGreylist, SavannaChainController, TransactionFilterLists,
    WhitelistBlacklistUpdate, parse_filter_public_key, put_chain_permission, well_known_name,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
    format_any_public_key, format_ecdsa_public_key, sha256,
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

fn key_plus_eosio_code_auth(pk: WirePublicKey, code_account: Name) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key: pk, weight: 1 }],
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: code_account,
                permission: well_known_name("eosio.code"),
            },
            weight: 1,
        }],
        waits: vec![],
    }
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

const NOOP_CONTRACT_WAT: &str = r#"
(module
  (func (export "apply") (param i64 i64 i64))
)
"#;

fn token_notifier_wat() -> String {
    let transfer_act = n("transfer").as_u64() as i64;
    let notify_coded_act = n("notifycoded").as_u64() as i64;
    let relay_act = n("relay").as_u64() as i64;
    let alice = n("alice").as_u64() as i64;
    let bob = n("bob").as_u64() as i64;
    let badcontract = n("badcontract").as_u64() as i64;
    format!(
        r#"
(module
  (import "env" "require_recipient" (func $require_recipient (param i64)))
  (import "env" "action_data_size" (func $action_data_size (result i32)))
  (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
  (import "env" "send_inline" (func $send_inline (param i32 i32)))
  (memory (export "memory") 1)
  (func (export "apply") (param $receiver i64) (param $code i64) (param $action i64)
    (local $sz i32)
    (if (i64.eq (local.get $action) (i64.const {transfer_act}))
      (then
        (call $require_recipient (i64.const {alice}))
        (call $require_recipient (i64.const {bob}))
        (return)
      )
    )
    (if (i64.eq (local.get $action) (i64.const {notify_coded_act}))
      (then
        (call $require_recipient (i64.const {badcontract}))
        (return)
      )
    )
    (if (i64.eq (local.get $action) (i64.const {relay_act}))
      (then
        (local.set $sz (call $action_data_size))
        (drop (call $read_action_data (i32.const 0) (local.get $sz)))
        (call $send_inline (i32.const 0) (local.get $sz))
        (return)
      )
    )
  )
)
"#
    )
}

fn seed_account(
    state: &mut ChainState<MemBackend>,
    name: Name,
    pk: &WirePublicKey,
    delegate_code: Option<Name>,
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
    let active_auth = match delegate_code {
        Some(code_acct) => key_plus_eosio_code_auth(pk.clone(), code_acct),
        None => single_key_auth(pk.clone()),
    };
    put_chain_permission(
        state,
        &ChainPermissionRow {
            owner: name.as_u64(),
            name: well_known_name("active").as_u64(),
            parent: well_known_name("owner").as_u64(),
            last_updated: 0,
            last_used: 0,
            auth: active_auth,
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
    other_cpu_sk: PrivateKey,
    blacklisted_target_sk: PrivateKey,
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
        let other_cpu_sk = PrivateKey::K1(deterministic_scalar(7));
        let blacklisted_target_sk = PrivateKey::K1(deterministic_scalar(8));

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

        let token_acct = n("eosio.token");
        let accounts: Vec<(Name, WirePublicKey, Option<Name>, bool, i64, i64)> = vec![
            (EOSIO_ACCOUNT, prod_pk.clone(), None, true, -1, -1),
            (n("eosio.prods"), prod_pk.clone(), None, false, -1, -1),
            (n("proda"), prod_pk, None, false, -1, -1),
            // Codeless user accounts (delegate eosio.token@eosio.code for inline tests)
            (
                n("alice"),
                alice_sk.public_key(),
                Some(token_acct),
                false,
                -1,
                -1,
            ),
            (
                n("bob"),
                bob_sk.public_key(),
                Some(token_acct),
                false,
                -1,
                -1,
            ),
            // Greylist CPU victim: cpu_weight = 100 / 100_000_000_000 so:
            // - Objective (`virtual_cpu_limit = 200_000 * 1000`): avail = 34_560 us
            // - Multiplier 1 (`cap = 200_000`): avail = 34 us (< min 100 us, REJECTED!)
            (
                n("glcpuacct"),
                greylist_cpu_sk.public_key(),
                None,
                false,
                -1,
                100,
            ),
            // Identical weight non-greylisted peer to test `greylist_limit < 1000` vs `resource_greylist`
            (
                n("othercpuacct"),
                other_cpu_sk.public_key(),
                None,
                false,
                -1,
                100,
            ),
            // Greylist NET victim: tiny NET weight (10 / 100_000_000_000) so:
            // - Objective (`virtual_net_limit = 1_048_576 * 1000`): avail = 18_119 bytes (PASSES)
            // - Multiplier 1 (`cap = 1_048_576`): avail = 18 bytes (< tx net ~120 bytes, REJECTED!)
            (
                n("glnetacct"),
                greylist_net_sk.public_key(),
                None,
                false,
                10,
                -1,
            ),
            // Contracts with deployed WASM code
            (token_acct, contract_sk.public_key(), None, false, -1, -1),
            (
                n("goodcontract"),
                contract_sk.public_key(),
                None,
                false,
                -1,
                -1,
            ),
            (
                n("badcontract"),
                contract_sk.public_key(),
                None,
                false,
                -1,
                -1,
            ),
        ];

        let token_wat = token_notifier_wat();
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

            for (acct, pk, delegate, priv_flag, net_w, cpu_w) in &accounts {
                seed_account(&mut state, *acct, pk, *delegate, *priv_flag, *net_w, *cpu_w);
            }
            // Deploy WASM code ONLY on contract accounts (`eosio.token`, `goodcontract`, `badcontract`);
            // leave user accounts (`alice`, `bob`, etc.) strictly codeless (`code_hash == 0`).
            deploy_wat(&mut state, token_acct, &token_wat, genesis_block_num);
            deploy_wat(
                &mut state,
                n("goodcontract"),
                NOOP_CONTRACT_WAT,
                genesis_block_num,
            );
            deploy_wat(
                &mut state,
                n("badcontract"),
                NOOP_CONTRACT_WAT,
                genesis_block_num,
            );

            let blk = state.open_block_session().unwrap();
            blk.commit_block(genesis_block_num, genesis_id).unwrap();
            state
                .commit_irreversible_with_sync(genesis_block_num, false)
                .unwrap();
            let mut ctrl = SavannaChainController::from_chain_state(spec.clone(), state).unwrap();
            // The default wall-clock limit for one transaction is 30 ms. A debug build on a busy CI
            // runner can exceed that for an ordinary transaction, which then fails or is left out of the
            // block (issue #164). Tests here that are about deadlines set their own in the request; for
            // the rest, only the chain's own `max_transaction_cpu_usage` should apply.
            ctrl.set_max_transaction_time_us(30_000_000);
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
            greylist_cpu_sk,
            greylist_net_sk,
            other_cpu_sk,
            blacklisted_target_sk,
            peer_ctrl,
            local_ctrl,
        }
    }

    fn sign_action(
        &self,
        action: Action,
        sk: &PrivateKey,
        exp_offset_sec: u32,
    ) -> PackedTransaction {
        let tapos_prefix =
            u32::from_le_bytes(self.genesis_id.as_bytes()[8..12].try_into().unwrap());
        let exp_sec = ((self
            .spec
            .timing
            .slot_to_timestamp_us(self.genesis_slot)
            .unwrap()
            / 1_000_000)
            + i64::from(exp_offset_sec)) as u32;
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
            actions: vec![action],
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

    fn sign_tx(
        &self,
        actor: Name,
        contract: Name,
        action: Name,
        sk: &PrivateKey,
        nonce: u8,
    ) -> PackedTransaction {
        self.sign_action(
            Action {
                account: contract,
                name: action,
                authorization: vec![PermissionLevel {
                    actor,
                    permission: well_known_name("active"),
                }],
                data: vec![nonce, 0xAA, 0xBB],
            },
            sk,
            600,
        )
    }

    fn sign_newaccount(
        &self,
        creator: Name,
        new_name: Name,
        owner_pk: WirePublicKey,
        active_pk: WirePublicKey,
        creator_sk: &PrivateKey,
        exp_offset_sec: u32,
    ) -> PackedTransaction {
        let mut w = FcWriter::new();
        creator.fc_encode(&mut w).unwrap();
        new_name.fc_encode(&mut w).unwrap();
        single_key_auth(owner_pk).fc_encode(&mut w).unwrap();
        single_key_auth(active_pk).fc_encode(&mut w).unwrap();
        self.sign_action(
            Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: creator,
                    permission: well_known_name("active"),
                }],
                data: w.into_bytes(),
            },
            creator_sk,
            exp_offset_sec,
        )
    }

    fn sign_updateauth(
        &self,
        account: Name,
        permission: Name,
        parent: Name,
        new_pk: WirePublicKey,
        signer_sk: &PrivateKey,
        exp_offset_sec: u32,
    ) -> PackedTransaction {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        permission.fc_encode(&mut w).unwrap();
        parent.fc_encode(&mut w).unwrap();
        single_key_auth(new_pk).fc_encode(&mut w).unwrap();
        self.sign_action(
            Action {
                account: EOSIO_ACCOUNT,
                name: well_known_name("updateauth"),
                authorization: vec![PermissionLevel {
                    actor: account,
                    permission: well_known_name("active"),
                }],
                data: w.into_bytes(),
            },
            signer_sk,
            exp_offset_sec,
        )
    }

    fn sign_relay_inline(
        &self,
        outer_actor: Name,
        outer_sk: &PrivateKey,
        inline_action: Action,
        exp_offset_sec: u32,
    ) -> PackedTransaction {
        let mut w = FcWriter::new();
        inline_action.fc_encode(&mut w).unwrap();
        self.sign_action(
            Action {
                account: n("eosio.token"),
                name: n("relay"),
                authorization: vec![PermissionLevel {
                    actor: outer_actor,
                    permission: well_known_name("active"),
                }],
                data: w.into_bytes(),
            },
            outer_sk,
            exp_offset_sec,
        )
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
fn all_six_filter_lists_key_blacklist_on_authorities_and_read_only_bypass() {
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

    // 1. actor_whitelist + simultaneous actor_blacklist (Spring: whitelist takes precedence)
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            actor_whitelist: BTreeSet::from([n("alice")]),
            actor_blacklist: BTreeSet::from([n("alice"), n("bob")]),
            ..Default::default()
        })
        .unwrap();
    // alice is allowed because actor_whitelist takes precedence over actor_blacklist!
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

    // 2. actor_blacklist (clearing actor_whitelist activates actor_blacklist)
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

    // 3. contract_whitelist + simultaneous contract_blacklist (whitelist wins on coded contracts)
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_whitelist: BTreeSet::from([n("goodcontract")]),
            contract_blacklist: BTreeSet::from([n("goodcontract"), n("badcontract")]),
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

    // 6. key_blacklist (Spring eosio_contract.cpp:56-60):
    //    Checked on public keys written into authorities by `eosio::newaccount` / `eosio::updateauth`,
    //    NEVER on recovered signing keys! Also verify legacy EOS... <-> PUB_K1_... canonicalization.
    let bad_pk = c.blacklisted_target_sk.public_key();
    let bad_pub_k1 = format_ecdsa_public_key(&bad_pk).unwrap();
    let bad_parsed = parse_filter_public_key(&bad_pub_k1).unwrap();
    assert_eq!(bad_parsed, bad_pk);
    assert_eq!(format_any_public_key(&bad_parsed).unwrap(), bad_pub_k1);

    let eos_genesis_str = "EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV";
    let eos_genesis_pk = parse_filter_public_key(eos_genesis_str).unwrap();

    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            key_blacklist: BTreeSet::from([
                c.bob_sk.public_key(),
                bad_parsed,
                eos_genesis_pk.clone(),
            ]),
            ..Default::default()
        })
        .unwrap();

    // Signing an ordinary transaction WITH bob's blacklisted key MUST STILL SUCCEED!
    c.local_ctrl
        .push_transaction_speculative(&bob_tx, false)
        .expect("Spring key_blacklist must NOT reject recovered signing keys");

    // `eosio::newaccount` writing a blacklisted key into `owner` or `active` MUST be rejected!
    let newacct_bad_owner = c.sign_newaccount(
        n("alice"),
        n("newacct1"),
        bad_pk.clone(),
        c.alice_sk.public_key(),
        &c.alice_sk,
        610,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&newacct_bad_owner, false)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ChainError::FilterListRejected {
                kind: FilterListViolation::KeyBlacklist,
                ..
            }
        ),
        "expected KeyBlacklist on newaccount owner, got {err:?}"
    );

    // Canonicalization: key added in `EOS...` form blocks writing the identical key in `newaccount`!
    let newacct_bad_active_eos = c.sign_newaccount(
        n("alice"),
        n("newacct2"),
        c.alice_sk.public_key(),
        eos_genesis_pk,
        &c.alice_sk,
        611,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&newacct_bad_active_eos, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::KeyBlacklist,
            ..
        }
    ));

    // `eosio::updateauth` writing a blacklisted key into `active` MUST be rejected!
    let updateauth_bad = c.sign_updateauth(
        n("alice"),
        well_known_name("active"),
        well_known_name("owner"),
        bad_pk,
        &c.alice_sk,
        612,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&updateauth_bad, false)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ChainError::FilterListRejected {
                kind: FilterListViolation::KeyBlacklist,
                ..
            }
        ),
        "expected KeyBlacklist on updateauth, got {err:?}"
    );

    // Non-blacklisted key in `newaccount` and `updateauth` succeeds cleanly!
    let newacct_ok = c.sign_newaccount(
        n("alice"),
        n("newacct3"),
        c.alice_sk.public_key(),
        c.alice_sk.public_key(),
        &c.alice_sk,
        613,
    );
    c.local_ctrl
        .push_transaction_speculative(&newacct_ok, false)
        .unwrap();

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
fn contract_whitelist_allows_codeless_notifications_and_checks_coded_and_inline_actions() {
    let mut c = TestCluster::new();

    // Whitelist ONLY `eosio` and `eosio.token` (alice, bob, goodcontract, badcontract NOT listed).
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_whitelist: BTreeSet::from([EOSIO_ACCOUNT, n("eosio.token")]),
            ..Default::default()
        })
        .unwrap();

    // 1. `eosio.token::transfer` calls `require_recipient(alice)` and `require_recipient(bob)`.
    //    Because `alice` and `bob` have NO deployed code (`code_hash == 0`), Spring MUST ACCEPT this!
    let transfer_tx = c.sign_tx(n("alice"), n("eosio.token"), n("transfer"), &c.alice_sk, 31);
    let trace = c
        .local_ctrl
        .push_transaction_speculative(&transfer_tx, false)
        .expect("codeless require_recipient notifications MUST pass contract_whitelist");
    assert_eq!(
        trace.action_traces.len(),
        3,
        "expected eosio.token + alice + bob notification traces"
    );

    // 2. `eosio.token::notifycoded` calls `require_recipient(badcontract)`, where `badcontract`
    //    HAS deployed WASM code and is NOT on `contract_whitelist` -> MUST REJECT (3130003)!
    let notify_coded_tx = c.sign_tx(
        n("alice"),
        n("eosio.token"),
        n("notifycoded"),
        &c.alice_sk,
        32,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&notify_coded_tx, false)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ChainError::FilterListRejected {
                kind: FilterListViolation::ContractWhitelist,
                ..
            }
        ),
        "coded notification receiver not on whitelist must fail with ContractWhitelist, got {err:?}"
    );

    // Adding `badcontract` to `contract_whitelist` allows `notifycoded` to succeed.
    c.local_ctrl
        .update_filter_lists(WhitelistBlacklistUpdate {
            contract_whitelist: Some(BTreeSet::from([
                EOSIO_ACCOUNT,
                n("eosio.token"),
                n("badcontract"),
            ])),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&notify_coded_tx, false)
        .unwrap();

    // 3. Inline action (`send_inline`) from `eosio.token::relay`:
    //    - Inline to coded `goodcontract` (NOT on contract_whitelist) -> ContractWhitelist!
    let inline_to_good = c.sign_relay_inline(
        n("alice"),
        &c.alice_sk,
        Action {
            account: n("goodcontract"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![1, 2],
        },
        620,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&inline_to_good, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ContractWhitelist,
            ..
        }
    ));

    //    - Allow `goodcontract`, blacklist actor `bob` and action `goodcontract::blocked`:
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            contract_whitelist: BTreeSet::from([
                EOSIO_ACCOUNT,
                n("eosio.token"),
                n("goodcontract"),
            ]),
            actor_blacklist: BTreeSet::from([n("bob")]),
            action_blacklist: BTreeSet::from([(n("goodcontract"), n("blocked"))]),
            ..Default::default()
        })
        .unwrap();

    // Allowed inline action passes!
    c.local_ctrl
        .push_transaction_speculative(&inline_to_good, false)
        .unwrap();

    // Inline action carrying blacklisted action `goodcontract::blocked` is rejected!
    let inline_blocked_act = c.sign_relay_inline(
        n("alice"),
        &c.alice_sk,
        Action {
            account: n("goodcontract"),
            name: n("blocked"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: well_known_name("active"),
            }],
            data: vec![3, 4],
        },
        621,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&inline_blocked_act, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ActionBlacklist,
            ..
        }
    ));

    // Inline action authorized by blacklisted actor `bob` (outer action authorized by `alice`!) is rejected!
    let inline_blocked_actor = c.sign_relay_inline(
        n("alice"),
        &c.alice_sk,
        Action {
            account: n("goodcontract"),
            name: n("ping"),
            authorization: vec![PermissionLevel {
                actor: n("bob"),
                permission: well_known_name("active"),
            }],
            data: vec![5, 6],
        },
        622,
    );
    let err = c
        .local_ctrl
        .push_transaction_speculative(&inline_blocked_actor, false)
        .unwrap_err();
    assert!(matches!(
        err,
        ChainError::FilterListRejected {
            kind: FilterListViolation::ActorBlacklist,
            ..
        }
    ));
}

#[test]
fn resource_greylist_spring_semantics_default_limit_and_global_limit_cap() {
    let mut c = TestCluster::new();
    let cpu_tx = c.sign_tx(
        n("glcpuacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_cpu_sk,
        10,
    );
    let other_cpu_tx = c.sign_tx(
        n("othercpuacct"),
        n("goodcontract"),
        n("ping"),
        &c.other_cpu_sk,
        11,
    );
    let net_tx = c.sign_tx(
        n("glnetacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_net_sk,
        12,
    );

    // Baseline: empty resource_greylist + default greylist_limit = 1000 -> all pass via elastic capacity.
    c.local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&other_cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap();

    // Case A (Spring transaction_context.cpp:688-692):
    // Adding accounts to `resource_greylist` with DEFAULT `greylist_limit == 1000` caps ONLY listed
    // accounts at multiplier `1`, while non-listed accounts remain uncapped!
    assert_eq!(c.local_ctrl.resource_greylist().limit, 1_000);
    c.local_ctrl
        .add_greylist_accounts([n("glcpuacct"), n("glnetacct")]);
    let err_cpu = c
        .local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_cpu, ChainError::GreylistCpuUsageExceeded { .. }),
        "listed account at default greylist_limit=1000 must fail with GreylistCpuUsageExceeded, got {err_cpu:?}"
    );
    let err_net = c
        .local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_net, ChainError::GreylistNetUsageExceeded { .. }),
        "listed account at default greylist_limit=1000 must fail with GreylistNetUsageExceeded, got {err_net:?}"
    );
    // Identical-weight non-listed `othercpuacct` MUST STILL PASS!
    c.local_ctrl
        .push_transaction_speculative(&other_cpu_tx, false)
        .expect("non-listed account must remain uncapped at greylist_limit=1000");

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

    // Case B (Spring transaction_context.cpp:688-692):
    // Empty `resource_greylist` with `greylist_limit = 1` (< 1000) caps ALL non-listed accounts to `1`!
    c.local_ctrl
        .remove_greylist_accounts([n("glcpuacct"), n("glnetacct")]);
    assert!(c.local_ctrl.resource_greylist().accounts.is_empty());
    c.local_ctrl.set_greylist_limit(1).unwrap();
    let err_other_cpu = c
        .local_ctrl
        .push_transaction_speculative(&other_cpu_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_other_cpu, ChainError::GreylistCpuUsageExceeded { .. }),
        "non-listed account with greylist_limit=1 must fail with GreylistCpuUsageExceeded, got {err_other_cpu:?}"
    );
    let err_net_global = c
        .local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap_err();
    assert!(
        matches!(err_net_global, ChainError::GreylistNetUsageExceeded { .. }),
        "non-listed account with greylist_limit=1 must fail with GreylistNetUsageExceeded, got {err_net_global:?}"
    );

    // Restoring `greylist_limit = 1000` with empty `resource_greylist` restores full admission.
    c.local_ctrl.set_greylist_limit(1_000).unwrap();
    c.local_ctrl
        .push_transaction_speculative(&cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&other_cpu_tx, false)
        .unwrap();
    c.local_ctrl
        .push_transaction_speculative(&net_tx, false)
        .unwrap();
}

#[test]
fn consensus_safety_peer_block_and_local_policy_block_apply_cleanly_across_nodes() {
    let mut c = TestCluster::new();

    // Build 6 transactions that violate local policy:
    // 1. blacklisted actor ("bob")
    let tx_bad_actor = c.sign_tx(n("bob"), n("goodcontract"), n("ping"), &c.bob_sk, 21);
    // 2. blacklisted coded contract ("badcontract")
    let tx_bad_contract = c.sign_tx(n("alice"), n("badcontract"), n("ping"), &c.alice_sk, 22);
    // 3. blacklisted action ("goodcontract::blocked")
    let tx_bad_action = c.sign_tx(n("alice"), n("goodcontract"), n("blocked"), &c.alice_sk, 23);
    // 4. `eosio::newaccount` writing a blacklisted key into authority
    let tx_bad_key = c.sign_newaccount(
        n("alice"),
        n("blkkeyacct"),
        c.blacklisted_target_sk.public_key(),
        c.blacklisted_target_sk.public_key(),
        &c.alice_sk,
        630,
    );
    // 5. greylisted CPU account ("glcpuacct", on resource_greylist at default limit=1000)
    let tx_gl_cpu = c.sign_tx(
        n("glcpuacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_cpu_sk,
        24,
    );
    // 6. greylisted NET account ("glnetacct", on resource_greylist at default limit=1000)
    let tx_gl_net = c.sign_tx(
        n("glnetacct"),
        n("goodcontract"),
        n("ping"),
        &c.greylist_net_sk,
        25,
    );
    // Plus 1 normal allowed transaction ("alice" -> "goodcontract::ping")
    let tx_allowed = c.sign_tx(n("alice"), n("goodcontract"), n("ping"), &c.alice_sk, 26);

    // Configure strict local policies on `local_ctrl` (note greylist_limit stays at default 1000!).
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            actor_blacklist: BTreeSet::from([n("bob")]),
            contract_blacklist: BTreeSet::from([n("badcontract")]),
            action_blacklist: BTreeSet::from([(n("goodcontract"), n("blocked"))]),
            key_blacklist: BTreeSet::from([c.blacklisted_target_sk.public_key()]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .add_greylist_accounts([n("glcpuacct"), n("glnetacct")]);

    // A. Speculative admission on `local_ctrl` rejects all 6 violating transactions.
    for (label, tx) in [
        ("bad_actor", &tx_bad_actor),
        ("bad_contract", &tx_bad_contract),
        ("bad_action", &tx_bad_action),
        ("bad_key", &tx_bad_key),
        ("gl_cpu", &tx_gl_cpu),
        ("gl_net", &tx_gl_net),
    ] {
        assert!(
            c.local_ctrl
                .push_transaction_speculative(tx, false)
                .is_err(),
            "expected speculative rejection for {label}"
        );
    }
    c.local_ctrl
        .push_transaction_speculative(&tx_allowed, false)
        .unwrap();

    // B. Local block production on `local_ctrl` rejects all 6 violating transactions permanently
    //    and includes ONLY `tx_allowed`.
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
                    tx_bad_key.clone(),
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
    assert_eq!(local_produced.rejected_transactions.len(), 6);
    assert!(
        local_produced
            .rejected_transactions
            .iter()
            .all(|r| r.permanent),
        "filter list and greylist rejections must be marked permanent"
    );

    // B2. Block produced under strict local policy applies cleanly on policy-free `peer_ctrl`!
    let peer_applied_local = c
        .peer_ctrl
        .apply_block_detailed(&local_produced.raw_signed_block)
        .expect("block produced under local policy must apply cleanly on policy-free peer");
    assert_eq!(
        peer_applied_local.outcome.action_mroot,
        local_produced.detailed.outcome.action_mroot
    );
    assert_eq!(peer_applied_local.outcome.transactions_applied, 1);

    // Roll BOTH controllers back to genesis for the reverse direction test!
    assert!(c.local_ctrl.pop_head_block().unwrap().is_some());
    assert!(c.peer_ctrl.pop_head_block().unwrap().is_some());
    assert_eq!(c.local_ctrl.head().block_id, c.peer_ctrl.head().block_id);

    // C. Peer node WITHOUT blacklists/greylist produces a block containing ALL 7 transactions!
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
                    tx_bad_key,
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
        7,
        "peer without blacklists must include all 7 transactions; rejected={:?}",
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
    assert_eq!(applied.outcome.transactions_applied, 7);
}

#[test]
fn consensus_safety_fork_switch_and_replay_bypass_local_filters_and_greylist() {
    let mut c = TestCluster::new();

    // Configure strict filter lists AND global `greylist_limit = 1` on `local_ctrl`.
    c.local_ctrl
        .set_filter_lists(TransactionFilterLists {
            actor_whitelist: BTreeSet::from([n("alice")]),
            contract_whitelist: BTreeSet::from([EOSIO_ACCOUNT, n("goodcontract")]),
            action_blacklist: BTreeSet::from([(n("goodcontract"), n("blocked"))]),
            key_blacklist: BTreeSet::from([c.blacklisted_target_sk.public_key()]),
            ..Default::default()
        })
        .unwrap();
    c.local_ctrl
        .set_resource_greylist(ResourceGreylist::new(BTreeSet::from([n("glcpuacct")]), 1).unwrap())
        .unwrap();

    // 1. Local node builds a 1-block fork at slot+1 containing only an allowed tx.
    let slot1 = BlockSlot::new(c.genesis_slot.as_u32() + 1);
    let tx_local_only = c.sign_tx(n("alice"), n("goodcontract"), n("ping"), &c.alice_sk, 40);
    let _local_fork_b1 = c
        .local_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot1,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_local_only],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &c.producer_signer,
            None,
        )
        .unwrap();
    assert_eq!(c.local_ctrl.head().block_num, c.genesis_block_num + 1);

    // 2. Competing policy-free peer builds a 2-block longer fork (slot+2 -> slot+3) packed with
    //    transactions that violate EVERY local policy on `local_ctrl`.
    let slot2 = BlockSlot::new(c.genesis_slot.as_u32() + 2);
    let slot3 = BlockSlot::new(c.genesis_slot.as_u32() + 3);
    let tx_fork_b1_actor = c.sign_tx(n("bob"), n("badcontract"), n("ping"), &c.bob_sk, 41);
    let tx_fork_b1_cpu = c.sign_tx(
        n("othercpuacct"),
        n("goodcontract"),
        n("blocked"),
        &c.other_cpu_sk,
        42,
    );
    let peer_fork_b1 = c
        .peer_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot2,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_fork_b1_actor, tx_fork_b1_cpu],
                additional_protocol_feature_activations: vec![],
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &c.producer_signer,
            None,
        )
        .unwrap();
    assert_eq!(peer_fork_b1.included_trx_ids.len(), 2);

    let tx_fork_b2_updateauth = c.sign_updateauth(
        n("bob"),
        well_known_name("active"),
        well_known_name("owner"),
        c.blacklisted_target_sk.public_key(),
        &c.bob_sk,
        640,
    );
    let tx_fork_b2_gl_net = c.sign_tx(
        n("glnetacct"),
        n("badcontract"),
        n("ping"),
        &c.greylist_net_sk,
        43,
    );
    let peer_fork_b2 = c
        .peer_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: slot3,
                expected_producer: Some(n("proda")),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx_fork_b2_updateauth, tx_fork_b2_gl_net],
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
        peer_fork_b2.included_trx_ids.len(),
        2,
        "peer_fork_b2 rejected: {:?}",
        peer_fork_b2.rejected_transactions
    );

    // 3. Fork-switch on `local_ctrl` (pop local fork block and replay peer's 2-block branch)
    //    while strict filter lists and greylist remain active!
    assert!(c.local_ctrl.pop_head_block().unwrap().is_some());
    assert_eq!(c.local_ctrl.head().block_num, c.genesis_block_num);

    let applied_b1 = c
        .local_ctrl
        .apply_block_detailed(&peer_fork_b1.raw_signed_block)
        .expect("fork-switch block 1 must bypass local filters & greylist");
    let applied_b2 = c
        .local_ctrl
        .apply_block_detailed(&peer_fork_b2.raw_signed_block)
        .expect("fork-switch block 2 must bypass local filters & greylist");

    assert_eq!(
        applied_b1.outcome.action_mroot,
        peer_fork_b1.detailed.outcome.action_mroot
    );
    assert_eq!(
        applied_b2.outcome.action_mroot,
        peer_fork_b2.detailed.outcome.action_mroot
    );
    assert_eq!(c.local_ctrl.head().block_id, c.peer_ctrl.head().block_id);
    assert_eq!(c.local_ctrl.head().block_num, c.genesis_block_num + 2);
}
