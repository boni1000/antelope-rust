//! Step 3 PR 9a — Native Action Registry with Declared Overrides (`antelope-chain` core tests).
//!
//! Covers:
//! - Static Spring table (`CORE_NATIVE_ACTIONS`) exact parity (names, auth rules, read-only rules,
//!   `setcode` forwarding via `RuleFlags`), zero allocation / zero string hashing lookup.
//! - Fail-closed startup validation (`NativeActionRegistryBuilder` / `from_profile_overrides`):
//!   undeclared handler, non-core declaration/handler, duplicate declaration, duplicate handler,
//!   missing handler for declared override, and Spring overrides forbidden.
//! - Profile isolation: wrong-profile registry refused fail-closed on `SavannaChainController`,
//!   `LegacyBlockExecutor`, and `dispatch_native_action_with_registry`; override never runs.
//! - Core authorization invariant (`authority.rs`): runs strictly before any override; refuses
//!   unauthorized actions (both standard `setabi` and special `updateauth`) without ever reaching
//!   the override handler; unlinkable native actions remain unlinkable.
//! - Plain `fn` pointer override + `catch_unwind` -> `ChainError::LocalFault` across direct
//!   dispatch, speculative, dry-run, block production (never downgraded to mempool rejection),
//!   block apply packed tx (never `ValidationFailed`), and block apply scheduled/deferred tx
//!   (never downgraded to `SoftFail` / `onerror` or `HardFail` receipt).
//! - Same context, same RAM accounting: override error fails action identically to core; override
//!   delegating via `ctx.invoke_core_handler` updates state & bills exact RAM through core.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, AuthCheckConfig, Authority, CORE_NATIVE_ACTIONS, ChainError,
    ChainPermissionRow, CoreNativeAction, CoreNativeAuthRule, EOSIO_ACCOUNT, ExecutionTier,
    FeatureSet, MAX_NATIVE_OVERRIDE_RAM_DELTAS, NATIVE_ACTION_CANCELDELAY,
    NATIVE_ACTION_DELETEAUTH, NATIVE_ACTION_LINKAUTH, NATIVE_ACTION_NEWACCOUNT,
    NATIVE_ACTION_SETABI, NATIVE_ACTION_SETCODE, NATIVE_ACTION_UNLINKAUTH,
    NATIVE_ACTION_UPDATEAUTH, NativeActionContext, NativeActionCtx, NativeActionOutput,
    NativeActionOverride, NativeActionRegistry, NativeActionRegistryBuilder,
    NativeActionRegistryError, PermissionLookup, PermissionRecord, ProduceBlockRequest,
    ProfileNativeActionOverrides, ProtocolFeature, ProtocolFeatureRegistry, SavannaChainController,
    SpeculativeTrxOptions, StatePermissionLookup, check_actions_authorization,
    dispatch_native_action, dispatch_native_action_with_registry, eos_percent,
    exec::LegacyBlockExecutor, lookup_minimum_permission, put_chain_permission,
    well_known_name as n,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec,
    Checksum256, CompressionType, FcDecode, FcEncode, FcWriter, FinalityExtension,
    FinalityLeafNode, HeaderExtension, KeyWeight, Name, PackedTransaction, PermissionLevel,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SavannaValidState,
    SignedBlock, SignedTransaction, Transaction, TransactionHeader, TransactionReceipt,
    TransactionReceiptHeader, TransactionReceiptTrx, TransactionStatus, VarUint32,
};
use antelope_state::{
    ChainState, MemBackend, ReversibleLimits,
    types::{
        AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
        DynamicGlobalPropertyRow, ElasticLimitParameters, GeneratedTransactionRow,
        GlobalPropertyRow, ProtocolStateRow, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator, WasmConfig as StateWasmConfig,
    },
};
use antelope_wasm_frontend::{FEAT_ALL, WasmConfig, whitelisted_intrinsics_for_mask};

const GENESIS_SLOT: BlockSlot = BlockSlot(4_000_000);

const SPRING_TEST_SPEC_TOML: &str = r#"[network]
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
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#;

fn spring_spec() -> ChainSpec {
    ChainSpec::from_toml_str(SPRING_TEST_SPEC_TOML).expect("parse spring test spec")
}

fn test_profile_spec() -> ChainSpec {
    let patched =
        SPRING_TEST_SPEC_TOML.replacen("[extensions]", "[extensions]\nprofile = \"test_v0\"", 1);
    ChainSpec::from_toml_str(&patched).expect("parse test_v0 spec")
}

fn producer_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x51u8; 32]).unwrap()
}

fn alice_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x52u8; 32]).unwrap()
}

fn wrong_key() -> PrivateKey {
    PrivateKey::from_k1_bytes([0x53u8; 32]).unwrap()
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

fn build_savanna_state(
    spec: &ChainSpec,
    allow_deferred: bool,
) -> (ChainState<MemBackend>, Checksum256) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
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
    let finalizers = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-0".into(),
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x61; 32]).unwrap())
                .unwrap(),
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
        .filter(|f| {
            !allow_deferred
                || !matches!(
                    f,
                    ProtocolFeature::DisableDeferredTrxsStage1
                        | ProtocolFeature::DisableDeferredTrxsStage2
                )
        })
        .map(ProtocolFeature::default_digest)
        .collect();
    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(FEAT_ALL)
        .into_iter()
        .map(str::to_owned)
        .collect();
    whitelisted.sort_unstable();

    let valid = SavannaValidState::default()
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

    let mut w = FcWriter::new();
    w.write_raw(&[0, 1]);
    genesis_id.fc_encode(&mut w).unwrap();
    genesis_header.fc_encode(&mut w).unwrap();
    Some(initial_digests.clone()).fc_encode(&mut w).unwrap();
    FinalityCore::create_for_genesis_block(genesis_id, GENESIS_SLOT)
        .fc_encode(&mut w)
        .unwrap();
    let policy_digest = finalizers.digest().unwrap();
    Some(finalizers).fc_encode(&mut w).unwrap();
    Some(proposers).fc_encode(&mut w).unwrap();
    w.write_raw(&[0; 5]);
    1u32.fc_encode(&mut w).unwrap();
    policy_digest.fc_encode(&mut w).unwrap();
    GENESIS_SLOT.fc_encode(&mut w).unwrap();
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
            whitelisted_intrinsics: whitelisted,
            num_supported_key_types: 3,
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig {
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
                max_transaction_lifetime: 3_600,
                deferred_trx_expiration_window: 90,
                max_transaction_delay: 3_888_000,
                max_inline_action_size: 524_288,
                max_inline_action_depth: 6,
                max_authority_depth: 6,
                max_action_return_value_size: 256,
            },
            chain_id: spec.network.chain_id.0,
            wasm_configuration: StateWasmConfig::default(),
        })
        .unwrap();
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(200_000, 1_000),
            max: 200_000,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(1_048_576, 1_000),
            max: 1_048_576,
            periods: 120,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: 86_400,
        account_net_usage_average_window: 86_400,
    };
    state.put_resource_limits_config(&rl_cfg).unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 200_000,
            total_cpu_weight: 200_000,
            total_ram_bytes: 64 * 1024 * 1024,
            virtual_net_limit: 1_048_576,
            virtual_cpu_limit: 200_000,
        })
        .unwrap();

    seed_account(&mut state, EOSIO_ACCOUNT, &single_key_auth(&prod_key), true);
    seed_account(
        &mut state,
        n("alice"),
        &single_key_auth(&alice_key()),
        false,
    );
    seed_account(
        &mut state,
        n("eosio.prods"),
        &single_key_auth(&prod_key),
        false,
    );
    (state, genesis_id)
}

fn make_setabi_action(account: Name, actor: Name, abi: &[u8]) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    abi.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETABI,
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn make_updateauth_action(account: Name, actor: Name, perm: Name, parent: Name) -> Action {
    let mut w = FcWriter::new();
    account.fc_encode(&mut w).unwrap();
    perm.fc_encode(&mut w).unwrap();
    parent.fc_encode(&mut w).unwrap();
    single_key_auth(&alice_key()).fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_UPDATEAUTH,
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn sign_tx(
    spec: &ChainSpec,
    ref_block_num: u16,
    ref_block_id: Checksum256,
    slot: BlockSlot,
    action: Action,
    signer_key: &PrivateKey,
) -> PackedTransaction {
    let time_us = spec.timing.slot_to_timestamp_us(slot).unwrap();
    let expiration = u32::try_from((time_us / 1_000_000) + 600).unwrap();
    let ref_block_prefix = u32::from_le_bytes(ref_block_id.0[8..12].try_into().unwrap());
    let trx = Transaction {
        header: TransactionHeader {
            expiration,
            ref_block_num,
            ref_block_prefix,
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![action],
        transaction_extensions: Vec::new(),
    };
    let digest = trx
        .sig_digest(&spec.network.chain_id, &[])
        .expect("signing digest");
    let sig = signer_key.sign_digest(&digest).expect("sign tx");
    let signed = SignedTransaction {
        transaction: trx,
        signatures: vec![sig],
        context_free_data: Vec::new(),
    };
    PackedTransaction::from_signed_transaction(&signed, CompressionType::None).expect("pack tx")
}

fn producer_signer() -> LocalKeyStore {
    let mut store = LocalKeyStore::new();
    store.insert_block_key(producer_key());
    store
}

#[test]
fn core_static_table_matches_spring_names_auth_rules_and_read_only_flags() {
    let expected = [
        (
            CoreNativeAction::NewAccount,
            "newaccount",
            NATIVE_ACTION_NEWACCOUNT,
            false,
            None,
        ),
        (
            CoreNativeAction::SetCode,
            "setcode",
            NATIVE_ACTION_SETCODE,
            false,
            None,
        ),
        (
            CoreNativeAction::SetAbi,
            "setabi",
            NATIVE_ACTION_SETABI,
            false,
            None,
        ),
        (
            CoreNativeAction::UpdateAuth,
            "updateauth",
            NATIVE_ACTION_UPDATEAUTH,
            true,
            Some(CoreNativeAuthRule::UpdateAuth),
        ),
        (
            CoreNativeAction::DeleteAuth,
            "deleteauth",
            NATIVE_ACTION_DELETEAUTH,
            true,
            Some(CoreNativeAuthRule::DeleteAuth),
        ),
        (
            CoreNativeAction::LinkAuth,
            "linkauth",
            NATIVE_ACTION_LINKAUTH,
            true,
            Some(CoreNativeAuthRule::LinkAuth),
        ),
        (
            CoreNativeAction::UnlinkAuth,
            "unlinkauth",
            NATIVE_ACTION_UNLINKAUTH,
            true,
            Some(CoreNativeAuthRule::UnlinkAuth),
        ),
        (
            CoreNativeAction::CancelDelay,
            "canceldelay",
            NATIVE_ACTION_CANCELDELAY,
            true,
            Some(CoreNativeAuthRule::CancelDelay),
        ),
    ];

    assert_eq!(CORE_NATIVE_ACTIONS.len(), CoreNativeAction::COUNT);
    assert_eq!(expected.len(), CoreNativeAction::COUNT);

    for (idx, (variant, name_str, const_name, unlinkable, special_auth)) in
        expected.into_iter().enumerate()
    {
        assert_eq!(variant.index(), idx);
        let spec = &CORE_NATIVE_ACTIONS[idx];
        assert_eq!(spec.action, variant);
        assert_eq!(spec.name_str, name_str);
        assert_eq!(spec.name, const_name);
        assert_eq!(const_name, n(name_str));
        assert_eq!(spec.unlinkable, unlinkable);
        assert_eq!(spec.special_auth, special_auth);
        assert!(spec.disallowed_in_read_only);
        assert_eq!(CoreNativeAction::from_name(const_name), Some(variant));
        assert_eq!(CoreNativeAction::from_str_exact(name_str), Some(variant));
    }

    assert_eq!(CoreNativeAction::from_name(n("transfer")), None);
    assert_eq!(CoreNativeAction::from_str_exact("transfer"), None);
    assert_eq!(CoreNativeAction::from_str_exact("SETABI"), None);

    // Verify `setcode` forwarding follows `RuleFlags::forward_setcode_enabled()` exact-for-exact.
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    seed_account(
        &mut state,
        n("alice"),
        &single_key_auth(&alice_key()),
        false,
    );
    let mut setcode_w = FcWriter::new();
    n("alice").fc_encode(&mut setcode_w).unwrap();
    0u8.fc_encode(&mut setcode_w).unwrap();
    0u8.fc_encode(&mut setcode_w).unwrap();
    vec![0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
        .fc_encode(&mut setcode_w)
        .unwrap();
    let setcode_act = Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETCODE,
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: setcode_w.into_bytes(),
    };

    let features_no_fwd = FeatureSet::empty();
    let mut ctx_no_fwd = NativeActionCtx {
        state: &mut state,
        features: &features_no_fwd,
        rule_flags: features_no_fwd.rule_flags(),
        block_num: 10,
        pending_block_time_us: 1_000_000,
        pending_block_slot: 2,
        wasm_validator: None,
    };
    let out_no_fwd = dispatch_native_action(&mut ctx_no_fwd, EOSIO_ACCOUNT, &setcode_act).unwrap();
    assert!(out_no_fwd.handled);
    assert!(
        out_no_fwd.skip_wasm,
        "setcode pre-FORWARD_SETCODE must skip WASM"
    );

    let mut setcode_w2 = FcWriter::new();
    n("alice").fc_encode(&mut setcode_w2).unwrap();
    0u8.fc_encode(&mut setcode_w2).unwrap();
    0u8.fc_encode(&mut setcode_w2).unwrap();
    vec![0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x01]
        .fc_encode(&mut setcode_w2)
        .unwrap();
    let setcode_act2 = Action {
        data: setcode_w2.into_bytes(),
        ..setcode_act
    };
    let mut features_fwd = FeatureSet::empty();
    features_fwd
        .activate(ProtocolFeature::ForwardSetcode, 1)
        .unwrap();
    let mut ctx_fwd = NativeActionCtx {
        state: &mut state,
        features: &features_fwd,
        rule_flags: features_fwd.rule_flags(),
        block_num: 11,
        pending_block_time_us: 2_000_000,
        pending_block_slot: 3,
        wasm_validator: None,
    };
    let out_fwd = dispatch_native_action(&mut ctx_fwd, EOSIO_ACCOUNT, &setcode_act2).unwrap();
    assert!(out_fwd.handled);
    assert!(
        !out_fwd.skip_wasm,
        "setcode with FORWARD_SETCODE must forward to WASM"
    );
}

fn noop_delegate(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    ctx.invoke_core_handler(act)
}

#[test]
fn startup_fails_closed_on_undeclared_non_core_duplicate_missing_and_spring_overrides() {
    const ONE_NOOP: &[NativeActionOverride] = &[NativeActionOverride::new("setabi", noop_delegate)];
    const TWO_NOOPS: &[NativeActionOverride] = &[
        NativeActionOverride::new("setabi", noop_delegate),
        NativeActionOverride::new("setabi", noop_delegate),
    ];

    // 1. Handler for a core native name without a declaration.
    let undeclared = ProfileNativeActionOverrides {
        declared_overrides: &[],
        overrides: ONE_NOOP,
    };
    assert_eq!(
        NativeActionRegistry::from_profile_overrides("test_v0", "0.1.0", undeclared).unwrap_err(),
        NativeActionRegistryError::UndeclaredOverride {
            profile_id: "test_v0",
            action_name: "setabi",
        }
    );

    // 2. Declaration for a name that is not a core native action.
    const BAD_DECLS: &[&[&str]] = &[
        &["transfer"],
        &["onblock"],
        &[""],
        &["SETABI"],
        &["setabi "],
    ];
    for &bad_slice in BAD_DECLS {
        let non_core = ProfileNativeActionOverrides {
            declared_overrides: bad_slice,
            overrides: &[],
        };
        assert_eq!(
            NativeActionRegistry::from_profile_overrides("test_v0", "0.1.0", non_core).unwrap_err(),
            NativeActionRegistryError::NotCoreNativeAction {
                profile_id: "test_v0",
                action_name: bad_slice[0],
            }
        );
    }

    // 3. Duplicate declaration of one core native name.
    let dup_decl = ProfileNativeActionOverrides {
        declared_overrides: &["setabi", "setabi"],
        overrides: ONE_NOOP,
    };
    assert_eq!(
        NativeActionRegistry::from_profile_overrides("test_v0", "0.1.0", dup_decl).unwrap_err(),
        NativeActionRegistryError::DuplicateOverrideDeclaration {
            profile_id: "test_v0",
            action_name: "setabi",
        }
    );

    // 4. Two override handlers registered for one core native name.
    let dup_handler = ProfileNativeActionOverrides {
        declared_overrides: &["setabi"],
        overrides: TWO_NOOPS,
    };
    assert_eq!(
        NativeActionRegistry::from_profile_overrides("test_v0", "0.1.0", dup_handler).unwrap_err(),
        NativeActionRegistryError::DuplicateOverrideHandler {
            profile_id: "test_v0",
            action_name: "setabi",
        }
    );

    // 5. Declared override with no handler supplied.
    let missing_handler = ProfileNativeActionOverrides {
        declared_overrides: &["setabi"],
        overrides: &[],
    };
    assert_eq!(
        NativeActionRegistry::from_profile_overrides("test_v0", "0.1.0", missing_handler)
            .unwrap_err(),
        NativeActionRegistryError::MissingOverrideHandler {
            profile_id: "test_v0",
            action_name: "setabi",
        }
    );

    // 6. Built-in `"spring"` profile cannot declare or register overrides.
    let spring_ov = ProfileNativeActionOverrides {
        declared_overrides: &["setabi"],
        overrides: ONE_NOOP,
    };
    assert_eq!(
        NativeActionRegistry::from_profile_overrides("spring", "1", spring_ov).unwrap_err(),
        NativeActionRegistryError::SpringOverridesForbidden {
            action_name: "setabi",
        }
    );

    // 7. Builder API directly enforces the same fail-closed checks.
    let mut builder =
        NativeActionRegistryBuilder::new("test_v0", "0.1.0", &["setabi"]).expect("valid decl");
    assert_eq!(
        builder
            .register_override("newaccount", noop_delegate)
            .unwrap_err(),
        NativeActionRegistryError::UndeclaredOverride {
            profile_id: "test_v0",
            action_name: "newaccount",
        }
    );
    builder
        .register_override("setabi", noop_delegate)
        .expect("declared override succeeds");
    let reg = builder.build().expect("valid build");
    assert!(reg.has_overrides());
    assert_eq!(reg.declared_overrides().len(), 1);
    assert_eq!(reg.declared_overrides()[0].profile_id, "test_v0");
    assert_eq!(reg.declared_overrides()[0].action_name, "setabi");
    assert_eq!(reg.declared_overrides()[0].module_version, "0.1.0");
}

static WRONG_PROFILE_CALLS: AtomicUsize = AtomicUsize::new(0);

fn counting_setabi_override(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    WRONG_PROFILE_CALLS.fetch_add(1, Ordering::SeqCst);
    ctx.invoke_core_handler(act)
}

#[test]
fn wrong_profile_override_is_refused_and_never_runs() {
    WRONG_PROFILE_CALLS.store(0, Ordering::SeqCst);
    const COUNTING_OVERRIDES: &[NativeActionOverride] = &[NativeActionOverride::new(
        "setabi",
        counting_setabi_override,
    )];
    let tv0_registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides {
                declared_overrides: &["setabi"],
                overrides: COUNTING_OVERRIDES,
            },
        )
        .expect("build test_v0 registry"),
    );

    let spring = spring_spec();
    let (mut state, _) = build_savanna_state(&spring, false);

    // 1. Direct dispatch under a `"spring"` spec with a `"test_v0"` registry MUST fail closed.
    let features = FeatureSet::all_savanna_active(1);
    let act = make_setabi_action(n("alice"), n("alice"), b"abi_bytes");
    {
        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            rule_flags: features.rule_flags(),
            block_num: 2,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };
        let err = dispatch_native_action_with_registry(
            &mut ctx,
            Some(&spring),
            EOSIO_ACCOUNT,
            &act,
            &tv0_registry,
        )
        .expect_err("wrong-profile registry must be refused");
        assert!(
            err.is_local_fault(),
            "wrong-profile dispatch mismatch must surface LocalFault, got: {err}"
        );
        assert_eq!(
            WRONG_PROFILE_CALLS.load(Ordering::SeqCst),
            0,
            "wrong-profile override must never run"
        );
    }

    // 2. Wiring `"test_v0"` registry onto a `"spring"` SavannaChainController MUST fail closed.
    let mut ctrl =
        SavannaChainController::from_chain_state(spring.clone(), state).expect("spring controller");
    let bind_err = ctrl
        .set_native_action_registry(Arc::clone(&tv0_registry))
        .expect_err("spring controller must refuse test_v0 native action registry");
    assert!(
        matches!(bind_err, ChainError::Spec(_)),
        "unexpected error: {bind_err}"
    );
    assert_eq!(WRONG_PROFILE_CALLS.load(Ordering::SeqCst), 0);

    // 3. `LegacyBlockExecutor` configured with `"test_v0"` registry rejects `"spring"` spec.
    let mut legacy =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();
    legacy.set_native_action_registry(Arc::clone(&tv0_registry));
    assert!(
        legacy
            .native_action_registry()
            .verify_dispatch_allowed_for_spec(spring.extensions.profile.as_str())
            .is_err()
    );
    assert_eq!(WRONG_PROFILE_CALLS.load(Ordering::SeqCst), 0);
}

static AUTH_TEST_SETABI_CALLS: AtomicUsize = AtomicUsize::new(0);
static AUTH_TEST_UPDATEAUTH_CALLS: AtomicUsize = AtomicUsize::new(0);

fn auth_probe_setabi(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    AUTH_TEST_SETABI_CALLS.fetch_add(1, Ordering::SeqCst);
    ctx.invoke_core_handler(act)
}

fn auth_probe_updateauth(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    AUTH_TEST_UPDATEAUTH_CALLS.fetch_add(1, Ordering::SeqCst);
    ctx.invoke_core_handler(act)
}

#[test]
fn core_authorization_runs_before_override_and_refuses_without_reaching_override() {
    AUTH_TEST_SETABI_CALLS.store(0, Ordering::SeqCst);
    AUTH_TEST_UPDATEAUTH_CALLS.store(0, Ordering::SeqCst);

    let spec = test_profile_spec();
    let (state, genesis_id) = build_savanna_state(&spec, false);

    // Confirm `authority.rs` still refuses linking `updateauth` regardless of any override.
    let lookup = StatePermissionLookup(&state);
    assert!(
        lookup_minimum_permission(&lookup, n("alice"), EOSIO_ACCOUNT, NATIVE_ACTION_UPDATEAUTH)
            .is_err(),
        "updateauth must remain unlinkable in authority.rs"
    );
    let unauth_upd = make_updateauth_action(n("alice"), n("eosio"), n("custom"), n("active"));
    let mut keys = BTreeSet::new();
    keys.insert(producer_key().public_key());
    assert!(
        check_actions_authorization(
            &lookup,
            std::slice::from_ref(&unauth_upd),
            &keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &AuthCheckConfig {
                max_authority_depth: 6,
                max_transaction_delay_sec: 3_888_000,
                provided_delay_us: 0,
                allow_unused_keys: false,
                fix_linkauth_restriction_activated: true,
                block_num: 2,
            },
        )
        .is_err(),
        "authority.rs must reject updateauth with wrong actor"
    );

    const AUTH_PROBE_OVERRIDES: &[NativeActionOverride] = &[
        NativeActionOverride::new("setabi", auth_probe_setabi),
        NativeActionOverride::new("updateauth", auth_probe_updateauth),
    ];
    let registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides {
                declared_overrides: &["setabi", "updateauth"],
                overrides: AUTH_PROBE_OVERRIDES,
            },
        )
        .expect("build registry"),
    );

    let tv0_admission = Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .expect("build controller")
    .with_native_action_registry(registry)
    .expect("attach test_v0 registry")
    .with_action_admission_registry(tv0_admission)
    .expect("attach test_v0 action admission registry");
    ctrl.set_emit_ship_deltas(false);

    // 1. Unauthorized `setabi` (signed by wrong key) on speculative path -> refused by authority.rs;
    //    override MUST NEVER be reached.
    let bad_setabi_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), n("alice"), b"unauth_abi"),
        &wrong_key(),
    );
    assert!(
        ctrl.push_transaction_speculative_with_options(
            &bad_setabi_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .is_err()
    );
    assert_eq!(AUTH_TEST_SETABI_CALLS.load(Ordering::SeqCst), 0);

    // 2. Unauthorized `updateauth` (actor != account) on speculative path AND produce_block ->
    //    refused by `authority.rs::check_updateauth_authorization`; override MUST NEVER be reached.
    let bad_upd_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        unauth_upd,
        &producer_key(),
    );
    assert!(
        ctrl.push_transaction_speculative_with_options(
            &bad_upd_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .is_err()
    );
    assert_eq!(AUTH_TEST_UPDATEAUTH_CALLS.load(Ordering::SeqCst), 0);

    let produced = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![bad_setabi_tx, bad_upd_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("block production rejects unauthorized candidates cleanly");
    assert_eq!(produced.rejected_transactions.len(), 2);
    assert_eq!(AUTH_TEST_SETABI_CALLS.load(Ordering::SeqCst), 0);
    assert_eq!(AUTH_TEST_UPDATEAUTH_CALLS.load(Ordering::SeqCst), 0);

    // 3. Properly authorized `setabi` DOES pass `authority.rs` and reaches the override once.
    let good_setabi_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 2),
        make_setabi_action(n("alice"), n("alice"), b"valid_abi"),
        &alice_key(),
    );
    ctrl.push_transaction_speculative_with_options(
        &good_setabi_tx,
        None,
        &SpeculativeTrxOptions::default(),
    )
    .expect("authorized setabi succeeds");
    assert_eq!(AUTH_TEST_SETABI_CALLS.load(Ordering::SeqCst), 1);

    // Confirm `PermissionLookup` trait remained satisfied cleanly.
    let perm: Option<PermissionRecord> =
        StatePermissionLookup(ctrl.state()).find_permission(PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        });
    assert!(perm.is_some());
}

fn panicking_setabi_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    panic!("simulated profile override panic");
}

#[test]
fn panicking_override_caught_as_local_fault_across_all_execution_paths() {
    let spec = test_profile_spec();
    const PANIC_OVERRIDES: &[NativeActionOverride] = &[NativeActionOverride::new(
        "setabi",
        panicking_setabi_override,
    )];
    let panic_registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides {
                declared_overrides: &["setabi"],
                overrides: PANIC_OVERRIDES,
            },
        )
        .expect("build panic registry"),
    );

    // 1. Direct dispatch catches panic as `ChainError::LocalFault`.
    {
        let (mut state, _) = build_savanna_state(&spec, false);
        let features = FeatureSet::all_savanna_active(1);
        let act = make_setabi_action(n("alice"), n("alice"), b"boom");
        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            rule_flags: features.rule_flags(),
            block_num: 42,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };
        let err = dispatch_native_action_with_registry(
            &mut ctx,
            Some(&spec),
            EOSIO_ACCOUNT,
            &act,
            &panic_registry,
        )
        .expect_err("panicking override must return LocalFault");
        assert!(err.is_local_fault(), "expected LocalFault, got: {err:?}");
        match err {
            ChainError::LocalFault {
                block_num,
                component,
                reason,
            } => {
                assert_eq!(block_num, 42);
                assert!(component.contains("test_v0"), "{component}");
                assert!(component.contains("setabi"), "{component}");
                assert!(
                    reason.contains("simulated profile override panic"),
                    "{reason}"
                );
            }
            other => panic!("expected LocalFault, got {other:?}"),
        }
    }

    let tv0_admission = Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    // 2. Speculative & dry-run paths surface `ChainError::LocalFault` (not `ValidationFailed`).
    let (state, genesis_id) = build_savanna_state(&spec, false);
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&panic_registry))
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    ctrl.set_emit_ship_deltas(false);
    let setabi_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), n("alice"), b"boom"),
        &alice_key(),
    );

    let spec_err = ctrl
        .push_transaction_speculative_with_options(
            &setabi_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("speculative path must propagate LocalFault");
    assert!(spec_err.is_local_fault(), "got: {spec_err:?}");

    let dry_err = ctrl
        .push_transaction_speculative_with_options(
            &setabi_tx,
            None,
            &SpeculativeTrxOptions {
                dry_run: true,
                ..SpeculativeTrxOptions::default()
            },
        )
        .expect_err("dry-run path must propagate LocalFault");
    assert!(dry_err.is_local_fault(), "got: {dry_err:?}");

    // 3. Block production MUST abort with `ChainError::LocalFault`, NEVER downgrade to a
    //    `RejectedMempoolTransaction`.
    let prod_err = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![setabi_tx.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect_err("produce_block must abort with LocalFault instead of rejecting mempool tx");
    assert!(prod_err.is_local_fault(), "got: {prod_err:?}");

    // 4. Applying a valid block (produced cleanly by a non-panicking node) on a node with a
    //    panicking override MUST surface `ChainError::LocalFault` (NEVER `ValidationFailed`).
    let (clean_state, _) = build_savanna_state(&spec, false);
    let clean_registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides::NONE,
        )
        .unwrap(),
    );
    let mut clean_prod = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        clean_state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(clean_registry)
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    clean_prod.set_emit_ship_deltas(false);
    let valid_block = clean_prod
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![setabi_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("clean producer produces valid setabi block");
    assert_eq!(valid_block.detailed.outcome.transactions_applied, 1);

    let apply_err = ctrl
        .apply_block_detailed(&valid_block.raw_signed_block)
        .expect_err("apply_block must surface LocalFault, not invalid block");
    assert!(apply_err.is_local_fault(), "got: {apply_err:?}");

    // 5. Scheduled/deferred transaction hitting a panicking override MUST surface `LocalFault`
    //    and NEVER turn into a `SoftFail` (`onerror`) or `HardFail` receipt!
    let (mut sched_state, sched_genesis_id) = build_savanna_state(&spec, true);
    let sched_slot = BlockSlot(GENESIS_SLOT.0 + 1);
    let sched_time_us = spec.timing.slot_to_timestamp_us(sched_slot).unwrap();
    let deferred_trx = Transaction {
        header: TransactionHeader {
            expiration: u32::try_from((sched_time_us / 1_000_000) + 600).unwrap(),
            ref_block_num: 1,
            ref_block_prefix: u32::from_le_bytes(sched_genesis_id.0[8..12].try_into().unwrap()),
            max_net_usage_words: VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: vec![make_setabi_action(n("alice"), n("alice"), b"deferred_boom")],
        transaction_extensions: Vec::new(),
    };
    let deferred_trx_id = deferred_trx.id().unwrap();
    let packed_deferred = deferred_trx.to_fc_bytes().unwrap();
    sched_state
        .put_resource_usage(&ResourceUsageRow {
            owner: n("alice").as_u64(),
            net_usage: UsageAccumulator::default(),
            cpu_usage: UsageAccumulator::default(),
            ram_usage: 10_000,
        })
        .unwrap();
    sched_state
        .put_generated_transaction(&GeneratedTransactionRow {
            trx_id: deferred_trx_id.0,
            sender: n("alice").as_u64(),
            sender_id: 77,
            payer: n("alice").as_u64(),
            published: sched_time_us - 10_000_000,
            delay_until: sched_time_us - 1_000_000,
            expiration: sched_time_us + 600_000_000,
            packed_trx: packed_deferred,
        })
        .unwrap();

    // Build a valid empty block header at slot+1, then attach a `HardFail` receipt for
    // `deferred_trx_id` (proving that even if the block claims `HardFail`, a `LocalFault` panic
    // stops the node instead of producing a failed-tx receipt!).
    let mut dummy_prod_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        build_savanna_state(&spec, true).0,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .unwrap();
    dummy_prod_ctrl.set_emit_ship_deltas(false);
    let empty_blk = dummy_prod_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: sched_slot,
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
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
    let mut forged_block = SignedBlock::from_fc_bytes(&empty_blk.raw_signed_block).unwrap();
    forged_block.transactions.push(TransactionReceipt {
        header: TransactionReceiptHeader {
            status: TransactionStatus::HardFail,
            cpu_usage_us: 100,
            net_usage_words: VarUint32(0),
        },
        trx: TransactionReceiptTrx::Id(deferred_trx_id),
    });
    forged_block.signed_header.header.transaction_mroot =
        forged_block.compute_transaction_mroot().unwrap();
    let sign_digest = forged_block.signed_header.header.block_id().unwrap();
    forged_block.signed_header.producer_signature =
        producer_key().sign_digest(&sign_digest).unwrap();
    let forged_raw = forged_block.to_fc_bytes().unwrap();

    let mut sched_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec,
        sched_state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(panic_registry)
    .unwrap()
    .with_action_admission_registry(tv0_admission)
    .unwrap();
    sched_ctrl.set_emit_ship_deltas(false);
    let sched_err = sched_ctrl
        .apply_block_detailed(&forged_raw)
        .expect_err("panicking override in deferred tx must surface LocalFault, not HardFail");
    assert!(sched_err.is_local_fault(), "got: {sched_err:?}");
}

fn rejecting_setabi_override(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    if act.data.ends_with(b"DENY") {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num(),
            reason: "override rejected DENY payload".into(),
        });
    }
    ctx.invoke_core_handler(act)
}

#[test]
fn override_error_fails_action_identically_to_core_and_ram_accounting_uses_core_path() {
    let spec = test_profile_spec();
    let (state, genesis_id) = build_savanna_state(&spec, false);
    const REJECTING_OVERRIDES: &[NativeActionOverride] = &[NativeActionOverride::new(
        "setabi",
        rejecting_setabi_override,
    )];
    let registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides {
                declared_overrides: &["setabi"],
                overrides: REJECTING_OVERRIDES,
            },
        )
        .unwrap(),
    );
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(registry)
    .unwrap()
    .with_action_admission_registry(Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    ))
    .unwrap();
    ctrl.set_emit_ship_deltas(false);

    // 1. Err from override fails the action cleanly as `ValidationFailed` (NOT `LocalFault`),
    //    and leaves account state untouched.
    let deny_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), n("alice"), b"payload_DENY"),
        &alice_key(),
    );
    let err = ctrl
        .push_transaction_speculative_with_options(
            &deny_tx,
            None,
            &SpeculativeTrxOptions::default(),
        )
        .expect_err("override Err must fail action");
    assert!(
        matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("override rejected DENY payload")),
        "expected ValidationFailed, got {err:?}"
    );
    assert!(!err.is_local_fault());
    assert!(
        ctrl.state()
            .get_account(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi
            .is_empty()
    );

    // 2. Valid payload delegates to core and bills exact `setabi_ram_delta` through core RAM
    //    accounting.
    let ok_abi = b"valid_abi_123456";
    let ok_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), n("alice"), ok_abi),
        &alice_key(),
    );
    let produced = ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![ok_tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("produce block with valid setabi");
    assert_eq!(produced.detailed.outcome.transactions_applied, 1);
    let ram_delta = produced.detailed.transaction_traces[0].action_traces[0]
        .account_ram_deltas
        .get(&n("alice"))
        .copied();
    assert_eq!(ram_delta, Some(ok_abi.len() as i64));
    assert_eq!(
        ctrl.state()
            .get_account(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi,
        ok_abi
    );
    assert_eq!(
        ctrl.state()
            .get_account_metadata(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi_sequence,
        1
    );
    assert_eq!(
        ctrl.state()
            .get_resource_usage(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .ram_usage,
        ok_abi.len() as u64
    );
}

#[test]
fn uninstalled_spring_registry_fails_closed_on_non_spring_spec() {
    let spec = test_profile_spec();
    let spring = spring_spec();

    // 1. Even with zero overrides (`has_overrides() == false`), Spring's registry MUST refuse
    //    dispatch under a non-Spring profile spec as a node-stopping `ChainError::LocalFault`.
    assert!(!NativeActionRegistry::spring().has_overrides());
    let err = NativeActionRegistry::spring()
        .verify_dispatch_allowed_for_spec(spec.extensions.profile.as_str())
        .expect_err("Spring registry must fail closed on non-Spring profile");
    assert!(err.is_local_fault(), "expected LocalFault, got {err:?}");

    // 2. Direct dispatch with the default Spring registry against a `test_v0` spec fails closed
    //    with `ChainError::LocalFault` without mutating state.
    let (mut state, genesis_id) = build_savanna_state(&spec, false);
    let features = FeatureSet::all_savanna_active(1);
    let rule_flags = features.rule_flags();
    let setabi_act = make_setabi_action(n("alice"), n("alice"), b"should_not_apply");
    let mut native_ctx = NativeActionCtx {
        state: &mut state,
        features: &features,
        rule_flags,
        block_num: 2,
        pending_block_time_us: 1_700_000_000_000_000,
        pending_block_slot: GENESIS_SLOT.0 + 1,
        wasm_validator: None,
    };
    let direct_err = dispatch_native_action_with_registry(
        &mut native_ctx,
        Some(&spec),
        EOSIO_ACCOUNT,
        &setabi_act,
        NativeActionRegistry::spring_ref(),
    )
    .expect_err("direct dispatch with default Spring registry must fail closed on test_v0");
    assert!(
        matches!(direct_err, ChainError::LocalFault { block_num: 2, .. }),
        "expected ChainError::LocalFault at block 2, got {direct_err:?}"
    );
    assert!(
        state
            .get_account(n("alice").as_u64())
            .unwrap()
            .unwrap()
            .abi
            .is_empty(),
        "state must remain untouched after fail-closed refusal"
    );

    // 3. `SavannaChainController` built for `test_v0` WITHOUT calling `set_native_action_registry`
    //    (still holding the default Spring registry) MUST fail closed with `ChainError::LocalFault`
    //    on speculative, produce, and apply paths when a native action is dispatched.
    let tv0_admission = Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    );
    let mut unbound_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .expect("construct controller")
    .with_action_admission_registry(Arc::clone(&tv0_admission))
    .expect("attach test_v0 action admission registry");
    unbound_ctrl.set_emit_ship_deltas(false);
    let tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        setabi_act.clone(),
        &alice_key(),
    );

    let spec_err = unbound_ctrl
        .push_transaction_speculative_with_options(&tx, None, &SpeculativeTrxOptions::default())
        .expect_err("speculative dispatch without profile registry must fail closed");
    assert!(
        spec_err.is_local_fault(),
        "expected LocalFault, got {spec_err:?}"
    );

    let prod_err = unbound_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx.clone()],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect_err("produce_block without profile registry must fail closed, not reject tx");
    assert!(
        prod_err.is_local_fault(),
        "expected LocalFault, got {prod_err:?}"
    );

    // Produce a valid block on a properly bound controller, then apply it to the unbound
    // controller — `apply_block_detailed` MUST fail closed with `ChainError::LocalFault`
    // (stopping the node cleanly rather than treating a peer block as consensus-invalid).
    let empty_tv0_registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides::NONE,
        )
        .expect("override-free test_v0 registry"),
    );
    let empty_err = empty_tv0_registry
        .verify_dispatch_allowed_for_spec(spring.extensions.profile.as_str())
        .expect_err("override-free test_v0 registry must fail closed on spring spec");
    assert!(
        empty_err.is_local_fault(),
        "expected LocalFault, got {empty_err:?}"
    );
    let (prod_state, _) = build_savanna_state(&spec, false);
    let mut bound_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        prod_state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(empty_tv0_registry)
    .unwrap()
    .with_action_admission_registry(tv0_admission)
    .unwrap();
    bound_ctrl.set_emit_ship_deltas(false);
    let valid_block = bound_ctrl
        .produce_block(
            ProduceBlockRequest {
                slot: BlockSlot(GENESIS_SLOT.0 + 1),
                expected_producer: Some(EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions: vec![tx],
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &producer_signer(),
            None,
        )
        .expect("bound override-free test_v0 controller produces cleanly");
    assert_eq!(valid_block.detailed.outcome.transactions_applied, 1);

    let apply_err = unbound_ctrl
        .apply_block_detailed(&valid_block.raw_signed_block)
        .expect_err("apply_block on unbound controller must fail closed");
    assert!(
        apply_err.is_local_fault(),
        "expected LocalFault, got {apply_err:?}"
    );

    // 4. `LegacyBlockExecutor` with the default Spring registry refuses a `test_v0` spec as a
    //    `ChainError::LocalFault`.
    let legacy =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None).unwrap();
    let legacy_err = legacy
        .native_action_registry()
        .verify_dispatch_allowed_for_spec(spec.extensions.profile.as_str())
        .expect_err("legacy executor with default Spring registry must refuse test_v0");
    assert!(
        legacy_err.is_local_fault(),
        "expected LocalFault, got {legacy_err:?}"
    );
}

static NO_AUTH_SETABI_HIT: AtomicBool = AtomicBool::new(false);
static NO_AUTH_SETCODE_HIT: AtomicBool = AtomicBool::new(false);
static NO_AUTH_NEWACCOUNT_HIT: AtomicBool = AtomicBool::new(false);

fn no_auth_check_setabi_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    NO_AUTH_SETABI_HIT.store(true, Ordering::SeqCst);
    Ok(NativeActionOutput::default())
}

fn no_auth_check_setcode_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    NO_AUTH_SETCODE_HIT.store(true, Ordering::SeqCst);
    Ok(NativeActionOutput::default())
}

fn no_auth_check_newaccount_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    NO_AUTH_NEWACCOUNT_HIT.store(true, Ordering::SeqCst);
    Ok(NativeActionOutput::default())
}

fn make_setcode_action(target: Name, actor: Name, wasm: &[u8]) -> Action {
    let mut w = FcWriter::new();
    target.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    0u8.fc_encode(&mut w).unwrap();
    wasm.to_vec().fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETCODE,
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

fn make_newaccount_action(creator: Name, actor: Name, new_name: Name) -> Action {
    let auth = single_key_auth(&alice_key());
    let mut w = FcWriter::new();
    creator.fc_encode(&mut w).unwrap();
    new_name.fc_encode(&mut w).unwrap();
    auth.fc_encode(&mut w).unwrap();
    auth.fc_encode(&mut w).unwrap();
    Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_NEWACCOUNT,
        authorization: vec![PermissionLevel {
            actor,
            permission: n("active"),
        }],
        data: w.into_bytes(),
    }
}

#[test]
fn core_enforces_actor_auth_before_any_override_on_newaccount_setcode_setabi() {
    NO_AUTH_SETABI_HIT.store(false, Ordering::SeqCst);
    NO_AUTH_SETCODE_HIT.store(false, Ordering::SeqCst);
    NO_AUTH_NEWACCOUNT_HIT.store(false, Ordering::SeqCst);

    const NO_AUTH_OVERRIDES: &[NativeActionOverride] = &[
        NativeActionOverride::new("setabi", no_auth_check_setabi_override),
        NativeActionOverride::new("setcode", no_auth_check_setcode_override),
        NativeActionOverride::new("newaccount", no_auth_check_newaccount_override),
    ];
    let registry = Arc::new(
        NativeActionRegistry::from_profile_overrides(
            "test_v0",
            "0.1.0",
            ProfileNativeActionOverrides {
                declared_overrides: &["setabi", "setcode", "newaccount"],
                overrides: NO_AUTH_OVERRIDES,
            },
        )
        .expect("build no-auth override registry"),
    );

    let spec = test_profile_spec();
    let (state, genesis_id) = build_savanna_state(&spec, false);
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        spec.clone(),
        state,
        ExecutionTier::Wasmi,
        None,
        ProtocolFeatureRegistry::spring_shared(),
    )
    .unwrap()
    .with_native_action_registry(Arc::clone(&registry))
    .unwrap()
    .with_action_admission_registry(Arc::new(
        antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
            "test_v0",
            "0.1.0",
            antelope_state::SlotMap::spring(),
            antelope_chain::ProfileActionHooks::NONE,
        )
        .unwrap(),
    ))
    .unwrap();
    ctrl.set_emit_ship_deltas(false);

    // 1. Validly signed by `eosio@active` (so `authority.rs` signature check passes!), but payload
    //    targets `alice` for all three non-`special_auth` core natives (`setabi`, `setcode`,
    //    `newaccount`). Core MUST refuse BEFORE calling any override (`hit == false`).
    let mismatch_setabi = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), EOSIO_ACCOUNT, b"hijack_abi"),
        &producer_key(),
    );
    let mismatch_setcode = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setcode_action(n("alice"), EOSIO_ACCOUNT, b""),
        &producer_key(),
    );
    let mismatch_newaccount = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_newaccount_action(n("alice"), EOSIO_ACCOUNT, n("bob")),
        &producer_key(),
    );

    for (label, tx) in [
        ("setabi", &mismatch_setabi),
        ("setcode", &mismatch_setcode),
        ("newaccount", &mismatch_newaccount),
    ] {
        let err = ctrl
            .push_transaction_speculative_with_options(tx, None, &SpeculativeTrxOptions::default())
            .expect_err(&format!(
                "core must reject mismatched actor on {label} before calling override"
            ));
        assert!(
            matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("missing authority of alice")),
            "{label}: expected missing authority of alice, got {err:?}"
        );
    }
    assert!(
        !NO_AUTH_SETABI_HIT.load(Ordering::SeqCst),
        "setabi override must never be reached on mismatched actor"
    );
    assert!(
        !NO_AUTH_SETCODE_HIT.load(Ordering::SeqCst),
        "setcode override must never be reached on mismatched actor"
    );
    assert!(
        !NO_AUTH_NEWACCOUNT_HIT.load(Ordering::SeqCst),
        "newaccount override must never be reached on mismatched actor"
    );

    // 2. Direct dispatch with empty authorization or truncated payload (< 8 bytes) MUST also
    //    refuse before calling the override.
    let (mut raw_state, _) = build_savanna_state(&spec, false);
    let features = FeatureSet::all_savanna_active(1);
    let rule_flags = features.rule_flags();
    let empty_auth_act = Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETABI,
        authorization: Vec::new(),
        data: make_setabi_action(n("alice"), n("alice"), b"x").data,
    };
    let truncated_act = Action {
        account: EOSIO_ACCOUNT,
        name: NATIVE_ACTION_SETABI,
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: vec![1, 2, 3],
    };
    for bad_act in [&empty_auth_act, &truncated_act] {
        let mut native_ctx = NativeActionCtx {
            state: &mut raw_state,
            features: &features,
            rule_flags,
            block_num: 2,
            pending_block_time_us: 1_700_000_000_000_000,
            pending_block_slot: GENESIS_SLOT.0 + 1,
            wasm_validator: None,
        };
        assert!(
            dispatch_native_action_with_registry(
                &mut native_ctx,
                Some(&spec),
                EOSIO_ACCOUNT,
                bad_act,
                &registry,
            )
            .is_err()
        );
    }
    assert!(
        !NO_AUTH_SETABI_HIT.load(Ordering::SeqCst),
        "setabi override must never be reached on missing auth or truncated actor payload"
    );

    // 3. Control: properly authorized `setabi` (`alice@active` targeting `alice`) reaches the
    //    override cleanly.
    let valid_tx = sign_tx(
        &spec,
        1,
        genesis_id,
        BlockSlot(GENESIS_SLOT.0 + 1),
        make_setabi_action(n("alice"), n("alice"), b"ok"),
        &alice_key(),
    );
    ctrl.push_transaction_speculative_with_options(
        &valid_tx,
        None,
        &SpeculativeTrxOptions::default(),
    )
    .expect("authorized setabi should succeed");
    assert!(
        NO_AUTH_SETABI_HIT.load(Ordering::SeqCst),
        "authorized setabi must reach the override"
    );
}

fn ram_charge_non_authorizer_override(
    ctx: &mut NativeActionContext<'_>,
    act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    // Mutate state first to prove rollback leaves account ABI & RAM untouched when validation fails.
    let mut out = ctx.invoke_core_handler(act)?;
    out.ram_deltas.push((EOSIO_ACCOUNT, 64));
    Ok(out)
}

fn ram_over_cap_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(n("alice"), 1); MAX_NATIVE_OVERRIDE_RAM_DELTAS + 1],
    })
}

fn ram_overflow_positive_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(n("alice"), i64::MAX), (n("alice"), 1)],
    })
}

fn ram_overflow_negative_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(n("alice"), i64::MIN), (n("alice"), -1)],
    })
}

fn ram_valid_charge_and_refund_override(
    _ctx: &mut NativeActionContext<'_>,
    _act: &Action,
) -> Result<NativeActionOutput, ChainError> {
    Ok(NativeActionOutput {
        skip_wasm: false,
        ram_deltas: vec![(n("alice"), 128), (EOSIO_ACCOUNT, -50)],
    })
}

#[test]
fn override_ram_deltas_validated_for_auth_cap_and_checked_arithmetic() {
    let spec = test_profile_spec();

    // Helper building a `test_v0` controller with one custom `setabi` override and `eosio` seeded
    // with 500 bytes of RAM usage (for refund checks).
    let make_ctrl = |handler: antelope_chain::NativeActionHandler| {
        let (mut state, genesis_id) = build_savanna_state(&spec, false);
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: EOSIO_ACCOUNT.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 500,
            })
            .unwrap();
        let mut builder =
            NativeActionRegistryBuilder::new("test_v0", "0.1.0", &["setabi"]).unwrap();
        builder.register_override("setabi", handler).unwrap();
        let registry = Arc::new(builder.build().unwrap());
        let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
            spec.clone(),
            state,
            ExecutionTier::Wasmi,
            None,
            ProtocolFeatureRegistry::spring_shared(),
        )
        .unwrap()
        .with_native_action_registry(registry)
        .unwrap()
        .with_action_admission_registry(Arc::new(
            antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
                "test_v0",
                "0.1.0",
                antelope_state::SlotMap::spring(),
                antelope_chain::ProfileActionHooks::NONE,
            )
            .unwrap(),
        ))
        .unwrap();
        ctrl.set_emit_ship_deltas(false);
        (ctrl, genesis_id)
    };

    // 1. Positive RAM delta for a non-authorizing account (`eosio`) on an `alice`-authorized action
    //    MUST be refused, and both `eosio` RAM and `alice` ABI/RAM MUST remain untouched.
    {
        let (mut ctrl, genesis_id) = make_ctrl(ram_charge_non_authorizer_override);
        let tx = sign_tx(
            &spec,
            1,
            genesis_id,
            BlockSlot(GENESIS_SLOT.0 + 1),
            make_setabi_action(n("alice"), n("alice"), b"should_roll_back"),
            &alice_key(),
        );
        let err = ctrl
            .push_transaction_speculative_with_options(&tx, None, &SpeculativeTrxOptions::default())
            .expect_err("charging RAM to non-authorizing account must fail");
        assert!(
            matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("non-authorizing account")),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(EOSIO_ACCOUNT.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            500
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0
        );
        assert!(
            ctrl.state()
                .get_account(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .abi
                .is_empty()
        );
    }

    // 2. Returning more than `MAX_NATIVE_OVERRIDE_RAM_DELTAS` entries MUST be refused.
    {
        let (mut ctrl, genesis_id) = make_ctrl(ram_over_cap_override);
        let tx = sign_tx(
            &spec,
            1,
            genesis_id,
            BlockSlot(GENESIS_SLOT.0 + 1),
            make_setabi_action(n("alice"), n("alice"), b"over_cap"),
            &alice_key(),
        );
        let err = ctrl
            .push_transaction_speculative_with_options(&tx, None, &SpeculativeTrxOptions::default())
            .expect_err("over-cap ram_deltas list must fail");
        assert!(
            matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("exceeding maximum")),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0
        );
    }

    // 3. Overflowing positive (`i64::MAX + 1`) and negative (`i64::MIN - 1`) RAM deltas MUST be
    //    refused via checked arithmetic (never wrapping or panicking).
    for (label, handler) in [
        (
            "positive overflow",
            ram_overflow_positive_override as antelope_chain::NativeActionHandler,
        ),
        (
            "negative overflow",
            ram_overflow_negative_override as antelope_chain::NativeActionHandler,
        ),
    ] {
        let (mut ctrl, genesis_id) = make_ctrl(handler);
        let tx = sign_tx(
            &spec,
            1,
            genesis_id,
            BlockSlot(GENESIS_SLOT.0 + 1),
            make_setabi_action(n("alice"), n("alice"), b"overflow"),
            &alice_key(),
        );
        let err = ctrl
            .push_transaction_speculative_with_options(&tx, None, &SpeculativeTrxOptions::default())
            .expect_err(&format!("{label} must fail cleanly via checked arithmetic"));
        assert!(
            matches!(err, ChainError::ValidationFailed { ref reason, .. } if reason.contains("overflow")),
            "{label}: unexpected error: {err:?}"
        );
        assert!(
            !err.is_local_fault(),
            "{label}: must be clean ValidationFailed, not panic"
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0
        );
    }

    // 4. Valid positive RAM delta for authorizing account (`alice`) plus negative RAM refund for
    //    another account (`eosio`) succeeds cleanly and updates RAM usage accurately.
    {
        let (mut ctrl, genesis_id) = make_ctrl(ram_valid_charge_and_refund_override);
        let tx = sign_tx(
            &spec,
            1,
            genesis_id,
            BlockSlot(GENESIS_SLOT.0 + 1),
            make_setabi_action(n("alice"), n("alice"), b"valid_ram"),
            &alice_key(),
        );
        let produced = ctrl
            .produce_block(
                ProduceBlockRequest {
                    slot: BlockSlot(GENESIS_SLOT.0 + 1),
                    expected_producer: Some(EOSIO_ACCOUNT),
                    qc: None,
                    qc_proof: None,
                    candidate_transactions: vec![tx],
                    additional_protocol_feature_activations: Vec::new(),
                    max_block_cpu_budget_us: None,
                    max_transaction_time_us: None,
                    production_deadline: None,
                },
                &producer_signer(),
                None,
            )
            .expect("valid positive auth RAM delta + negative refund must succeed");
        assert_eq!(produced.detailed.outcome.transactions_applied, 1);
        assert_eq!(
            produced.detailed.transaction_traces[0].action_traces[0]
                .account_ram_deltas
                .get(&n("alice"))
                .copied(),
            Some(128)
        );
        assert_eq!(
            produced.detailed.transaction_traces[0].action_traces[0]
                .account_ram_deltas
                .get(&EOSIO_ACCOUNT)
                .copied(),
            Some(-50)
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(n("alice").as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            128
        );
        assert_eq!(
            ctrl.state()
                .get_resource_usage(EOSIO_ACCOUNT.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            450
        );
    }
}
