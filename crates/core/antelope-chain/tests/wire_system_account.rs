//! Tests verifying runtime-configurable system accounts (`sysio` vs `eosio`)
//! driven strictly by `ChainSpec::identity` (zero network-name branches).

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use antelope_chain::{
    Authority, EOSIO_ACCOUNT, FeatureSet, NativeActionCtx, PermissionLookup, PermissionRecord,
    SystemAccounts, build_onblock_transaction_for, dispatch_native_action_for_spec,
    get_account_any_linked_actions, lookup_minimum_permission_for_system,
    update_producers_authority_for, well_known_name,
};
use antelope_primitives::{
    Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, ChainSpec, Checksum256,
    FcEncode, FcWriter, KeyWeight, Name, PermissionLevel, ProducerAuthority, WirePublicKey,
};
use antelope_state::types::{AccountRow, PermissionLinkRow};
use antelope_state::{ChainState, ReversibleLimits};

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid name")
}

fn load_spec(filename: &str) -> ChainSpec {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../../specs").join(filename);
    ChainSpec::from_toml_file(path).expect("load spec")
}

#[derive(Default)]
struct MockLookup {
    links: BTreeMap<(Name, Name, Name), Name>,
}

impl PermissionLookup for MockLookup {
    fn find_permission(&self, _level: PermissionLevel) -> Option<PermissionRecord> {
        None
    }

    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name> {
        self.links.get(&(authorizer, code, action)).copied()
    }
}

#[test]
fn identity_spec_derives_sysio_and_eosio_system_accounts() {
    let wire = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire.identity).expect("valid wire identity");
    assert_eq!(wire_sys.system_account, n("sysio"));
    assert_eq!(wire_sys.prods_account, n("sysio.prods"));
    assert_eq!(wire_sys.null_account, n("sysio.null"));
    assert_eq!(wire_sys.any_permission, n("sysio.any"));
    assert_eq!(wire_sys.code_permission, n("sysio.code"));
    assert_eq!(wire_sys.roa_account, n("sysio.roa"));

    let vaulta = load_spec("vaulta.toml");
    let spring_sys =
        SystemAccounts::from_identity(&vaulta.identity).expect("valid spring identity");
    assert_eq!(spring_sys.system_account, EOSIO_ACCOUNT);
    assert_eq!(spring_sys.prods_account, n("eosio.prods"));
    assert_eq!(spring_sys.null_account, n("eosio.null"));
    assert_eq!(spring_sys.any_permission, n("eosio.any"));
    assert_eq!(spring_sys.code_permission, n("eosio.code"));
    assert_eq!(spring_sys.roa_account, n("eosio.roa"));

    // Fallible `from_identity` MUST reject mismatched prefix instead of falling back silently.
    let mut mismatched_prefix = wire.identity.clone();
    mismatched_prefix.system_account_prefix = "eosio.".to_owned();
    assert!(
        SystemAccounts::from_identity(&mismatched_prefix).is_err(),
        "mismatched system_account_prefix must return Err"
    );

    // `ChainSpec::validate` ties [identity] to the protocol profile (no cross-profile mixing).
    let mut bad_wire = wire.clone();
    bad_wire.identity = vaulta.identity.clone();
    assert!(
        bad_wire.validate().is_err(),
        "WireSysioV1 with eosio identity must be rejected"
    );
    let mut bad_spring = vaulta.clone();
    bad_spring.identity = wire.identity.clone();
    assert!(
        bad_spring.validate().is_err(),
        "Spring with sysio identity must be rejected"
    );
}

#[test]
fn lookup_minimum_permission_uses_configured_system_account_and_any_permission() {
    let wire = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire.identity).expect("valid wire identity");
    let mut lookup = MockLookup::default();
    lookup
        .links
        .insert((n("alice"), n("demo"), n("ping")), n("sysio.any"));

    // `sysio::updateauth` is unlinkable under Wire.
    assert!(
        lookup_minimum_permission_for_system(
            &lookup,
            n("alice"),
            n("sysio"),
            n("updateauth"),
            wire_sys
        )
        .is_err()
    );
    // `eosio::updateauth` is NOT a native system action under Wire.
    assert_eq!(
        lookup_minimum_permission_for_system(
            &lookup,
            n("alice"),
            n("eosio"),
            n("updateauth"),
            wire_sys
        )
        .expect("non-system account action"),
        Some(n("active"))
    );
    // `sysio.any` resolves to `Ok(None)` (wildcard) under Wire.
    assert_eq!(
        lookup_minimum_permission_for_system(&lookup, n("alice"), n("demo"), n("ping"), wire_sys)
            .expect("sysio.any wildcard"),
        None
    );
}

#[test]
fn onblock_producers_authority_and_native_dispatch_honor_sysio_spec() {
    let wire = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire.identity).expect("valid wire identity");

    // 1. Implicit onblock targets `sysio::onblock` authorized by `sysio@active`.
    let onblock = build_onblock_transaction_for(
        wire_sys.system_account,
        &BlockHeader::default(),
        true,
        0,
        &Checksum256::ZERO,
    )
    .expect("build sysio::onblock");
    assert_eq!(onblock.actions[0].account, n("sysio"));
    assert_eq!(onblock.actions[0].name, n("onblock"));
    assert_eq!(onblock.actions[0].authorization[0].actor, n("sysio"));

    // 2. `update_producers_authority_for` updates `sysio.prods` (and leaves `eosio.prods` untouched).
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    for acct in [n("sysio.prods"), n("eosio.prods")] {
        state
            .put_permission(&antelope_state::types::PermissionRow {
                parent: n("owner").as_u64(),
                owner: acct.as_u64(),
                name: n("active").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: antelope_state::types::Authority {
                    threshold: 1,
                    keys: Vec::new(),
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
            })
            .expect("seed prods perm");
    }
    let producers = vec![ProducerAuthority {
        producer_name: n("bp1"),
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
        }),
    }];
    update_producers_authority_for(&mut state, wire_sys.prods_account, &producers)
        .expect("update sysio.prods");
    let sysio_prods = state
        .get_permission(n("sysio.prods").as_u64(), n("active").as_u64())
        .expect("read sysio.prods")
        .expect("sysio.prods@active exists");
    assert_eq!(sysio_prods.auth.accounts.len(), 1);
    assert_eq!(
        sysio_prods.auth.accounts[0].permission.actor,
        n("bp1").as_u64()
    );
    let eosio_prods = state
        .get_permission(n("eosio.prods").as_u64(), n("active").as_u64())
        .expect("read eosio.prods")
        .expect("eosio.prods@active exists");
    assert!(
        eosio_prods.auth.accounts.is_empty(),
        "eosio.prods must not be mutated under sysio spec"
    );

    // 3. `get_account_any_linked_actions` filters by `sysio.any`.
    state
        .put_permission_link(&PermissionLinkRow {
            account: n("alice").as_u64(),
            code: n("demo").as_u64(),
            message_type: n("act").as_u64(),
            required_permission: wire_sys.any_permission.as_u64(),
        })
        .expect("put link");
    let any_links =
        get_account_any_linked_actions(&state, n("alice"), wire_sys.any_permission).expect("links");
    assert_eq!(any_links, vec![(n("demo"), n("act"))]);

    // 4. `dispatch_native_action_for_spec` dispatches `sysio::linkauth` (using `sysio.any`)
    //    and ignores `eosio::linkauth` when configured with the Wire spec.
    for acct in [n("sysio"), n("alice"), n("demo")] {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: 0,
                abi: Vec::new(),
            })
            .expect("put account");
    }
    let mut link_data = FcWriter::new();
    n("alice").fc_encode(&mut link_data).unwrap();
    n("demo").fc_encode(&mut link_data).unwrap();
    n("ping").fc_encode(&mut link_data).unwrap();
    n("sysio.any").fc_encode(&mut link_data).unwrap();

    let features = FeatureSet::default();
    let eosio_act = Action {
        account: well_known_name("eosio"),
        name: n("linkauth"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: link_data.as_slice().to_vec(),
    };
    let mut ctx = NativeActionCtx {
        state: &mut state,
        features: &features,
        block_num: 1,
        pending_block_time_us: 0,
        pending_block_slot: 0,
        wasm_validator: None,
    };
    let ignored = dispatch_native_action_for_spec(&mut ctx, &wire, n("eosio"), &eosio_act)
        .expect("eosio ignored under sysio spec");
    assert!(!ignored.handled);

    let sysio_act = Action {
        account: n("sysio"),
        name: n("linkauth"),
        authorization: vec![PermissionLevel {
            actor: n("alice"),
            permission: n("active"),
        }],
        data: link_data.into_bytes(),
    };
    let handled = dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &sysio_act)
        .expect("sysio::linkauth with sysio.any must succeed");
    assert!(handled.handled);

    // Silence unused import warning for Authority if needed.
    let _ = Authority::default();
}

mod sysio_full_authorization_suite {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::str::FromStr;

    use antelope_chain::legacy_dpos::LegacyDposState;
    use antelope_chain::{
        ACCOUNT_FLAG_PRIVILEGED, ApplyActionParams, ApplyHostBackend, AuthCheckConfig, Authority,
        ChainPermissionRow, FeatureSet, NativeActionCtx, PermissionLevelWeight, ProtocolFeature,
        StatePermissionLookup, SystemAccounts, check_actions_authorization_for_host_for_system,
        check_actions_authorization_for_system, dispatch_native_action_for_spec,
        get_required_keys_for_system, put_chain_permission,
    };
    use antelope_crypto::PrivateKey;
    use antelope_host::HostBackend;
    use antelope_primitives::{
        Action, BlockSlot, ChainSpec, Checksum256, FcEncode, FcWriter, KeyWeight, Name,
        PermissionLevel, TimingSpec, Transaction, TransactionHeader, VarUint32, WirePublicKey,
    };
    use antelope_state::types::{
        AccountMetadataRow, AccountRow, ChainConfig, GlobalPropertyRow, PermissionLinkRow,
        ProtocolStateRow, ResourceUsageRow, UsageAccumulator,
    };
    use antelope_state::{ChainState, MemBackend, ReversibleLimits};

    fn n(s: &str) -> Name {
        Name::from_str(s).expect("valid name")
    }

    fn load_spec(filename: &str) -> ChainSpec {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = manifest_dir.join("../../../specs").join(filename);
        ChainSpec::from_toml_file(path).expect("load spec")
    }

    fn k1_key(seed: u8) -> WirePublicKey {
        PrivateKey::from_k1_bytes([seed; 32]).unwrap().public_key()
    }

    fn key_auth(key: WirePublicKey) -> Authority {
        Authority {
            threshold: 1,
            keys: vec![KeyWeight { key, weight: 1 }],
            accounts: Vec::new(),
            waits: Vec::new(),
        }
    }

    fn perm_auth(actor: Name, permission: Name) -> Authority {
        Authority {
            threshold: 1,
            keys: Vec::new(),
            accounts: vec![PermissionLevelWeight {
                permission: PermissionLevel { actor, permission },
                weight: 1,
            }],
            waits: Vec::new(),
        }
    }

    fn seed_account_with_auths(
        state: &mut ChainState<MemBackend>,
        account: Name,
        privileged: bool,
        owner_auth: Authority,
        active_auth: Authority,
    ) {
        state
            .put_account(&AccountRow {
                name: account.as_u64(),
                creation_date: 0,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: account.as_u64(),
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
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: account.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();
        put_chain_permission(
            state,
            &ChainPermissionRow {
                owner: account.as_u64(),
                name: n("owner").as_u64(),
                parent: 0,
                last_updated: 0,
                last_used: 0,
                auth: owner_auth,
            },
        )
        .unwrap();
        put_chain_permission(
            state,
            &ChainPermissionRow {
                owner: account.as_u64(),
                name: n("active").as_u64(),
                parent: n("owner").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: active_auth,
            },
        )
        .unwrap();
    }

    fn seed_globals(state: &mut ChainState<MemBackend>) {
        let mut head = [0u8; 32];
        head[..4].copy_from_slice(&1u32.to_be_bytes());
        state.record_block_summary(1, head).unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: ChainConfig {
                    base_per_transaction_net_usage: 12,
                    deferred_trx_expiration_window: 600,
                    max_transaction_delay: 3_600,
                    max_inline_action_size: 524_288,
                    max_authority_depth: 6,
                    ..Default::default()
                },
                chain_id: [0; 32],
                wasm_configuration: Default::default(),
            })
            .unwrap();
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: Vec::new(),
                preactivated_protocol_features: Vec::new(),
                whitelisted_intrinsics: Vec::new(),
                num_supported_key_types: 6,
            })
            .unwrap();
    }

    fn base_params<'a>(
        features: &'a FeatureSet,
        act: &'a Action,
        trx: &'a Transaction,
        receiver: Name,
    ) -> ApplyActionParams<'a> {
        ApplyActionParams {
            features,
            timing: TimingSpec::ANTELOPE_500MS,
            active_producers: &[],
            last_proposed_producers: &[],
            next_proposer_version: 1,
            receiver,
            act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: false,
            read_only: false,
            block_num: 2,
            pending_block_time_us: 10_000_000,
            publication_time_us: 10_000_000,
            trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 524_288,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_600,
            contracts_console: false,
            is_speculative_block: false,
            already_notified: BTreeSet::new(),
        }
    }

    fn encode_newaccount(creator: Name, new_acct: Name, key: WirePublicKey) -> Vec<u8> {
        let auth = key_auth(key);
        let mut w = FcWriter::new();
        creator.fc_encode(&mut w).unwrap();
        new_acct.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        w.into_bytes()
    }

    fn encode_updateauth(account: Name, perm: Name, parent: Name, auth: &Authority) -> Vec<u8> {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        perm.fc_encode(&mut w).unwrap();
        parent.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        w.into_bytes()
    }

    fn encode_linkauth(account: Name, code: Name, msg_type: Name, req: Name) -> Vec<u8> {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        code.fc_encode(&mut w).unwrap();
        msg_type.fc_encode(&mut w).unwrap();
        req.fc_encode(&mut w).unwrap();
        w.into_bytes()
    }

    fn encode_unlinkauth(account: Name, code: Name, msg_type: Name) -> Vec<u8> {
        let mut w = FcWriter::new();
        account.fc_encode(&mut w).unwrap();
        code.fc_encode(&mut w).unwrap();
        msg_type.fc_encode(&mut w).unwrap();
        w.into_bytes()
    }

    #[test]
    fn block_level_and_host_intrinsic_authorization_match_under_sysio() {
        let wire = load_spec("wire-testnet.toml");
        let wire_sys = SystemAccounts::from_identity(&wire.identity).unwrap();
        let wire_features = FeatureSet::from_spec(&wire);

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_globals(&mut state);

        let alice_owner_key = k1_key(0x11);
        let alice_active_key = k1_key(0x12);
        let alice_sub_key = k1_key(0x13);

        seed_account_with_auths(
            &mut state,
            n("sysio"),
            true,
            key_auth(k1_key(0x01)),
            key_auth(k1_key(0x01)),
        );
        seed_account_with_auths(
            &mut state,
            n("eosio"),
            false,
            key_auth(k1_key(0x02)),
            key_auth(k1_key(0x02)),
        );
        seed_account_with_auths(
            &mut state,
            n("demo"),
            false,
            key_auth(k1_key(0x03)),
            key_auth(k1_key(0x03)),
        );
        seed_account_with_auths(
            &mut state,
            n("alice"),
            false,
            key_auth(alice_owner_key.clone()),
            key_auth(alice_active_key.clone()),
        );
        put_chain_permission(
            &mut state,
            &ChainPermissionRow {
                owner: n("alice").as_u64(),
                name: n("sub").as_u64(),
                parent: n("active").as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: key_auth(alice_sub_key.clone()),
            },
        )
        .unwrap();

        // Link `alice` -> `demo::open` to `sysio.any` wildcard.
        state
            .put_permission_link(&PermissionLinkRow {
                account: n("alice").as_u64(),
                code: n("demo").as_u64(),
                message_type: n("open").as_u64(),
                required_permission: wire_sys.any_permission.as_u64(),
            })
            .unwrap();

        let cfg = AuthCheckConfig {
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_600,
            provided_delay_us: 0,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: wire_features.fix_linkauth_restriction_enabled(),
            block_num: 2,
        };

        // 1. `sysio.any` wildcard allows `alice@sub` on `demo::open` at both block-level and host intrinsic.
        let open_act = Action {
            account: n("demo"),
            name: n("open"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("sub"),
            }],
            data: Vec::new(),
        };
        let sub_keys = BTreeSet::from([alice_sub_key.clone()]);
        check_actions_authorization_for_system(
            &StatePermissionLookup(&state),
            std::slice::from_ref(&open_act),
            &sub_keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
            wire_sys,
        )
        .expect("block-level auth accepts sysio.any wildcard");

        let host_ok = check_actions_authorization_for_host_for_system(
            &StatePermissionLookup(&state),
            std::slice::from_ref(&open_act),
            &sub_keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
            wire_sys,
        )
        .expect("host auth helper must not trap");
        assert!(host_ok, "host auth helper must accept sysio.any wildcard");

        // 2. `sysio::linkauth(alice, sysio, updateauth, sub)` MUST trap/reject as unlinkable under Wire;
        //    whereas `sysio::linkauth(alice, eosio, updateauth, sub)` MUST succeed under Wire because
        //    `eosio` is NOT the system account on Wire.
        let bad_sysio_link = Action {
            account: n("sysio"),
            name: n("linkauth"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: encode_linkauth(n("alice"), n("sysio"), n("updateauth"), n("sub")),
        };
        let ok_eosio_link = Action {
            account: n("sysio"),
            name: n("linkauth"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: encode_linkauth(n("alice"), n("eosio"), n("updateauth"), n("sub")),
        };
        let active_keys = BTreeSet::from([alice_active_key.clone()]);
        assert!(
            check_actions_authorization_for_system(
                &StatePermissionLookup(&state),
                std::slice::from_ref(&bad_sysio_link),
                &active_keys,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
                wire_sys,
            )
            .is_err(),
            "sysio::linkauth targeting sysio::updateauth must fail under Wire"
        );
        check_actions_authorization_for_system(
            &StatePermissionLookup(&state),
            std::slice::from_ref(&ok_eosio_link),
            &active_keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
            wire_sys,
        )
        .expect("sysio::linkauth targeting non-system eosio::updateauth must succeed under Wire");

        // 3. `sysio::unlinkauth` on `sysio.any` link succeeds with `alice@sub` under Wire.
        let unlink_any = Action {
            account: n("sysio"),
            name: n("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("sub"),
            }],
            data: encode_unlinkauth(n("alice"), n("demo"), n("open")),
        };
        check_actions_authorization_for_system(
            &StatePermissionLookup(&state),
            std::slice::from_ref(&unlink_any),
            &sub_keys,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &cfg,
            wire_sys,
        )
        .expect("sysio::unlinkauth on sysio.any link succeeds with sub permission");

        // 4. `sysio::updateauth` for `alice@owner` rejects `alice@active` (returns Ok(false) on host).
        let update_owner = Action {
            account: n("sysio"),
            name: n("updateauth"),
            authorization: vec![PermissionLevel {
                actor: n("alice"),
                permission: n("active"),
            }],
            data: encode_updateauth(
                n("alice"),
                n("owner"),
                Name::EMPTY,
                &key_auth(alice_owner_key.clone()),
            ),
        };
        assert!(
            check_actions_authorization_for_system(
                &StatePermissionLookup(&state),
                std::slice::from_ref(&update_owner),
                &active_keys,
                &BTreeSet::new(),
                &BTreeSet::new(),
                &cfg,
                wire_sys,
            )
            .is_err(),
            "sysio::updateauth(owner) declared with active must fail"
        );

        // 5. Full `ApplyHostBackend::check_transaction_authorization` intrinsic under `wire_sys`.
        let encode_trx = |act: Action| -> Vec<u8> {
            Transaction {
                header: TransactionHeader::default(),
                context_free_actions: Vec::new(),
                actions: vec![act],
                transaction_extensions: Vec::new(),
            }
            .to_fc_bytes()
            .unwrap()
        };
        let encode_keys = |keys: Vec<WirePublicKey>| -> Vec<u8> {
            let mut w = FcWriter::new();
            keys.fc_encode(&mut w).unwrap();
            w.into_bytes()
        };

        let host_trx = Transaction::default();
        let host_act = Action {
            account: n("demo"),
            name: n("check"),
            authorization: Vec::new(),
            data: Vec::new(),
        };
        let mut backend = ApplyHostBackend::new(
            &mut state,
            base_params(&wire_features, &host_act, &host_trx, n("demo")),
        )
        .with_system_accounts(wire_sys);

        // 5a. `sysio.any` wildcard passes via host intrinsic.
        assert!(
            backend
                .check_transaction_authorization(
                    &encode_trx(open_act.clone()),
                    &encode_keys(vec![alice_sub_key.clone()]),
                    &[],
                )
                .unwrap(),
            "host check_transaction_authorization must accept sysio.any wildcard"
        );
        // 5b. `sysio::linkauth(alice, sysio, updateauth)` traps (Err), matching block-level checks.
        assert!(
            backend
                .check_transaction_authorization(
                    &encode_trx(bad_sysio_link),
                    &encode_keys(vec![alice_active_key.clone()]),
                    &[],
                )
                .is_err(),
            "host check_transaction_authorization must trap on unlinkable sysio::updateauth"
        );
        // 5c. `sysio::linkauth(alice, eosio, updateauth)` succeeds (Ok(true)) under Wire.
        assert!(
            backend
                .check_transaction_authorization(
                    &encode_trx(ok_eosio_link),
                    &encode_keys(vec![alice_active_key.clone()]),
                    &[],
                )
                .unwrap(),
            "host check_transaction_authorization must accept non-system eosio::updateauth under Wire"
        );
        // 5d. `sysio::updateauth(owner)` with `active` returns Ok(false) (irrelevant auth).
        assert!(
            !backend
                .check_transaction_authorization(
                    &encode_trx(update_owner),
                    &encode_keys(vec![alice_active_key.clone()]),
                    &[],
                )
                .unwrap(),
            "host check_transaction_authorization must return false for irrelevant sysio::updateauth"
        );

        // 6. `get_required_keys_for_system` also honors `sysio.any` under Wire.
        let req_keys = get_required_keys_for_system(
            &state,
            &wire_features,
            &Transaction {
                actions: vec![open_act],
                ..Transaction::default()
            },
            &[alice_active_key, alice_sub_key.clone()],
            2,
            wire_sys,
        )
        .unwrap();
        assert_eq!(req_keys, vec![alice_sub_key]);
    }

    #[test]
    fn inline_and_deferred_send_use_sysio_code_under_wire_and_eosio_code_under_spring() {
        let wire = load_spec("wire-testnet.toml");
        let wire_sys = SystemAccounts::from_identity(&wire.identity).unwrap();
        let wire_features = FeatureSet::from_spec(&wire);

        let vaulta = load_spec("vaulta.toml");
        let spring_sys = SystemAccounts::from_identity(&vaulta.identity).unwrap();
        let mut spring_features = FeatureSet::empty();
        spring_features
            .activate(ProtocolFeature::RestrictActionToSelf, 1)
            .unwrap();
        spring_features
            .activate(ProtocolFeature::FixLinkauthRestriction, 1)
            .unwrap();

        let make_state = |code_perm: Name| {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            seed_globals(&mut state);
            seed_account_with_auths(
                &mut state,
                n("vault"),
                false,
                key_auth(k1_key(0x21)),
                perm_auth(n("caller"), code_perm),
            );
            seed_account_with_auths(
                &mut state,
                n("caller"),
                false,
                key_auth(k1_key(0x22)),
                key_auth(k1_key(0x22)),
            );
            seed_account_with_auths(
                &mut state,
                n("target"),
                false,
                key_auth(k1_key(0x23)),
                key_auth(k1_key(0x23)),
            );
            state
        };

        let inline_act = Action {
            account: n("target"),
            name: n("transfer"),
            authorization: vec![PermissionLevel {
                actor: n("vault"),
                permission: n("active"),
            }],
            data: vec![1, 2, 3],
        };
        let inline_bytes = inline_act.to_fc_bytes().unwrap();

        let deferred_trx = Transaction {
            header: TransactionHeader {
                delay_sec: VarUint32(1),
                ..TransactionHeader::default()
            },
            context_free_actions: Vec::new(),
            actions: vec![inline_act.clone()],
            transaction_extensions: Vec::new(),
        };
        let deferred_bytes = deferred_trx.to_fc_bytes().unwrap();

        let outer_act = Action {
            account: n("caller"),
            name: n("run"),
            authorization: vec![PermissionLevel {
                actor: n("caller"),
                permission: n("active"),
            }],
            data: Vec::new(),
        };
        let outer_trx = Transaction {
            actions: vec![outer_act.clone()],
            ..Transaction::default()
        };

        // --- Wire profile (`sysio.code`) ---
        // 1a. Inline send succeeds when `vault@active` trusts `caller@sysio.code`;
        //     `send_deferred` is removed at Wire genesis and fails closed even with valid auth.
        let mut state_sysio = make_state(wire_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_sysio,
                base_params(&wire_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(wire_sys);
            backend
                .send_inline(&inline_bytes)
                .expect("Wire send_inline must authorize via caller@sysio.code");
            assert!(
                backend
                    .send_deferred(1, n("caller"), &deferred_bytes, false)
                    .is_err(),
                "Wire send_deferred must be rejected (deferred transactions removed at Wire genesis)"
            );
            let out = backend.into_outputs();
            assert_eq!(out.inline_actions.len(), 1);
        }

        // 1b. Inline send REJECTS under Wire when `vault@active` only trusts `caller@eosio.code`.
        let mut state_wrong = make_state(spring_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_wrong,
                base_params(&wire_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(wire_sys);
            assert!(
                backend.send_inline(&inline_bytes).is_err(),
                "Wire send_inline must NOT accept caller@eosio.code"
            );
            assert!(
                backend
                    .send_deferred(2, n("caller"), &deferred_bytes, false)
                    .is_err(),
                "Wire send_deferred must NOT accept caller@eosio.code"
            );
        }

        // 1c. Deferred authorization path itself honors `system_accounts.code_permission`
        //     when deferred transactions are enabled on a non-Wire feature set.
        let mut state_deferred_sysio = make_state(wire_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_deferred_sysio,
                base_params(&spring_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(wire_sys);
            backend
                .send_deferred(1, n("caller"), &deferred_bytes, false)
                .expect("deferred send with wire_sys must authorize via caller@sysio.code");
        }
        let mut state_deferred_wrong = make_state(spring_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_deferred_wrong,
                base_params(&spring_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(wire_sys);
            assert!(
                backend
                    .send_deferred(2, n("caller"), &deferred_bytes, false)
                    .is_err(),
                "deferred send with wire_sys must NOT accept caller@eosio.code"
            );
        }

        // --- Spring profile (`eosio.code`) parity unchanged ---
        // 2a. Inline & deferred send succeed under Spring when `vault@active` trusts `caller@eosio.code`.
        let mut state_eosio = make_state(spring_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_eosio,
                base_params(&spring_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(spring_sys);
            backend
                .send_inline(&inline_bytes)
                .expect("Spring send_inline must authorize via caller@eosio.code");
            backend
                .send_deferred(3, n("caller"), &deferred_bytes, false)
                .expect("Spring send_deferred must authorize via caller@eosio.code");
        }

        // 2b. Inline & deferred send REJECT under Spring when `vault@active` only trusts `caller@sysio.code`.
        let mut state_spring_wrong = make_state(wire_sys.code_permission);
        {
            let mut backend = ApplyHostBackend::new(
                &mut state_spring_wrong,
                base_params(&spring_features, &outer_act, &outer_trx, n("caller")),
            )
            .with_system_accounts(spring_sys);
            assert!(
                backend.send_inline(&inline_bytes).is_err(),
                "Spring send_inline must NOT accept caller@sysio.code"
            );
            assert!(
                backend
                    .send_deferred(4, n("caller"), &deferred_bytes, false)
                    .is_err(),
                "Spring send_deferred must NOT accept caller@sysio.code"
            );
        }
    }

    #[test]
    fn native_newaccount_and_updateauth_enforce_system_prefix_for_sysio_and_eosio() {
        let wire = load_spec("wire-testnet.toml");
        let vaulta = load_spec("vaulta.toml");
        let key = k1_key(0x31);

        // --- Wire profile (`sysio.`) ---
        {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            seed_globals(&mut state);
            seed_account_with_auths(
                &mut state,
                n("sysio"),
                true,
                key_auth(key.clone()),
                key_auth(key.clone()),
            );
            seed_account_with_auths(
                &mut state,
                n("alice"),
                false,
                key_auth(key.clone()),
                key_auth(key.clone()),
            );

            let features = FeatureSet::from_spec(&wire);
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &features,
                block_num: 2,
                pending_block_time_us: 10_000_000,
                pending_block_slot: 20,
                wasm_validator: None,
            };

            // Non-privileged `alice` creating `sysio.foo` MUST be rejected.
            let bad_acct = Action {
                account: n("sysio"),
                name: n("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_newaccount(n("alice"), n("sysio.foo"), key.clone()),
            };
            let err = dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &bad_acct)
                .expect_err("non-privileged account must not create sysio.* account");
            assert!(
                err.to_string().contains("sysio.*"),
                "unexpected error: {err}"
            );

            // Privileged `sysio` creating `sysio.foo` MUST succeed.
            let priv_acct = Action {
                account: n("sysio"),
                name: n("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: n("sysio"),
                    permission: n("active"),
                }],
                data: encode_newaccount(n("sysio"), n("sysio.foo"), key.clone()),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &priv_acct)
                    .expect("privileged sysio can create sysio.foo")
                    .handled
            );

            // Non-privileged `alice` creating `eosio.foo` under Wire is NOT reserved and succeeds.
            let eosio_named = Action {
                account: n("sysio"),
                name: n("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_newaccount(n("alice"), n("eosio.foo"), key.clone()),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &eosio_named)
                    .expect("eosio.* is not a reserved prefix under Wire")
                    .handled
            );

            // `sysio::updateauth` creating reserved `sysio.custom` permission MUST be rejected.
            let bad_perm = Action {
                account: n("sysio"),
                name: n("updateauth"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_updateauth(
                    n("alice"),
                    n("sysio.custom"),
                    n("active"),
                    &key_auth(key.clone()),
                ),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &bad_perm).is_err(),
                "updateauth must reject reserved sysio.* permission prefix under Wire"
            );

            // `sysio::updateauth` creating `eosio.custom` permission under Wire succeeds,
            // and authority referencing `alice@sysio.code` passes precondition while `alice@eosio.code` fails.
            let ok_perm = Action {
                account: n("sysio"),
                name: n("updateauth"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_updateauth(
                    n("alice"),
                    n("eosio.custom"),
                    n("active"),
                    &perm_auth(n("alice"), n("sysio.code")),
                ),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &ok_perm)
                    .expect("eosio.custom permission with sysio.code authority succeeds under Wire")
                    .handled
            );
            let bad_code_ref = Action {
                account: n("sysio"),
                name: n("updateauth"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_updateauth(
                    n("alice"),
                    n("custom2"),
                    n("active"),
                    &perm_auth(n("alice"), n("eosio.code")),
                ),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &wire, n("sysio"), &bad_code_ref)
                    .is_err(),
                "updateauth referencing non-existent alice@eosio.code must fail under Wire"
            );
        }

        // --- Spring profile (`eosio.`) parity unchanged ---
        {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            seed_globals(&mut state);
            seed_account_with_auths(
                &mut state,
                n("eosio"),
                true,
                key_auth(key.clone()),
                key_auth(key.clone()),
            );
            seed_account_with_auths(
                &mut state,
                n("alice"),
                false,
                key_auth(key.clone()),
                key_auth(key.clone()),
            );

            let features = FeatureSet::from_spec(&vaulta);
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &features,
                block_num: 2,
                pending_block_time_us: 10_000_000,
                pending_block_slot: 20,
                wasm_validator: None,
            };

            let bad_eosio_acct = Action {
                account: n("eosio"),
                name: n("newaccount"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_newaccount(n("alice"), n("eosio.foo"), key.clone()),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &vaulta, n("eosio"), &bad_eosio_acct)
                    .is_err(),
                "Spring must still reject non-privileged eosio.* account creation"
            );

            let bad_eosio_perm = Action {
                account: n("eosio"),
                name: n("updateauth"),
                authorization: vec![PermissionLevel {
                    actor: n("alice"),
                    permission: n("active"),
                }],
                data: encode_updateauth(
                    n("alice"),
                    n("eosio.custom"),
                    n("active"),
                    &key_auth(key.clone()),
                ),
            };
            assert!(
                dispatch_native_action_for_spec(&mut ctx, &vaulta, n("eosio"), &bad_eosio_perm)
                    .is_err(),
                "Spring must still reject reserved eosio.* permission creation"
            );
        }
    }

    #[test]
    fn legacy_dpos_from_genesis_for_system_honors_system_accounts() {
        let wire = load_spec("wire-testnet.toml");
        let wire_sys = SystemAccounts::from_identity(&wire.identity).unwrap();
        let state = LegacyDposState::from_genesis_for_system(
            Checksum256([0x44; 32]),
            BlockSlot(10),
            k1_key(0x55),
            TimingSpec::ANTELOPE_500MS,
            wire_sys,
        )
        .unwrap();
        assert_eq!(state.active_schedule().producers.len(), 1);
        assert_eq!(
            state.active_schedule().producers[0].producer_name,
            n("sysio")
        );

        let spring_state = LegacyDposState::from_genesis(
            Checksum256([0x44; 32]),
            BlockSlot(10),
            k1_key(0x55),
            TimingSpec::ANTELOPE_500MS,
        )
        .unwrap();
        assert_eq!(
            spring_state.active_schedule().producers[0].producer_name,
            n("eosio")
        );
    }
}
