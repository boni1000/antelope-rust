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
