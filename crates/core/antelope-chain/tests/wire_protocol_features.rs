//! Parity tests for the runtime-selected Wire Protocol Feature Registry
//! (`specs/wire-sysio-parity.md` lines 80-95).

use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;

use antelope_chain::{
    ApplyActionParams, ApplyHostBackend, FeatureError, FeatureRecognitionStatus, FeatureSet,
    ProtocolFeature, RESERVED_PRIVATE_FORK_FEATURE_ID, SystemAccounts, WireProtocolFeature,
    alcor_mldsa_verify_feature_digest, apply_protocol_feature_activations_checked,
};
use antelope_host::{HostBackend, HostError};
use antelope_primitives::{
    Action, ChainSpec, Checksum256, Name, ProtocolProfile, TimingSpec, Transaction,
};
use antelope_state::types::ProtocolStateRow;
use antelope_state::{ChainState, MemBackend, ReversibleLimits, UndoLevel};

const WIRE_FIRST_DIGEST: &str = "c1a809f66a9ee810e6e9dfc9bfda8bb790a3a8f1b3f64c23ad8f88fb7f5d51ba";
const WIRE_SECOND_DIGEST: &str = "3c1aa49149823e40c890b6daa2d605c55d75da860aa4c4fb45d4b5b4dd08745f";

fn n(s: &str) -> Name {
    Name::from_str(s).expect("valid name")
}

fn load_spec(filename: &str) -> ChainSpec {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../../specs").join(filename);
    ChainSpec::from_toml_file(path).expect("load spec")
}

fn wire_state_with_allowlist(allowlist: Vec<String>) -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: Vec::new(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: allowlist,
            num_supported_key_types: 6,
        })
        .unwrap();
    state
}

#[allow(clippy::too_many_arguments)]
fn host_params<'a>(
    features: &'a FeatureSet,
    act: &'a Action,
    trx: &'a Transaction,
    receiver: Name,
    privileged: bool,
    read_only: bool,
    block_num: u32,
    pending_block_time_us: i64,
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
        privileged,
        read_only,
        block_num,
        pending_block_time_us,
        publication_time_us: pending_block_time_us,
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

#[test]
fn wire_builtins_pin_exact_digests_and_reserve_id_500000() {
    assert_eq!(WireProtocolFeature::ALL.len(), 2);

    let first = WireProtocolFeature::ReservedFirstProtocolFeature;
    let second = WireProtocolFeature::ReservedSecondProtocolFeature;

    assert_eq!(first.id(), 0);
    assert_eq!(first.codename(), "RESERVED_FIRST_PROTOCOL_FEATURE");
    assert!(!first.preactivation_required());
    assert_eq!(first.default_digest().to_string(), WIRE_FIRST_DIGEST);

    assert_eq!(second.id(), 1);
    assert_eq!(second.codename(), "RESERVED_SECOND_PROTOCOL_FEATURE");
    assert!(second.preactivation_required());
    assert_eq!(second.default_digest().to_string(), WIRE_SECOND_DIGEST);

    assert_eq!(WireProtocolFeature::from_id(0), Some(first));
    assert_eq!(WireProtocolFeature::from_id(1), Some(second));
    assert_eq!(
        WireProtocolFeature::from_id(RESERVED_PRIVATE_FORK_FEATURE_ID),
        None,
        "ID 500000 must remain reserved, not a third Wire builtin"
    );
    assert_eq!(
        WireProtocolFeature::from_codename("RESERVED_FIRST_PROTOCOL_FEATURE"),
        Some(first)
    );
    assert_eq!(
        WireProtocolFeature::from_codename("RESERVED_SECOND_PROTOCOL_FEATURE"),
        Some(second)
    );
    assert_eq!(
        WireProtocolFeature::from_default_digest(&first.default_digest()),
        Some(first)
    );
    assert_eq!(
        WireProtocolFeature::from_default_digest(&second.default_digest()),
        Some(second)
    );
}

#[test]
fn wire_and_spring_profiles_strictly_reject_each_others_digests() {
    let wire_spec = load_spec("wire-testnet.toml");
    let spring_spec = load_spec("vaulta.toml");

    let mut wire_fs = FeatureSet::from_spec(&wire_spec);
    let mut spring_fs = FeatureSet::from_spec(&spring_spec);
    assert_eq!(wire_fs.profile(), ProtocolProfile::WireSysioV1);
    assert_eq!(spring_fs.profile(), ProtocolProfile::Spring);

    let wire_first = WireProtocolFeature::ReservedFirstProtocolFeature.default_digest();
    let wire_second = WireProtocolFeature::ReservedSecondProtocolFeature.default_digest();
    let empty_set = BTreeSet::new();

    // 1. Wire profile rejects ALL Spring builtin digests + extensions.
    for spring_feat in ProtocolFeature::ALL
        .into_iter()
        .chain(ProtocolFeature::PQ_FEATURES)
        .chain([ProtocolFeature::ModernCryptoV2])
    {
        let digest = spring_feat.default_digest();
        assert_eq!(
            wire_fs.is_recognized(&digest, 1_000),
            FeatureRecognitionStatus::Unrecognized,
            "Wire must not recognize Spring feature {spring_feat:?}"
        );
        assert_eq!(
            wire_fs.validate_preactivate(&digest, 1_000, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );
        assert_eq!(
            wire_fs.validate_header_activations(1_000, &empty_set, &[digest]),
            Err(FeatureError::Unrecognized(digest))
        );
        assert_eq!(
            wire_fs.activate(spring_feat, 2),
            Err(FeatureError::Unrecognized(digest))
        );
        assert!(!wire_fs.is_activated(spring_feat));
    }
    let alcor_digest = alcor_mldsa_verify_feature_digest();
    assert_eq!(
        wire_fs.is_recognized(&alcor_digest, 1_000),
        FeatureRecognitionStatus::Unrecognized
    );

    // State-level activation also rejects Spring digests under Wire.
    let mut wire_state = wire_state_with_allowlist(vec!["sysio_assert".to_owned()]);
    assert!(
        apply_protocol_feature_activations_checked(
            &mut wire_state,
            &wire_fs,
            &[ProtocolFeature::PreactivateFeature.default_digest()],
            2,
        )
        .is_err(),
        "Wire block activation must reject Spring PREACTIVATE_FEATURE digest"
    );

    // 2. Spring profile rejects BOTH Wire builtin digests.
    for (wire_feat, digest) in [
        (
            WireProtocolFeature::ReservedFirstProtocolFeature,
            wire_first,
        ),
        (
            WireProtocolFeature::ReservedSecondProtocolFeature,
            wire_second,
        ),
    ] {
        assert_eq!(
            spring_fs.is_recognized(&digest, 1_000),
            FeatureRecognitionStatus::Unrecognized,
            "Spring must not recognize Wire feature {wire_feat:?}"
        );
        assert_eq!(
            spring_fs.validate_preactivate(&digest, 1_000, &[], &[]),
            Err(FeatureError::Unrecognized(digest))
        );
        assert_eq!(
            spring_fs.validate_header_activations(1_000, &empty_set, &[digest]),
            Err(FeatureError::Unrecognized(digest))
        );
        assert_eq!(
            spring_fs.activate_wire(wire_feat, 2),
            Err(FeatureError::Unrecognized(digest))
        );
        assert!(!spring_fs.is_wire_activated(wire_feat));
    }

    let mut spring_state = wire_state_with_allowlist(vec!["eosio_assert".to_owned()]);
    assert!(
        apply_protocol_feature_activations_checked(
            &mut spring_state,
            &spring_fs,
            &[wire_first],
            2,
        )
        .is_err(),
        "Spring block activation must reject Wire RESERVED_FIRST_PROTOCOL_FEATURE digest"
    );
}

#[test]
fn wire_direct_first_succeeds_direct_second_fails_and_omission_after_preactivation_fails() {
    let wire_spec = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire_spec.identity).unwrap();
    let first = WireProtocolFeature::ReservedFirstProtocolFeature;
    let second = WireProtocolFeature::ReservedSecondProtocolFeature;
    let first_digest = first.default_digest();
    let second_digest = second.default_digest();

    let initial_allowlist = vec!["sysio_assert".to_owned(), "kv_get".to_owned()];
    let mut state = wire_state_with_allowlist(initial_allowlist.clone());
    let mut features = FeatureSet::from_spec(&wire_spec);
    let empty = BTreeSet::new();

    // 1. Direct activation of FIRST (no prior preactivation) succeeds, records height,
    //    does NOT alias Spring ID 0 (`PREACTIVATE_FEATURE`), and does NOT alter host allowlist.
    assert!(!features.requires_preactivation(&first_digest));
    features
        .validate_header_activations(10_000_000, &empty, &[first_digest])
        .expect("Wire header validation accepts direct FIRST");
    apply_protocol_feature_activations_checked(&mut state, &features, &[first_digest], 2)
        .expect("direct FIRST activation must succeed without prior preactivation");
    features.activate_digest_at(first_digest, 2);

    assert!(features.is_wire_activated(first));
    assert_eq!(features.wire_activation_block(first), Some(2));
    assert!(
        !features.is_activated(ProtocolFeature::PreactivateFeature),
        "activating Wire ID 0 must NOT alias Spring PREACTIVATE_FEATURE"
    );
    let ps = state.get_protocol_state().unwrap().unwrap();
    assert_eq!(ps.whitelisted_intrinsics, initial_allowlist);
    assert_eq!(ps.activated_protocol_features.len(), 1);
    assert_eq!(
        ps.activated_protocol_features[0].feature_digest,
        first_digest.0
    );
    assert_eq!(ps.activated_protocol_features[0].activation_block_num, 2);

    // 2. Direct activation of SECOND without prior preactivation MUST be rejected.
    assert!(features.requires_preactivation(&second_digest));
    let err =
        apply_protocol_feature_activations_checked(&mut state, &features, &[second_digest], 3)
            .expect_err("direct SECOND activation without preactivation must fail");
    assert!(
        err.to_string()
            .contains("without prior required preactivation"),
        "unexpected error: {err}"
    );
    assert!(!features.is_wire_activated(second));

    // 3. Preactivate SECOND via host intrinsic (enforcing read-only & privileged checks).
    let act = Action {
        account: n("sysio"),
        name: n("activate"),
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let trx = Transaction {
        actions: vec![act.clone()],
        ..Transaction::default()
    };

    // 3a. Read-only transaction MUST be rejected.
    {
        let mut ro_backend = ApplyHostBackend::new(
            &mut state,
            host_params(&features, &act, &trx, n("sysio"), true, true, 3, 10_500_000),
        )
        .with_system_accounts(wire_sys);
        assert!(matches!(
            ro_backend.preactivate_feature(&second_digest),
            Err(HostError::ReadOnlyViolation { .. })
        ));
    }

    // 3b. Non-privileged receiver MUST be rejected.
    {
        let mut unpriv_backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &features,
                &act,
                &trx,
                n("alice"),
                false,
                false,
                3,
                10_500_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(matches!(
            unpriv_backend.preactivate_feature(&second_digest),
            Err(HostError::PrivilegedRequired { .. })
        ));
    }

    // 3c. Privileged writable call queues SECOND; duplicate and already-active FIRST are rejected.
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                3,
                10_500_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(
            backend.preactivate_feature(&first_digest).is_err(),
            "already-activated FIRST cannot be preactivated again"
        );
        backend
            .preactivate_feature(&second_digest)
            .expect("privileged preactivate_feature(SECOND) succeeds");
        assert!(
            backend.preactivate_feature(&second_digest).is_err(),
            "duplicate preactivation of SECOND must be rejected"
        );
        assert!(
            !backend.is_feature_activated(&second_digest),
            "preactivated SECOND must NOT report active before next block activation"
        );
    }

    // 4. At next block start, omitting queued SECOND (empty activation list) MUST fail!
    let omit_err = apply_protocol_feature_activations_checked(&mut state, &features, &[], 4)
        .expect_err("omitting preactivated SECOND at next block start must fail");
    assert!(
        omit_err.to_string().contains(
            "There are pre-activated protocol features that were not activated at the start of this block"
        ),
        "unexpected error: {omit_err}"
    );

    // 5. Duplicate activation of SECOND in the same block MUST fail!
    let dup_err = apply_protocol_feature_activations_checked(
        &mut state,
        &features,
        &[second_digest, second_digest],
        4,
    )
    .expect_err("duplicate activation of SECOND in one block must fail");
    assert!(
        dup_err
            .to_string()
            .contains("attempted duplicate activation within a single block"),
        "unexpected error: {dup_err}"
    );

    // 6. Activating exact queued SECOND succeeds, clears queue, records block height 4,
    //    and preserves host allowlist unchanged.
    apply_protocol_feature_activations_checked(&mut state, &features, &[second_digest], 4)
        .expect("activating queued SECOND at block 4 must succeed");
    features.activate_digest_at(second_digest, 4);

    assert!(features.is_wire_activated(second));
    assert_eq!(features.wire_activation_block(second), Some(4));
    assert_eq!(features.activated_count(), 2);

    let ps_after = state.get_protocol_state().unwrap().unwrap();
    assert!(ps_after.preactivated_protocol_features.is_empty());
    assert_eq!(ps_after.whitelisted_intrinsics, initial_allowlist);
    assert_eq!(ps_after.activated_protocol_features.len(), 2);
    assert_eq!(
        ps_after.activated_protocol_features[1].feature_digest,
        second_digest.0
    );
    assert_eq!(
        ps_after.activated_protocol_features[1].activation_block_num,
        4
    );
}

#[test]
fn wire_preactivation_subjective_restrictions_and_dependencies_enforced() {
    let wire_spec = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire_spec.identity).unwrap();
    let second_digest = WireProtocolFeature::ReservedSecondProtocolFeature.default_digest();

    let mut features = FeatureSet::from_spec(&wire_spec);
    features.set_earliest_activation_time(second_digest, 20_000_000);

    // Custom Wire fork feature depending on SECOND.
    let child_digest = Checksum256([0x77; 32]);
    features.register_custom_feature_spec(child_digest, vec![second_digest], true, 0);

    let mut state = wire_state_with_allowlist(Vec::new());
    let act = Action {
        account: n("sysio"),
        name: n("activate"),
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let trx = Transaction {
        actions: vec![act.clone()],
        ..Transaction::default()
    };

    // 1. Too early rejected.
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                10_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(
            backend.preactivate_feature(&second_digest).is_err(),
            "too-early Wire feature must be rejected"
        );
        // Missing dependency rejected.
        assert!(
            backend.preactivate_feature(&child_digest).is_err(),
            "Wire feature with unsatisfied dependency must be rejected"
        );
    }

    // 2. Disabled rejected even once earliest time is reached.
    features.disable_feature(second_digest);
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                25_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(
            backend.preactivate_feature(&second_digest).is_err(),
            "disabled Wire feature must be rejected"
        );
    }

    // 3. Re-enabled & past earliest time: preactivating SECOND then child succeeds!
    let mut ready_features = FeatureSet::from_spec(&wire_spec);
    ready_features.register_custom_feature_spec(child_digest, vec![second_digest], true, 0);
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &ready_features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                25_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        backend
            .preactivate_feature(&second_digest)
            .expect("SECOND preactivation succeeds");
        backend
            .preactivate_feature(&child_digest)
            .expect("dependent child preactivation succeeds once SECOND is queued");
    }
}

#[test]
fn wire_pending_vs_active_queries_across_transaction_and_block_rollback() {
    let wire_spec = load_spec("wire-testnet.toml");
    let wire_sys = SystemAccounts::from_identity(&wire_spec.identity).unwrap();
    let second = WireProtocolFeature::ReservedSecondProtocolFeature;
    let second_digest = second.default_digest();

    let mut state = wire_state_with_allowlist(Vec::new());
    let base_features = FeatureSet::from_spec(&wire_spec);
    let act = Action {
        account: n("sysio"),
        name: n("activate"),
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let trx = Transaction {
        actions: vec![act.clone()],
        ..Transaction::default()
    };

    // 1. Preactivate SECOND inside a rolled-back transaction session: pending reverts to empty.
    state.start_session(UndoLevel::Transaction);
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &base_features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                10_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        backend.preactivate_feature(&second_digest).unwrap();
        assert!(
            !backend.is_feature_activated(&second_digest),
            "pending preactivation must not appear active"
        );
    }
    assert_eq!(
        state
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .preactivated_protocol_features,
        vec![second_digest.0]
    );
    state.undo_session().unwrap();
    assert!(
        state
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .preactivated_protocol_features
            .is_empty(),
        "transaction rollback must clear pending preactivation"
    );

    // 2. Commit block 2 with SECOND preactivated (pending, not active).
    state.start_session(UndoLevel::Block);
    {
        let mut backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &base_features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                10_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        backend.preactivate_feature(&second_digest).unwrap();
        assert!(!backend.is_feature_activated(&second_digest));
    }
    state.squash_session().unwrap();

    // Verify state after block 2: pending == [SECOND], active == [].
    let ps_b2 = state.get_protocol_state().unwrap().unwrap();
    assert_eq!(ps_b2.preactivated_protocol_features, vec![second_digest.0]);
    assert!(ps_b2.activated_protocol_features.is_empty());
    assert!(
        !state
            .is_protocol_feature_activated(second_digest.as_bytes())
            .unwrap()
    );

    // 3. Start block 3, activate SECOND, verify active == true & pending == [], then roll back block 3!
    state.start_session(UndoLevel::Block);
    apply_protocol_feature_activations_checked(&mut state, &base_features, &[second_digest], 3)
        .unwrap();
    let mut b3_features = base_features.clone();
    b3_features.activate_digest_at(second_digest, 3);
    {
        let backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &b3_features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                3,
                10_500_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(
            backend.is_feature_activated(&second_digest),
            "SECOND must report active during block 3 after header activation"
        );
    }
    assert!(
        state
            .get_protocol_state()
            .unwrap()
            .unwrap()
            .preactivated_protocol_features
            .is_empty()
    );
    assert!(
        state
            .is_protocol_feature_activated(second_digest.as_bytes())
            .unwrap()
    );

    // Roll back block 3: SECOND must revert to pending (in preactivated queue) and NOT active!
    state.undo_session().unwrap();
    let ps_rolled_back = state.get_protocol_state().unwrap().unwrap();
    assert_eq!(
        ps_rolled_back.preactivated_protocol_features,
        vec![second_digest.0],
        "block 3 rollback must restore SECOND to pending preactivation queue"
    );
    assert!(
        ps_rolled_back.activated_protocol_features.is_empty(),
        "block 3 rollback must remove SECOND from activated list"
    );
    assert!(
        !state
            .is_protocol_feature_activated(second_digest.as_bytes())
            .unwrap()
    );
    {
        let backend = ApplyHostBackend::new(
            &mut state,
            host_params(
                &base_features,
                &act,
                &trx,
                n("sysio"),
                true,
                false,
                2,
                10_000_000,
            ),
        )
        .with_system_accounts(wire_sys);
        assert!(
            !backend.is_feature_activated(&second_digest),
            "after block 3 rollback, host is_feature_activated(SECOND) must return false"
        );
    }
}
