//! Step 3 PR 4 end-to-end verification via the dev-only `test_v0` profile module:
//!
//! 1. `ProfileRegistry` + `ResolvedProfile::code_cache_binding` derives distinct bindings for
//!    `"spring"` vs `"test_v0"` (`antelope-profile-test-v0` v`0.1.0`).
//! 2. On a shared `.aclr` cache directory, Spring and `test_v0` produce distinct artifacts and
//!    refuse each other's artifacts even if copied or renamed onto the other key's filename
//!    (cache miss + recompile, never a load).
//! 3. `SavannaChainController::with_execution_host` and `set_code_cache_binding` enforce
//!    fingerprint agreement with the active execution host and rebind cleanly.

use std::path::PathBuf;
use std::sync::Arc;

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, CodeCacheBinding, EOSIO_ACCOUNT, ExecutionTier, ProduceBlockRequest,
    ProtocolFeature, SavannaChainController,
};
use antelope_crypto::{
    LocalKeyStore, PrivateKey, bls_public_key_from_secret, bls_secret_key_from_seed,
};
use antelope_finality::{FinalityCore, FinalizerAuthority, FinalizerPolicy};
use antelope_node::ProfileRegistry;
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FcEncode, FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension, KeyWeight,
    ProducerAuthority, ProducerAuthoritySchedule, ProposerPolicy, QcClaim, SPRING_MODULE_NAME,
    SPRING_MODULE_VERSION, SPRING_PROFILE_ID, SavannaValidState,
};
use antelope_profile_test_v0::host_registry::build_test_v0_execution_host;
use antelope_profile_test_v0::{
    TEST_V0_MODULE, TEST_V0_MODULE_NAME, TEST_V0_MODULE_VERSION, TEST_V0_PROFILE_ID,
};
use antelope_state::state::ChainState;
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, CodeRow,
    DynamicGlobalPropertyRow, GlobalPropertyRow, ProtocolStateRow,
};
use antelope_state::{MemBackend, ReversibleLimits};
use antelope_wasm_engine::WasmEngine;
use antelope_wasm_frontend::{
    ExecutionProfile, FEAT_ALL, HostFunctionRegistry, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmtime::oop_protocol::{cache_file_name, parse_compile_response};
use antelope_wasm_wasmtime::{WasmtimeEngine, WasmtimeEngineConfig, WasmtimeTier};
use sha2::{Digest, Sha256};

fn find_cranelift_compiler_bin() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let bin_name = format!(
        "antelope-cranelift-compiler{}",
        std::env::consts::EXE_SUFFIX
    );
    for ancestor in exe.ancestors().skip(1).take(6) {
        let candidate = ancestor.join(&bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "antelope-cranelift-compiler binary not found near {}; build it with `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler`",
        exe.display()
    );
}

fn sha256_checksum(bytes: &[u8]) -> Checksum256 {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    Checksum256::from_bytes(digest)
}

fn synthetic_spec(profile: &str) -> ChainSpec {
    let toml = format!(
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
profile = "{profile}"
key_types = ["K1", "R1", "WA", "BLS"]
custom_intrinsics = []
custom_features = []
"#
    );
    ChainSpec::from_toml_str(&toml).expect("parse synthetic spec")
}

fn build_minimal_savanna_state() -> ChainState<MemBackend> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let slot = BlockSlot(3_000_000);
    let key = PrivateKey::from_k1_bytes([0x47u8; 32]).expect("k1 key");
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
            public_key: bls_public_key_from_secret(&bls_secret_key_from_seed(&[0x66; 32]).unwrap())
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
    state
}

#[test]
fn resolved_profile_derives_canonical_code_cache_bindings_for_spring_and_test_v0() {
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("profile registry");

    let spring_spec = synthetic_spec(SPRING_PROFILE_ID);
    let spring_resolved = registry.resolve_spec(&spring_spec).expect("resolve spring");
    let builtin_fp = HostFunctionRegistry::builtin().fingerprint();
    let spring_binding = spring_resolved
        .code_cache_binding(builtin_fp)
        .expect("spring code cache binding");
    assert_eq!(spring_binding.profile_id(), SPRING_PROFILE_ID);
    assert_eq!(spring_binding.module_name(), SPRING_MODULE_NAME);
    assert_eq!(spring_binding.module_version(), SPRING_MODULE_VERSION);
    assert_eq!(spring_binding.host_registry_fingerprint(), builtin_fp);
    assert_eq!(spring_binding, CodeCacheBinding::spring_builtin());

    let test_v0_spec = synthetic_spec(TEST_V0_PROFILE_ID);
    let test_v0_resolved = registry
        .resolve_spec(&test_v0_spec)
        .expect("resolve test_v0");
    let (_profile, dispatch_table) =
        build_test_v0_execution_host().expect("test_v0 execution host");
    let tv0_binding = test_v0_resolved
        .code_cache_binding(dispatch_table.fingerprint())
        .expect("test_v0 code cache binding");
    assert_eq!(tv0_binding.profile_id(), TEST_V0_PROFILE_ID);
    assert_eq!(tv0_binding.module_name(), TEST_V0_MODULE_NAME);
    assert_eq!(tv0_binding.module_version(), TEST_V0_MODULE_VERSION);
    assert_eq!(
        tv0_binding.host_registry_fingerprint(),
        dispatch_table.fingerprint()
    );
    assert_ne!(spring_binding, tv0_binding);
}

#[test]
fn spring_and_test_v0_shared_cache_dir_refuses_cross_profile_copy_and_recompiles() {
    let compiler_bin = find_cranelift_compiler_bin();
    let cache_dir = tempfile::tempdir().expect("temp cache dir");
    let missing_bin = cache_dir.path().join("no-such-compiler");
    let cfg = WasmConfig::SPRING_DEFAULT;

    let wat_src = r#"(module
        (import "env" "printi" (func $printi (param i64)))
        (memory 1)
        (export "memory" (memory 0))
        (func (export "apply") (param i64 i64 i64)
            (call $printi (local.get 2))))"#;
    let wasm = wat::parse_str(wat_src).expect("wat");
    let code_hash = sha256_checksum(&wasm);
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);

    let (tv0_profile, tv0_table) = build_test_v0_execution_host().expect("test_v0 host");
    let spring_rw = WasmFrontend::for_native_compiled()
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &whitelist)
        .expect("spring rewrite");
    let tv0_rw = WasmFrontend::for_native_compiled_with_profile(
        Arc::clone(&tv0_profile) as Arc<dyn ExecutionProfile>
    )
    .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, &cfg, &whitelist)
    .expect("test_v0 rewrite");

    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry");
    let tv0_spec = synthetic_spec(TEST_V0_PROFILE_ID);
    let tv0_binding = registry
        .resolve_spec(&tv0_spec)
        .expect("resolve test_v0")
        .code_cache_binding(tv0_table.fingerprint())
        .expect("test_v0 code cache binding");
    let spring_binding = CodeCacheBinding::spring_builtin();

    let make_engine = |binding: &CodeCacheBinding, bin: &std::path::Path| {
        let mut eng_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
        eng_cfg.cranelift.compile_timeout_ms = 120_000;
        WasmtimeEngine::new(eng_cfg, &cfg)
            .expect("cranelift engine")
            .with_compiler_bin(bin)
            .with_cache_dir(cache_dir.path())
            .with_code_cache_binding(binding.clone())
    };

    // 1. Populate Spring artifact in the shared cache dir.
    let spring_writer = make_engine(&spring_binding, &compiler_bin);
    let prep_spring = spring_writer.prepare(&spring_rw).expect("prepare spring");
    assert_eq!(
        prep_spring.compiled_tier(),
        WasmtimeTier::CraneliftOptimizing
    );
    let spring_path = cache_dir.path().join(cache_file_name(
        spring_rw.code_hash,
        &spring_rw.wasm_bytes,
        spring_writer.config_fingerprint(),
        &spring_binding,
    ));
    assert!(spring_path.is_file());

    // 2. Copy Spring's `.aclr` directly onto `test_v0`'s filename -> MUST be refused (miss +
    //    recompile attempted, never loaded!).
    let tv0_refusing = make_engine(&tv0_binding, &missing_bin);
    let tv0_path = cache_dir.path().join(cache_file_name(
        tv0_rw.code_hash,
        &tv0_rw.wasm_bytes,
        tv0_refusing.config_fingerprint(),
        &tv0_binding,
    ));
    assert_ne!(spring_path, tv0_path);
    std::fs::copy(&spring_path, &tv0_path).expect("copy spring artifact onto test_v0 path");

    let prep_refused = tv0_refusing
        .prepare(&tv0_rw)
        .expect("mis-bound file must never fail prepare");
    assert_eq!(prep_refused.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(prep_refused.fell_back_to_winch());

    // 3. Recompile under `test_v0` with the real compiler -> overwrites with `test_v0` envelope.
    let tv0_writer = make_engine(&tv0_binding, &compiler_bin);
    let prep_tv0 = tv0_writer.prepare(&tv0_rw).expect("recompile test_v0");
    assert_eq!(prep_tv0.compiled_tier(), WasmtimeTier::CraneliftOptimizing);
    let env = parse_compile_response(&std::fs::read(&tv0_path).expect("read test_v0 artifact"))
        .expect("parse test_v0 envelope");
    assert_eq!(env.binding, tv0_binding);

    // 4. Reverse check: copy `test_v0`'s `.aclr` onto Spring's path -> Spring MUST refuse it!
    std::fs::copy(&tv0_path, &spring_path).expect("copy test_v0 artifact onto spring path");
    let spring_refusing = make_engine(&spring_binding, &missing_bin);
    let prep_spring_refused = spring_refusing
        .prepare(&spring_rw)
        .expect("spring refuses test_v0 artifact");
    assert_eq!(
        prep_spring_refused.compiled_tier(),
        WasmtimeTier::WinchBaseline
    );
    assert!(prep_spring_refused.fell_back_to_winch());
}

#[test]
fn chain_controller_with_execution_host_enforces_test_v0_code_cache_binding() {
    let (tv0_profile, tv0_table) = build_test_v0_execution_host().expect("test_v0 host");
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry");
    let tv0_spec = synthetic_spec(TEST_V0_PROFILE_ID);
    let tv0_resolved = registry.resolve_spec(&tv0_spec).expect("resolve test_v0");
    let tv0_feature_registry = registry
        .build_feature_registry(tv0_resolved, &tv0_spec)
        .expect("build test_v0 feature registry");
    let tv0_binding = tv0_resolved
        .code_cache_binding(tv0_table.fingerprint())
        .expect("test_v0 code cache binding");

    // Mismatched binding (Spring builtin fingerprint vs test_v0 registry) must fail closed.
    let state_bad = build_minimal_savanna_state();
    let ctrl_bad = SavannaChainController::from_chain_state_with_tier(
        synthetic_spec(SPRING_PROFILE_ID),
        state_bad,
        ExecutionTier::Wasmi,
    )
    .expect("controller");
    let err = ctrl_bad
        .with_execution_host(
            Arc::clone(&tv0_profile) as Arc<dyn ExecutionProfile>,
            Arc::clone(&tv0_table),
            CodeCacheBinding::spring_builtin(),
        )
        .err()
        .expect("binding fingerprint mismatch must fail closed");
    assert!(
        err.to_string().contains("compiled-code binding"),
        "unexpected error: {err}"
    );

    // Matching test_v0 binding succeeds on a test_v0 spec and is reflected by `code_cache_binding()`.
    let state_ok = build_minimal_savanna_state();
    let mut ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec,
        state_ok,
        ExecutionTier::Wasmi,
        None,
        tv0_feature_registry,
    )
    .expect("controller")
    .with_execution_host(
        tv0_profile as Arc<dyn ExecutionProfile>,
        tv0_table,
        tv0_binding.clone(),
    )
    .expect("matching execution host succeeds");
    assert_eq!(ctrl.code_cache_binding(), &tv0_binding);

    // Updating module version on the same host registry succeeds via `set_code_cache_binding`.
    let bumped = CodeCacheBinding::new(
        TEST_V0_PROFILE_ID,
        TEST_V0_MODULE_NAME,
        "0.2.0",
        tv0_binding.host_registry_fingerprint(),
    )
    .expect("bumped binding");
    ctrl.set_code_cache_binding(bumped.clone())
        .expect("rebind version");
    assert_eq!(ctrl.code_cache_binding(), &bumped);

    // Trying to bind a `test_v0` controller to `"spring"` must fail closed!
    let wrong_profile = CodeCacheBinding::new(
        SPRING_PROFILE_ID,
        SPRING_MODULE_NAME,
        SPRING_MODULE_VERSION,
        tv0_binding.host_registry_fingerprint(),
    )
    .expect("spring binding");
    let err = ctrl
        .set_code_cache_binding(wrong_profile)
        .expect_err("mismatched profile_id must fail closed");
    assert!(
        err.to_string().contains("spring") && err.to_string().contains("test_v0"),
        "unexpected error: {err}"
    );
}

#[test]
fn unbound_test_v0_controller_refuses_to_prepare_rather_than_writing_spring_aclr() {
    let _compiler = find_cranelift_compiler_bin();
    let registry = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("registry");
    let tv0_spec = synthetic_spec(TEST_V0_PROFILE_ID);
    let tv0_resolved = registry.resolve_spec(&tv0_spec).expect("resolve test_v0");
    let tv0_feature_registry = registry
        .build_feature_registry(tv0_resolved, &tv0_spec)
        .expect("build test_v0 feature registry");
    let tv0_binding = tv0_resolved
        .default_code_cache_binding()
        .expect("default test_v0 binding");

    let wasm = wat::parse_str(
        r#"(module (memory 1) (export "memory" (memory 0)) (func (export "apply") (param i64 i64 i64)))"#,
    )
    .expect("wat");
    let code_hash = sha256_checksum(&wasm);

    let seed_state = || {
        let mut state = build_minimal_savanna_state();
        let wc = WasmConfig::SPRING_DEFAULT;
        state
            .put_global_property(&GlobalPropertyRow {
                chain_id: tv0_spec.network.chain_id.0,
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
            .put_account(&AccountRow {
                name: EOSIO_ACCOUNT.as_u64(),
                creation_date: 0,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_code(&CodeRow {
                code_hash: code_hash.0,
                vm_type: 0,
                vm_version: 0,
                code: wasm.clone(),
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
                code_hash: code_hash.0,
                last_code_update: 0,
                flags: ACCOUNT_FLAG_PRIVILEGED,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();
        state
    };

    let mut signer = LocalKeyStore::new();
    signer.insert_block_key(PrivateKey::from_k1_bytes([0x47u8; 32]).expect("k1 key"));
    let req = ProduceBlockRequest {
        slot: BlockSlot(3_000_001),
        expected_producer: Some(EOSIO_ACCOUNT),
        qc: None,
        qc_proof: None,
        candidate_transactions: Vec::new(),
        additional_protocol_feature_activations: Vec::new(),
        max_block_cpu_budget_us: None,
        max_transaction_time_us: None,
        production_deadline: None,
    };

    // 1. Unbound `test_v0` controller keeps the default `"spring"` binding: preparing `eosio`
    //    during implicit `eosio::onblock` MUST fail closed and write ZERO `.aclr` files!
    let unbound_cache = tempfile::tempdir().expect("unbound cache dir");
    let mut unbound_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec.clone(),
        seed_state(),
        ExecutionTier::Cranelift,
        Some(unbound_cache.path().to_path_buf()),
        Arc::clone(&tv0_feature_registry),
    )
    .expect("unbound controller");
    let err = unbound_ctrl
        .produce_block(req.clone(), &signer, None)
        .expect_err("unbound test_v0 controller must refuse to prepare under spring binding");
    assert!(
        err.to_string().contains("spring") && err.to_string().contains("test_v0"),
        "unexpected error: {err}"
    );
    let unbound_aclr_count = std::fs::read_dir(unbound_cache.path())
        .expect("read unbound cache dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("aclr"))
        .count();
    assert_eq!(
        unbound_aclr_count, 0,
        "unbound non-Spring controller must never persist spring-labeled .aclr artifacts"
    );

    // 2. Binding the controller to `test_v0` allows block #2 to execute `eosio::onblock` on
    //    Cranelift and writes a `test_v0`-bound `.aclr` artifact.
    let bound_cache = tempfile::tempdir().expect("bound cache dir");
    let bound_state = seed_state();
    let mut bound_ctrl = SavannaChainController::from_chain_state_with_feature_registry(
        tv0_spec,
        bound_state,
        ExecutionTier::Cranelift,
        Some(bound_cache.path().to_path_buf()),
        tv0_feature_registry,
    )
    .expect("bound controller");
    bound_ctrl
        .set_code_cache_binding(tv0_binding.clone())
        .expect("bind test_v0");
    bound_ctrl
        .set_action_admission_registry(std::sync::Arc::new(
            antelope_chain::ActionAdmissionRegistry::from_profile_hooks(
                TEST_V0_PROFILE_ID,
                TEST_V0_MODULE_VERSION,
                antelope_state::SlotMap::spring(),
                antelope_chain::ProfileActionHooks::NONE,
            )
            .unwrap(),
        ))
        .expect("bind test_v0 action admission registry");
    bound_ctrl.set_emit_ship_deltas(false);
    let produced = bound_ctrl
        .produce_block(req, &signer, None)
        .expect("bound test_v0 controller produces block cleanly");
    assert_eq!(produced.detailed.outcome.block_num, 2);
    let aclr_files: Vec<PathBuf> = std::fs::read_dir(bound_cache.path())
        .expect("read bound cache dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("aclr"))
        .collect();
    assert_eq!(
        aclr_files.len(),
        1,
        "bound test_v0 controller must persist exactly one .aclr artifact, found {aclr_files:?}"
    );
    let env = parse_compile_response(&std::fs::read(&aclr_files[0]).expect("read .aclr"))
        .expect("parse .aclr envelope");
    assert_eq!(env.binding, tv0_binding);
}
