//! Step 3 PR 4: compiled-code cache envelope binding.
//!
//! Every `.aclr` artifact is bound to `(profile_id, module name, module version,
//! host_registry_fingerprint)` besides its code and compiler configuration. The cache file
//! name is a hint only: a valid artifact copied or renamed onto another key's file name must
//! be refused, which is a cache miss and a recompile, never a load and never an error that
//! stops the caller. These tests prove that for a different `profile_id`, a different module
//! version, a different module name, and a different host registry fingerprint, and that an
//! old-format (version 1) envelope is likewise a miss.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antelope_primitives::Checksum256;
use antelope_wasm_engine::WasmEngine;
use antelope_wasm_frontend::{
    FEAT_ALL, HostActivation, HostFunctionRegistry, ModuleHostFunctionSpec, ProfileId,
    RegistryExecutionProfile, RewrittenModule, ValidationMode, WasmConfig, WasmFrontend,
    WasmValType, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmtime::oop_protocol::{
    CompileRequest, IPC_PROTOCOL_VERSION, SharedCompilerSettings, cache_file_name,
    check_compiler_echo, parse_compile_response, write_compile_request,
};
use antelope_wasm_wasmtime::{
    CodeCacheBinding, WasmtimeEngine, WasmtimeEngineConfig, WasmtimePreparedModule, WasmtimeTier,
};
use sha2::{Digest, Sha256};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "antelope_pr4_binding_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn compiler_bin_path() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_antelope-cranelift-compiler"));
    assert!(
        path.exists(),
        "OOP compiler binary must exist at {}",
        path.display()
    );
    path
}

/// A compiler path that does not exist: any attempt to compile through it fails, so a
/// prepare that ends on Cranelift with it must have loaded a cached artifact.
fn missing_compiler(dir: &Path) -> PathBuf {
    dir.join("no-such-antelope-cranelift-compiler")
}

/// `apply` calls `env.printi(action ^ const)`.
fn contract() -> (Checksum256, Vec<u8>) {
    let wasm = contract_wasm();
    let digest: [u8; 32] = Sha256::digest(&wasm).into();
    (Checksum256::from_bytes(digest), wasm)
}

fn contract_wasm() -> Vec<u8> {
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemorySection, MemoryType, Module, TypeSection, ValType,
    };
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);
    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);
    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 1);
    module.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(0x5052_345f_4249_4e44));
    f.instruction(&Instruction::I64Xor);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

/// Rewrites the contract under the built-in registry (`None`) or a registry that adds one
/// module host function, which has its own fingerprint.
fn rewrite(cfg: &WasmConfig, extra_registry: bool) -> RewrittenModule {
    let (code_hash, wasm) = contract();
    let frontend = if extra_registry {
        let registry = HostFunctionRegistry::with_module_functions(&[ModuleHostFunctionSpec::new(
            "pr4_extra_probe",
            vec![WasmValType::I64],
            vec![WasmValType::I64],
            HostActivation::ProfileGenesis,
        )])
        .expect("extended registry");
        WasmFrontend::for_native_compiled_with_profile(Arc::new(RegistryExecutionProfile::new(
            ProfileId::LEGACY,
            Arc::new(registry),
        )))
    } else {
        WasmFrontend::for_native_compiled()
    };
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    frontend
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, cfg, &whitelist)
        .expect("contract validates and rewrites")
}

fn engine(
    cfg: &WasmConfig,
    binding: &CodeCacheBinding,
    compiler: &Path,
    cache_dir: &Path,
) -> WasmtimeEngine {
    let mut config = WasmtimeEngineConfig::cranelift_for(cfg);
    config.cranelift.compile_timeout_ms = 120_000;
    WasmtimeEngine::new(config, cfg)
        .expect("cranelift engine")
        .with_compiler_bin(compiler)
        .with_cache_dir(cache_dir)
        .with_code_cache_binding(binding.clone())
}

fn file_name(
    engine: &WasmtimeEngine,
    module: &RewrittenModule,
    binding: &CodeCacheBinding,
) -> String {
    cache_file_name(
        module.code_hash,
        &module.wasm_bytes,
        engine.config_fingerprint(),
        binding,
    )
}

fn assert_on_cranelift(prepared: &WasmtimePreparedModule, what: &str) {
    assert_eq!(
        prepared.compiled_tier(),
        WasmtimeTier::CraneliftOptimizing,
        "{what}: expected Cranelift, fallback reason {:?}",
        prepared.fallback_reason()
    );
    assert!(!prepared.fell_back_to_winch(), "{what}");
}

/// Asserts the prepare refused the cached file and tried to recompile: with a compiler that
/// does not exist the recompile fails, so the module ends on Winch with that reason.
fn assert_refused_and_recompile_attempted(prepared: &WasmtimePreparedModule, what: &str) {
    assert_eq!(
        prepared.compiled_tier(),
        WasmtimeTier::WinchBaseline,
        "{what}: a mis-bound artifact must never be loaded"
    );
    assert!(prepared.fell_back_to_winch(), "{what}");
    let reason = prepared.fallback_reason().unwrap_or_default();
    assert!(
        reason.contains("no-such-antelope-cranelift-compiler"),
        "{what}: the refusal must lead to a recompile attempt, got {reason:?}"
    );
}

fn spring() -> CodeCacheBinding {
    CodeCacheBinding::spring_builtin()
}

/// Compiles the contract under `binding_a` into a fresh cache directory and returns the
/// directory and the artifact's path.
fn populate(
    cfg: &WasmConfig,
    module: &RewrittenModule,
    binding_a: &CodeCacheBinding,
    label: &str,
) -> (TempDirGuard, PathBuf) {
    let dir = TempDirGuard::new(label);
    let writer = engine(cfg, binding_a, &compiler_bin_path(), dir.path());
    let prepared = writer.prepare(module).expect("prepare under binding A");
    assert_on_cranelift(&prepared, "populating binding A");
    let path = dir.path().join(file_name(&writer, module, binding_a));
    assert!(
        path.is_file(),
        "binding A artifact must be persisted at {}",
        path.display()
    );
    let env = parse_compile_response(&std::fs::read(&path).expect("read artifact"))
        .expect("artifact parses");
    assert_eq!(&env.binding, binding_a, "artifact carries binding A");
    (dir, path)
}

#[derive(Clone, Copy)]
enum Move {
    Copy,
    Rename,
}

/// Runs one refusal case: the binding-A artifact is copied or renamed onto binding B's file
/// name, a prepare under B must refuse it and attempt a recompile, and a prepare under B
/// with a working compiler must recompile and replace the file with a B artifact.
fn refuse_case(
    label: &str,
    module_a: &RewrittenModule,
    binding_a: &CodeCacheBinding,
    module_b: &RewrittenModule,
    binding_b: &CodeCacheBinding,
    how: Move,
) {
    let cfg = WasmConfig::default();
    let (dir, path_a) = populate(&cfg, module_a, binding_a, label);

    let refusing = engine(&cfg, binding_b, &missing_compiler(dir.path()), dir.path());
    let path_b = dir.path().join(file_name(&refusing, module_b, binding_b));
    assert_ne!(
        path_a, path_b,
        "{label}: keys must map to distinct file names"
    );
    match how {
        Move::Copy => {
            std::fs::copy(&path_a, &path_b).expect("copy artifact onto B's name");
        }
        Move::Rename => {
            std::fs::rename(&path_a, &path_b).expect("rename artifact onto B's name");
        }
    }

    let prepared = refusing
        .prepare(module_b)
        .expect("a mis-bound cache file must not fail the prepare");
    assert_refused_and_recompile_attempted(&prepared, label);
    assert!(
        !path_b.exists(),
        "{label}: a refused mis-bound file must be unlinked instead of left on disk"
    );

    // Cache miss + recompile: with a working compiler a fresh engine recompiles under B and
    // overwrites the mis-bound file with a correctly bound artifact.
    let recompiling = engine(&cfg, binding_b, &compiler_bin_path(), dir.path());
    let prepared = recompiling.prepare(module_b).expect("recompile under B");
    assert_on_cranelift(&prepared, label);
    let env = parse_compile_response(&std::fs::read(&path_b).expect("read B artifact"))
        .expect("B artifact parses");
    assert_eq!(
        &env.binding, binding_b,
        "{label}: file now carries binding B"
    );
}

#[test]
fn copied_artifact_with_matching_binding_is_loaded_without_compiling() {
    // Control for the refusal tests: a copy is loadable when every bound field matches.
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let (dir, path) = populate(&cfg, &module, &spring(), "control");
    let other = TempDirGuard::new("control_copy");
    let copied = other.path().join(path.file_name().expect("file name"));
    std::fs::copy(&path, &copied).expect("copy artifact");
    drop(dir);

    let reader = engine(
        &cfg,
        &spring(),
        &missing_compiler(other.path()),
        other.path(),
    );
    let prepared = reader
        .prepare(&module)
        .expect("prepare from copied artifact");
    assert_on_cranelift(&prepared, "matching binding copy");
}

#[test]
fn artifact_moved_onto_another_profile_id_is_refused_and_recompiled() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let a = spring();
    let b = CodeCacheBinding::new(
        "test_v0",
        a.module_name(),
        a.module_version(),
        a.host_registry_fingerprint(),
    )
    .expect("binding");
    refuse_case("profile_copy", &module, &a, &module, &b, Move::Copy);
    refuse_case("profile_rename", &module, &a, &module, &b, Move::Rename);
}

#[test]
fn artifact_moved_onto_another_module_version_is_refused_and_recompiled() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let a = spring();
    let b = CodeCacheBinding::new(
        a.profile_id(),
        a.module_name(),
        "2",
        a.host_registry_fingerprint(),
    )
    .expect("binding");
    refuse_case("version_copy", &module, &a, &module, &b, Move::Copy);
    refuse_case("version_rename", &module, &a, &module, &b, Move::Rename);
}

#[test]
fn artifact_moved_onto_another_module_name_is_refused_and_recompiled() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let a = spring();
    let b = CodeCacheBinding::new(
        a.profile_id(),
        "antelope-profile-test-v0",
        a.module_version(),
        a.host_registry_fingerprint(),
    )
    .expect("binding");
    refuse_case("name_copy", &module, &a, &module, &b, Move::Copy);
}

#[test]
fn artifact_moved_onto_another_host_registry_fingerprint_is_refused_and_recompiled() {
    let cfg = WasmConfig::default();
    let module_a = rewrite(&cfg, false);
    let module_b = rewrite(&cfg, true);
    let fp_a = module_a
        .host_registry_fingerprint
        .expect("validated module has a fingerprint");
    let fp_b = module_b
        .host_registry_fingerprint
        .expect("validated module has a fingerprint");
    assert_ne!(
        fp_a, fp_b,
        "the extended registry must have its own fingerprint"
    );
    let a = CodeCacheBinding::spring(fp_a);
    let b = CodeCacheBinding::spring(fp_b);
    refuse_case("registry_copy", &module_a, &a, &module_b, &b, Move::Copy);
    refuse_case(
        "registry_rename",
        &module_a,
        &a,
        &module_b,
        &b,
        Move::Rename,
    );
}

#[test]
fn old_format_version_envelope_is_a_miss_with_no_lenient_parse() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let (dir, path) = populate(&cfg, &module, &spring(), "old_version");

    // Same bytes, format version 1: refused outright.
    let mut raw = std::fs::read(&path).expect("read artifact");
    assert_eq!(&raw[4..8], &IPC_PROTOCOL_VERSION.to_le_bytes());
    raw[4..8].copy_from_slice(&1u32.to_le_bytes());
    std::fs::write(&path, &raw).expect("write v1 artifact");
    assert!(parse_compile_response(&raw).is_err());

    let refusing = engine(&cfg, &spring(), &missing_compiler(dir.path()), dir.path());
    let prepared = refusing
        .prepare(&module)
        .expect("old file must not fail the prepare");
    assert_refused_and_recompile_attempted(&prepared, "version 1 envelope");
    assert!(
        !path.exists(),
        "a refused old-version file must be unlinked instead of left on disk"
    );

    let recompiling = engine(&cfg, &spring(), &compiler_bin_path(), dir.path());
    let prepared = recompiling.prepare(&module).expect("recompile");
    assert_on_cranelift(&prepared, "recompile after version 1 envelope");
    let raw = std::fs::read(&path).expect("read rewritten artifact");
    assert_eq!(&raw[4..8], &IPC_PROTOCOL_VERSION.to_le_bytes());
}

#[test]
fn tiered_engine_refuses_moved_artifact_and_stays_live_on_winch() {
    // The tiered engine's fast path reads the same cache; a mis-bound file must not promote.
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let a = spring();
    let (dir, path_a) = populate(&cfg, &module, &a, "tiered");
    let b = CodeCacheBinding::new(
        "test_v0",
        a.module_name(),
        a.module_version(),
        a.host_registry_fingerprint(),
    )
    .expect("binding");

    let tiered = WasmtimeEngine::tiered(&cfg)
        .expect("tiered engine")
        .with_compiler_bin(missing_compiler(dir.path()))
        .with_cache_dir(dir.path())
        .with_code_cache_binding(b.clone());
    let path_b = dir.path().join(file_name(&tiered, &module, &b));
    std::fs::copy(&path_a, &path_b).expect("copy onto B's name");
    let prepared = tiered.prepare(&module).expect("tiered prepare");
    assert!(
        !prepared.is_cranelift_promoted(),
        "a mis-bound artifact must not promote a tiered module"
    );
    assert_eq!(tiered.tiered_stats().cache_hits, 0);
}

/// Rewrites the contract under a custom registry with `pr4_precond_probe` carrying the given
/// 3 precondition flags `(context_free_allowed, context_free_only, privileged_only)`.
fn rewrite_with_preconditions(
    cfg: &WasmConfig,
    context_free_allowed: bool,
    context_free_only: bool,
    privileged_only: bool,
) -> RewrittenModule {
    let (code_hash, wasm) = contract();
    let spec = ModuleHostFunctionSpec::new(
        "pr4_precond_probe",
        vec![WasmValType::I64],
        vec![WasmValType::I64],
        HostActivation::ProfileGenesis,
    )
    .with_preconditions(context_free_allowed, context_free_only, privileged_only);
    let registry =
        HostFunctionRegistry::with_module_functions(&[spec]).expect("precondition registry");
    let frontend = WasmFrontend::for_native_compiled_with_profile(Arc::new(
        RegistryExecutionProfile::new(ProfileId::LEGACY, Arc::new(registry)),
    ));
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    frontend
        .validate_and_rewrite(code_hash, &wasm, ValidationMode::Setcode, cfg, &whitelist)
        .expect("contract validates and rewrites")
}

#[test]
fn precondition_flag_change_invalidates_host_registry_fingerprint_and_refuses_moved_artifact() {
    let cfg = WasmConfig::default();
    // Base: (context_free_allowed=false, context_free_only=false, privileged_only=false).
    let base_mod = rewrite_with_preconditions(&cfg, false, false, false);
    let base_fp = base_mod
        .host_registry_fingerprint
        .expect("base fingerprint");
    let base_binding =
        CodeCacheBinding::new("test_v0", "antelope-profile-test-v0", "0.1.0", base_fp)
            .expect("base binding");

    // Flip each of the 3 precondition flags (keeping them mutually consistent):
    // 1. context_free_allowed: false -> true
    // 2. context_free_only: false -> true (requires context_free_allowed=true)
    // 3. privileged_only: false -> true
    let variants = [
        ("precond_cfa", true, false, false),
        ("precond_cfo", true, true, false),
        ("precond_priv", false, false, true),
    ];
    for (label, cfa, cfo, priv_only) in variants {
        let var_mod = rewrite_with_preconditions(&cfg, cfa, cfo, priv_only);
        let var_fp = var_mod
            .host_registry_fingerprint
            .expect("variant fingerprint");
        assert_ne!(
            base_fp, var_fp,
            "{label}: changing precondition flags MUST change host_registry_fingerprint"
        );
        let var_binding =
            CodeCacheBinding::new("test_v0", "antelope-profile-test-v0", "0.1.0", var_fp)
                .expect("variant binding");
        refuse_case(
            label,
            &base_mod,
            &base_binding,
            &var_mod,
            &var_binding,
            Move::Copy,
        );
    }
}

#[test]
fn oop_compiler_binary_echoes_all_bound_fields_verbatim() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, true);
    let fp = module
        .host_registry_fingerprint
        .expect("module fingerprint");
    let binding =
        CodeCacheBinding::new("test_v0", "antelope-profile-test-v0", "0.1.0", fp).expect("binding");
    let eng_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
    let engine = WasmtimeEngine::new(eng_cfg, &cfg).expect("cranelift engine");
    let rewritten_code_hash: [u8; 32] = Sha256::digest(&module.wasm_bytes).into();
    let req = CompileRequest {
        settings: SharedCompilerSettings {
            max_wasm_stack_bytes: eng_cfg.winch.max_wasm_stack_bytes,
            async_stack_size_bytes: eng_cfg.winch.async_stack_size_bytes,
            allow_inlining_softfloat: eng_cfg.cranelift.allow_inlining_softfloat,
        },
        expected_config_fingerprint: engine.config_fingerprint(),
        code_hash: rewritten_code_hash,
        binding: binding.clone(),
        wasm_bytes: module.wasm_bytes.clone(),
    };

    let mut child = Command::new(compiler_bin_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn antelope-cranelift-compiler");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        write_compile_request(&mut stdin, &req).expect("write compile request");
    }
    let output = child.wait_with_output().expect("wait for compiler");
    assert!(
        output.status.success(),
        "compiler failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let env = parse_compile_response(&output.stdout).expect("parse compiler response");
    assert_eq!(env.binding, binding);
    assert_eq!(env.code_hash, rewritten_code_hash);
    assert_eq!(env.config_fingerprint, engine.config_fingerprint());
    check_compiler_echo(&req, &env).expect("echo must match request");
}

/// Writes an executable shim that replays `payload_path` to stdout regardless of what
/// binding the parent asked for, exercising the parent's real child-process echo check.
fn write_rogue_compiler_shim(dir: &Path, payload_path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let shim = dir.join("rogue_compiler.cmd");
        // Drain stdin isn't needed for ~300B requests (fits in OS pipe buffer), and `type`
        // emits raw binary bytes verbatim to piped stdout on Windows.
        let body = format!("@echo off\r\ntype \"{}\"\r\n", payload_path.display());
        std::fs::write(&shim, body).expect("write windows shim");
        shim
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = dir.join("rogue_compiler.sh");
        let body = format!(
            "#!/bin/sh\ncat >/dev/null\ncat \"{}\"\n",
            payload_path.display()
        );
        std::fs::write(&shim, body).expect("write unix shim");
        let mut perms = std::fs::metadata(&shim).expect("stat shim").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&shim, perms).expect("chmod shim");
        shim
    }
}

#[test]
fn parent_refuses_oop_compiler_echo_mismatch_without_loading_or_caching() {
    let cfg = WasmConfig::default();
    let module = rewrite(&cfg, false);
    let binding_a = spring();
    let (dir_a, path_a) = populate(&cfg, &module, &binding_a, "echo_source");

    // Parent asks for binding B (`test_v0`), but the rogue child echoes binding A (`spring`).
    let dir_b = TempDirGuard::new("echo_target");
    let shim = write_rogue_compiler_shim(dir_b.path(), &path_a);
    let binding_b = CodeCacheBinding::new(
        "test_v0",
        "antelope-profile-test-v0",
        "0.1.0",
        binding_a.host_registry_fingerprint(),
    )
    .expect("binding B");

    let parent = engine(&cfg, &binding_b, &shim, dir_b.path());
    let prepared = parent
        .prepare(&module)
        .expect("echo mismatch falls back to Winch without crashing the node");
    assert_eq!(
        prepared.compiled_tier(),
        WasmtimeTier::WinchBaseline,
        "parent MUST refuse a mismatched compiler echo and fall back to Winch"
    );
    assert!(prepared.fell_back_to_winch());
    let reason = prepared.fallback_reason().unwrap_or_default();
    assert!(
        reason.contains("OOP compiler echo refused") && reason.contains("profile_id"),
        "expected OOP echo refusal on profile_id, got: {reason:?}"
    );

    // Crucial: the refused artifact must NOT have been persisted into dir_b!
    let b_cache_path = dir_b.path().join(file_name(&parent, &module, &binding_b));
    assert!(
        !b_cache_path.exists(),
        "refused echo must never be persisted into the disk cache"
    );
    drop(dir_a);
}

/// Builds a tiny unique contract (distinct `code_hash` & rewritten code hash per `seed`).
fn unique_contract(seed: u64, cfg: &WasmConfig) -> RewrittenModule {
    use wasm_encoder::{
        CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemorySection, MemoryType, Module, TypeSection, ValType,
    };
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);
    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);
    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 1);
    module.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I64Const(seed as i64));
    f.instruction(&Instruction::I64Xor);
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    let wasm = module.finish();
    let digest: [u8; 32] = Sha256::digest(&wasm).into();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    WasmFrontend::for_native_compiled()
        .validate_and_rewrite(
            Checksum256::from_bytes(digest),
            &wasm,
            ValidationMode::Setcode,
            cfg,
            &whitelist,
        )
        .expect("unique contract rewrites")
}

/// Builds a ~173 KiB nested-block compile bomb so tight `compile_timeout_ms` deterministically
/// hits the compile deadline on a cold cache miss.
fn nested_block_bomb(cfg: &WasmConfig) -> RewrittenModule {
    use wasm_encoder::{
        BlockType, CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
        ImportSection, Instruction, MemorySection, MemoryType, Module, TypeSection, ValType,
    };
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], []);
    types
        .ty()
        .function([ValType::I64, ValType::I64, ValType::I64], []);
    module.section(&types);
    let mut imports = ImportSection::new();
    imports.import("env", "printi", EntityType::Function(0));
    module.section(&imports);
    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("apply", ExportKind::Func, 1);
    module.section(&exports);
    let mut f = Function::new([(64, ValType::I64)]);
    for rep in 0..20usize {
        for d in 0..512usize {
            let local_idx = 3 + ((d + rep) as u32 % 64);
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I64Const(d as i64));
            f.instruction(&Instruction::I64Xor);
            f.instruction(&Instruction::I64Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(local_idx));
            f.instruction(&Instruction::I64Const((rep + d + 1) as i64));
            f.instruction(&Instruction::I64Add);
            f.instruction(&Instruction::LocalSet(local_idx));
        }
        for _ in 0..512usize {
            f.instruction(&Instruction::End);
        }
    }
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::Call(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    let wasm = module.finish();
    let digest: [u8; 32] = Sha256::digest(&wasm).into();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    WasmFrontend::for_native_compiled()
        .validate_and_rewrite(
            Checksum256::from_bytes(digest),
            &wasm,
            ValidationMode::Setcode,
            cfg,
            &whitelist,
        )
        .expect("bomb contract rewrites")
}

#[test]
fn cold_cache_upgrade_from_v1_preserves_compile_deadline_and_queue_bound() {
    let cfg = WasmConfig::default();
    let dir = TempDirGuard::new("cold_upgrade");

    // 1. Compile deadline holds on a cold miss (even when an old v1 file occupies the path).
    let bomb = nested_block_bomb(&cfg);
    let mut tight_cfg = WasmtimeEngineConfig::cranelift_for(&cfg);
    tight_cfg.cranelift.compile_timeout_ms = 5;
    let tight_engine = WasmtimeEngine::new(tight_cfg, &cfg)
        .expect("tight cranelift engine")
        .with_compiler_bin(compiler_bin_path())
        .with_cache_dir(dir.path());
    // Seed a fake v1 envelope at the bomb's cache path.
    let bomb_path = dir.path().join(file_name(&tight_engine, &bomb, &spring()));
    let mut fake_v1 = Vec::new();
    fake_v1.extend_from_slice(b"ACLR");
    fake_v1.extend_from_slice(&1u32.to_le_bytes()); // old v1
    fake_v1.resize(256, 0u8);
    std::fs::write(&bomb_path, &fake_v1).expect("write v1 bomb file");

    let t0 = Instant::now();
    let prep_bomb = tight_engine
        .prepare(&bomb)
        .expect("bomb falls back to Winch cleanly");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "compile deadline must terminate slow compile promptly, took {:?}",
        t0.elapsed()
    );
    assert_eq!(prep_bomb.compiled_tier(), WasmtimeTier::WinchBaseline);
    assert!(prep_bomb.fell_back_to_winch());
    assert!(
        prep_bomb
            .fallback_reason()
            .is_some_and(|r| r.contains("timeout")),
        "expected compile timeout fallback, got {:?}",
        prep_bomb.fallback_reason()
    );

    // 2. Bounded compile queue holds under a cold-cache burst (e.g. after v1 -> v2 upgrade):
    // enqueue a bomb first so the single worker stays occupied briefly, then submit 16 cold
    // contracts (exceeding queue capacity 8). Every `prepare()` returns immediately on Winch
    // with zero cache hits and bounded queue overflow cleanly falling back.
    let mut tiered_cfg = WasmtimeEngineConfig::tiered_for(&cfg);
    tiered_cfg.cranelift.compile_timeout_ms = 1_500;
    let tiered = WasmtimeEngine::new(tiered_cfg, &cfg)
        .expect("tiered engine")
        .with_compiler_bin(compiler_bin_path())
        .with_cache_dir(dir.path());

    // First occupy the background worker with the bomb, then flood 16 unique contracts whose
    // paths hold stale v1 files.
    let _ = tiered.prepare(&bomb).expect("prepare bomb");
    let burst_modules: Vec<RewrittenModule> = (0..16u64)
        .map(|i| unique_contract(1000 + i, &cfg))
        .collect();
    for m in &burst_modules {
        let p = dir.path().join(file_name(&tiered, m, &spring()));
        std::fs::write(&p, &fake_v1).expect("seed stale v1 file");
    }

    let t_burst = Instant::now();
    let prepared_burst: Vec<_> = burst_modules
        .iter()
        .map(|m| tiered.prepare(m).expect("cold burst prepare never fails"))
        .collect();
    assert!(
        t_burst.elapsed() < Duration::from_secs(5),
        "cold-cache burst must not block on Cranelift queue; took {:?}",
        t_burst.elapsed()
    );
    assert_eq!(
        tiered.tiered_stats().cache_hits,
        0,
        "stale v1 files must never register as cache hits"
    );
    // At least some of the 16 burst jobs MUST have hit the bounded queue cap (capacity 8) and
    // dropped cleanly to Winch with a queue-full fallback reason.
    let queue_full_count = prepared_burst
        .iter()
        .filter(|m| {
            m.fallback_reason()
                .is_some_and(|r| r.contains("queue full"))
        })
        .count();
    assert!(
        queue_full_count >= 1,
        "expected bounded compile queue (cap 8) to shed excess jobs from 16-module cold burst; stats={:?}",
        tiered.tiered_stats()
    );
}
