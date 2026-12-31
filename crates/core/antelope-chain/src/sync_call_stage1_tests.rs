//! Stage 1 `sync_call` engine-precondition tests (Appendix A.10).
//!
//! These tests use a `#[cfg(test)]`-only `HostContext` interceptor (`TestNestedHostContext`)
//! that intercepts `env.get_code_hash` ONLY when `struct_version` carries `TEST_NESTED_CALL_MAGIC`
//! (an invalid version for real `get_code_hash`), allowing nested WASM frames to execute through
//! the real `PreparedCache::pin_cached_slot` + `FrameSavepoint` + `ApplyHostBackend::for_nested_frame`
//! + `PinnedModule::execute` pipeline without registering any new host imports on any chain.

use super::*;
use crate::host_adapter::{FrameOutcome, FrameSavepoint};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ChainConfig, CodeRow, GlobalPropertyRow, ResourceLimitsRow,
    ResourceUsageRow,
};
use antelope_state::{MemBackend, ReversibleLimits};
use antelope_wasm_engine::TrapKind;

/// Magic high-16-bit tag in `get_code_hash`'s `struct_version` parameter used ONLY by
/// `TestNestedHostContext` to trigger a test-only nested frame execution.
const TEST_NESTED_CALL_MAGIC: u32 = 0x5A1E_0000;
const TEST_FLAG_READ_ONLY: u32 = 1 << 0;
const TEST_FLAG_EXPECT_ROLLBACK: u32 = 1 << 1;
const TEST_MAX_DEPTH: u16 = 16;
/// Time limit of a test transaction that is expected to finish. All its frames share it, so it
/// is long enough for a debug build on a loaded CI runner.
const TEST_DEADLINE_US: u64 = 30_000_000;

type NestedCallRecord = (u16, Name, Name, bool);

/// Test-only `HostContext` wrapper around `HostRuntime<ApplyHostBackend<B>>` that can run a
/// second prepared WASM module from inside a host call, exercising:
/// - `PreparedCache::pin_cached_slot` + `PinnedModule::execute` (no cache borrow during run, B8),
/// - `ApplyHostBackend::reborrow_for_nested_frame` + `for_nested_frame` (scope split A.3–A.5),
/// - `FrameSavepoint` commit / rollback (A.6, F4),
/// - `FrameOutcome` status vs trap separation (A.9).
struct TestNestedHostContext<'a, B: FinalizedBackend> {
    runtime: HostRuntime<ApplyHostBackend<'a, B>>,
    wasm_cache: &'a mut PreparedCache,
    env: &'a BlockExecEnv<'a>,
    wasm_cfg: WasmConfig,
    /// The one deadline shared by all frames of the transaction (B3).
    deadline: Instant,
    nested_calls: &'a mut Vec<NestedCallRecord>,
    check_block_pending_mut_during_run: bool,
}

impl<'a, B: FinalizedBackend> TestNestedHostContext<'a, B> {
    fn invoke_nested_frame(
        &mut self,
        callee: Name,
        flags: u32,
        call_data: Vec<u8>,
    ) -> Result<i64, TrapKind> {
        let callee_read_only_flag = (flags & TEST_FLAG_READ_ONLY) != 0;
        let force_rollback = (flags & TEST_FLAG_EXPECT_ROLLBACK) != 0;

        // Verify section 7 item 2: `env.block_pending_limits` must NOT be borrowed while a
        // WASM frame is running, so a mutable borrow never panics.
        if self.check_block_pending_mut_during_run {
            let guard = self.env.block_pending_limits.borrow_mut();
            let _ = guard.len();
        }

        let (state, tx_pending, tx_ctx, caller_receiver, caller_depth, caller_read_only) =
            self.runtime.backend_mut().reborrow_for_nested_frame();

        let next_depth = caller_depth + 1;
        if next_depth > TEST_MAX_DEPTH {
            return Err(TrapKind::HostAbort {
                message: format!("test nested call depth {next_depth} exceeds {TEST_MAX_DEPTH}"),
            });
        }
        let effective_read_only = caller_read_only || callee_read_only_flag;

        let callee_meta = state
            .get_account_metadata(callee.as_u64())
            .map_err(|e| TrapKind::HostAbort {
                message: e.to_string(),
            })?
            .ok_or_else(|| TrapKind::HostAbort {
                message: format!("callee {callee} metadata missing"),
            })?;
        let callee_privileged = (callee_meta.flags & ACCOUNT_FLAG_PRIVILEGED) != 0;
        let code_hash = Checksum256::from_bytes(callee_meta.code_hash);
        let vm_type = callee_meta.vm_type;
        let vm_version = callee_meta.vm_version;

        // Lookup / prepare / pin callee module. `pin_cached_slot` releases `&mut PreparedCache`
        // immediately so deeper frames or eviction cannot invalidate the pinned handle (A.5, B8).
        let (slot_idx, was_hit) = if let Some((slot, _)) =
            self.wasm_cache
                .lookup_cached_slot(code_hash, vm_type, vm_version, &self.wasm_cfg)
        {
            (slot, true)
        } else {
            let code_row = state
                .get_code(&callee_meta.code_hash, vm_type, vm_version)
                .map_err(|e| TrapKind::HostAbort {
                    message: e.to_string(),
                })?
                .ok_or_else(|| TrapKind::HostAbort {
                    message: format!("missing code for {callee}"),
                })?;
            let (slot, _) = self
                .env
                .with_whitelisted_intrinsics(state, |wl_refs| {
                    self.wasm_cache.prepare_on_miss(
                        code_hash,
                        vm_type,
                        vm_version,
                        &code_row.code,
                        &self.wasm_cfg,
                        wl_refs,
                        &[],
                        false,
                        self.env.block_num,
                    )
                })
                .map_err(|e| TrapKind::HostAbort {
                    message: e.to_string(),
                })?;
            (slot, false)
        };

        let pinned = self
            .wasm_cache
            .pin_cached_slot(
                slot_idx,
                code_hash,
                vm_type,
                vm_version,
                false,
                self.env.block_num,
                was_hit,
            )
            .map_err(|e| TrapKind::HostAbort {
                message: e.to_string(),
            })?;

        self.nested_calls
            .push((next_depth, caller_receiver, callee, effective_read_only));

        // Open a FrameSavepoint only for read-write nested frames (A.6).
        let savepoint = if effective_read_only {
            FrameSavepoint::none()
        } else {
            FrameSavepoint::open(state, Some(&*tx_pending), None)
        };

        // Pass `next_depth` in `action` raw bits so test WASM contracts can inspect their depth
        // and pass `call_data` through owned `ExecutionFrame::call_data` (section 7 item 8).
        let child_inv = ApplyInvocation {
            receiver: callee,
            code: caller_receiver,
            action: Name::from_raw(u64::from(next_depth)),
            max_pages: self.wasm_cfg.max_pages,
            max_call_depth: self.wasm_cfg.max_call_depth,
            // A frame gets the time that remains when it starts (A.8).
            deadline_us: self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_micros() as u64,
        };

        let child_backend = ApplyHostBackend::for_nested_frame(
            state,
            Some(tx_pending),
            tx_ctx,
            callee,
            caller_receiver,
            next_depth,
            effective_read_only,
            callee_privileged,
            call_data,
        );
        let mut child_host = TestNestedHostContext {
            runtime: HostRuntime::new(child_backend),
            wasm_cache: self.wasm_cache,
            env: self.env,
            wasm_cfg: self.wasm_cfg,
            deadline: self.deadline,
            nested_calls: self.nested_calls,
            check_block_pending_mut_during_run: self.check_block_pending_mut_during_run,
        };

        let exec_res = pinned
            .execute(
                &child_inv,
                &mut child_host,
                self.env.block_num,
                callee,
                caller_receiver,
                child_inv.action,
            )
            .map_err(|e| TrapKind::HostAbort {
                message: e.to_string(),
            })?;
        let child_outputs = child_host.runtime.into_backend().into_frame_outputs();

        let frame_outcome = match exec_res {
            ExecutionOutcome::Completed => FrameOutcome::Returned {
                status: if force_rollback { -10_001 } else { 0 },
                return_value: child_outputs.effects.call_return_value.clone(),
            },
            ExecutionOutcome::Exited { code } => {
                let status = if code < 0 { i64::from(code) } else { 0 };
                FrameOutcome::Returned {
                    status,
                    return_value: if status < 0 {
                        Vec::new()
                    } else {
                        child_outputs.effects.call_return_value.clone()
                    },
                }
            }
            ExecutionOutcome::Trapped(trap) => FrameOutcome::Trapped(trap),
        };

        match frame_outcome {
            FrameOutcome::Trapped(trap) => {
                let (state, tx_pending, _, _, _, _) =
                    self.runtime.backend_mut().reborrow_for_nested_frame();
                let _ = savepoint.rollback(state, Some(tx_pending), None);
                self.env.invalidate_all_caches();
                Err(trap)
            }
            FrameOutcome::Returned { status, .. } if status < 0 => {
                let (state, tx_pending, _, _, _, _) =
                    self.runtime.backend_mut().reborrow_for_nested_frame();
                savepoint
                    .rollback(state, Some(tx_pending), None)
                    .map_err(|e| TrapKind::HostAbort {
                        message: e.to_string(),
                    })?;
                self.env.invalidate_all_caches();
                self.runtime
                    .backend_mut()
                    .record_rolled_back_child_console(&child_outputs.effects.console);
                Ok(status)
            }
            FrameOutcome::Returned { status, .. } => {
                let (state, _, _, _, _, _) = self.runtime.backend_mut().reborrow_for_nested_frame();
                savepoint.commit(state).map_err(|e| TrapKind::HostAbort {
                    message: e.to_string(),
                })?;
                if callee_privileged {
                    self.env.invalidate_global_props();
                    self.env.invalidate_resource_caches();
                    self.env.invalidate_whitelisted_intrinsics();
                }
                self.runtime
                    .backend_mut()
                    .merge_child_frame_outputs(child_outputs, effective_read_only);
                Ok(status)
            }
        }
    }
}

impl<B: FinalizedBackend> HostContext for TestNestedHostContext<'_, B> {
    fn receiver(&self) -> Name {
        self.runtime.receiver()
    }

    fn host_registry(&self) -> Option<&antelope_wasm_engine::HostFunctionRegistry> {
        Some(self.runtime.host_registry())
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        self.runtime.check_deadline()
    }

    fn call_host(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        self.call_host_with_memory(symbol, args, Some(linear_memory))
    }

    fn call_host_with_memory(
        &mut self,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        if symbol == "get_code_hash"
            && args.len() >= 4
            && ((args[1] as u32) & 0xFFFF_0000) == TEST_NESTED_CALL_MAGIC
        {
            let callee = Name::from_raw(args[0]);
            let flags = (args[1] as u32) & 0x0000_FFFF;
            let ptr = args[2] as u32 as usize;
            let len = args[3] as u32 as usize;
            let call_data = if len == 0 {
                Vec::new()
            } else {
                let mem = linear_memory.ok_or(TrapKind::MemoryOutOfBounds {
                    offset: ptr as u64,
                    len: len as u64,
                })?;
                let end = ptr.checked_add(len).filter(|&e| e <= mem.len()).ok_or(
                    TrapKind::MemoryOutOfBounds {
                        offset: ptr as u64,
                        len: len as u64,
                    },
                )?;
                mem[ptr..end].to_vec()
            };
            let status = self.invoke_nested_frame(callee, flags, call_data)?;
            return Ok(Some((status as i32) as u32 as u64));
        }
        self.runtime
            .call_host_with_memory(symbol, args, linear_memory)
    }

    fn call_host_id(
        &mut self,
        intrinsic_id: u16,
        symbol: &str,
        args: &[u64],
        linear_memory: Option<&mut [u8]>,
    ) -> Result<Option<u64>, TrapKind> {
        if symbol == "get_code_hash"
            && args.len() >= 4
            && ((args[1] as u32) & 0xFFFF_0000) == TEST_NESTED_CALL_MAGIC
        {
            return self.call_host_with_memory(symbol, args, linear_memory);
        }
        self.runtime
            .call_host_id(intrinsic_id, symbol, args, linear_memory)
    }

    fn exit_code(&self) -> Option<i32> {
        self.runtime.exit_code()
    }
}

fn setup_test_state() -> (ChainState<MemBackend>, WasmConfig) {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let wasm_cfg = WasmConfig::SPRING_DEFAULT;
    state
        .put_global_property(&GlobalPropertyRow {
            proposed_schedule_block_num: None,
            proposed_schedule: Default::default(),
            configuration: ChainConfig::default(),
            chain_id: [0u8; 32],
            wasm_configuration: antelope_state::types::WasmConfig {
                max_mutable_global_bytes: wasm_cfg.max_mutable_global_bytes,
                max_table_elements: wasm_cfg.max_table_elements,
                max_section_elements: wasm_cfg.max_section_elements,
                max_linear_memory_init: wasm_cfg.max_linear_memory_init,
                max_func_local_bytes: wasm_cfg.max_func_local_bytes,
                max_nested_structures: wasm_cfg.max_nested_structures,
                max_symbol_bytes: wasm_cfg.max_symbol_bytes,
                max_module_bytes: wasm_cfg.max_module_bytes,
                max_code_bytes: wasm_cfg.max_code_bytes,
                max_pages: wasm_cfg.max_pages,
                max_call_depth: wasm_cfg.max_call_depth,
            },
        })
        .expect("put global property");
    (state, wasm_cfg)
}

fn deploy_contract(state: &mut ChainState<MemBackend>, account: Name, privileged: bool, wat: &str) {
    let wasm = wat::parse_str(wat).expect("parse WAT");
    let code_hash = antelope_crypto::sha256(&wasm);
    state
        .put_account(&AccountRow {
            name: account.as_u64(),
            creation_date: 0,
            abi: Vec::new(),
        })
        .expect("put account");
    state
        .put_account_metadata(&AccountMetadataRow {
            name: account.as_u64(),
            recv_sequence: 0,
            auth_sequence: 0,
            code_sequence: 1,
            abi_sequence: 0,
            code_hash: code_hash.0,
            last_code_update: 0,
            flags: if privileged {
                ACCOUNT_FLAG_PRIVILEGED
            } else {
                0
            },
            vm_type: 0,
            vm_version: 0,
        })
        .expect("put metadata");
    state
        .put_code(&CodeRow {
            code_hash: code_hash.0,
            vm_type: 0,
            vm_version: 0,
            code: wasm,
            code_ref_count: 1,
            first_block_used: 1,
        })
        .expect("put code");
    state
        .put_resource_usage(&ResourceUsageRow {
            owner: account.as_u64(),
            ram_usage: 0,
            net_usage: Default::default(),
            cpu_usage: Default::default(),
        })
        .expect("put resource usage");
    state
        .put_resource_limits(&ResourceLimitsRow {
            owner: account.as_u64(),
            net_weight: 100,
            cpu_weight: 100,
            ram_bytes: 1_000_000,
        })
        .expect("put resource limits");
}

fn run_root_with_nested_host(
    state: &mut ChainState<MemBackend>,
    wasm_cache: &mut PreparedCache,
    wasm_cfg: &WasmConfig,
    root_account: Name,
    root_privileged: bool,
    tx_pending_limits: &mut BTreeMap<u64, ResourceLimitsRow>,
    check_block_pending_mut_during_run: bool,
) -> (
    ExecutionOutcome,
    crate::host_adapter::ApplyHostOutputs,
    Vec<NestedCallRecord>,
) {
    run_root_with_nested_host_until(
        state,
        wasm_cache,
        wasm_cfg,
        root_account,
        root_privileged,
        tx_pending_limits,
        check_block_pending_mut_during_run,
        TEST_DEADLINE_US,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_root_with_nested_host_until(
    state: &mut ChainState<MemBackend>,
    wasm_cache: &mut PreparedCache,
    wasm_cfg: &WasmConfig,
    root_account: Name,
    root_privileged: bool,
    tx_pending_limits: &mut BTreeMap<u64, ResourceLimitsRow>,
    check_block_pending_mut_during_run: bool,
    deadline_us: u64,
) -> (
    ExecutionOutcome,
    crate::host_adapter::ApplyHostOutputs,
    Vec<NestedCallRecord>,
) {
    let spec = ChainSpec {
        network: antelope_primitives::NetworkSpec {
            name: "sync-call-stage1".to_owned(),
            chain_id: Checksum256([0x51u8; 32]),
        },
        timing: antelope_primitives::TimingSpec::ANTELOPE_500MS,
        identity: antelope_primitives::IdentitySpec {
            system_account: EOSIO_ACCOUNT,
            system_account_prefix: "eosio.".to_owned(),
            default_key_prefix: "EOS".to_owned(),
        },
        extensions: antelope_primitives::ForkExtensions::default(),
    };
    let features = FeatureSet::empty();
    let env = BlockExecEnv::new(
        &spec,
        SystemAccounts::eosio_default(),
        &features,
        features.rule_flags(),
        crate::native::NativeActionRegistry::spring_ref(),
        crate::action_admission::ActionAdmissionRegistry::spring_ref(),
        &[],
        &[],
        1,
        1,
        BlockSlot::new(1),
        1_000_000,
        true,
        5_000_000,
        false,
    );
    let act = Action {
        account: root_account,
        name: well_known_name("run"),
        authorization: vec![PermissionLevel {
            actor: root_account,
            permission: well_known_name("active"),
        }],
        data: Vec::new(),
    };
    let trx = Transaction {
        actions: vec![act.clone()],
        ..Default::default()
    };
    let root_meta = state
        .get_account_metadata(root_account.as_u64())
        .expect("get root meta")
        .expect("root meta exists");
    let code_hash = Checksum256::from_bytes(root_meta.code_hash);
    let code_row = state
        .get_code(
            &root_meta.code_hash,
            root_meta.vm_type,
            root_meta.vm_version,
        )
        .expect("get code")
        .expect("code exists");

    let (slot_idx, _) = env
        .with_whitelisted_intrinsics(state, |wl_refs| {
            wasm_cache.prepare_on_miss(
                code_hash,
                root_meta.vm_type,
                root_meta.vm_version,
                &code_row.code,
                wasm_cfg,
                wl_refs,
                &[],
                false,
                env.block_num,
            )
        })
        .expect("prepare root");
    let pinned = wasm_cache
        .pin_cached_slot(
            slot_idx,
            code_hash,
            root_meta.vm_type,
            root_meta.vm_version,
            false,
            env.block_num,
            false,
        )
        .expect("pin root");

    let mut iter_caches = ActionIteratorCaches::new();
    let backend = ApplyHostBackend::with_caches(
        state,
        &mut iter_caches,
        ApplyActionParams {
            features: env.features,
            timing: env.timing,
            active_producers: env.active_producers,
            last_proposed_producers: env.last_proposed_producers,
            next_proposer_version: env.next_proposer_version,
            receiver: root_account,
            act: &act,
            sender: Name::EMPTY,
            context_free: false,
            privileged: root_privileged,
            read_only: false,
            block_num: env.block_num,
            pending_block_time_us: env.pending_block_time_us,
            publication_time_us: env.pending_block_time_us,
            trx: &trx,
            context_free_data: &[],
            max_action_return_value_size: 256,
            max_inline_action_size: 4096,
            max_authority_depth: 6,
            max_transaction_delay_sec: 3600,
            contracts_console: true,
            is_speculative_block: false,
            already_notified: BTreeSet::new(),
        },
    )
    .with_auth_cache(&env.auth_cache)
    .with_pending_limits_cell(tx_pending_limits, &env.block_pending_limits);

    let mut nested_calls = Vec::new();
    let mut host = TestNestedHostContext {
        runtime: HostRuntime::new(backend),
        wasm_cache,
        env: &env,
        wasm_cfg: *wasm_cfg,
        deadline: Instant::now() + Duration::from_micros(deadline_us),
        nested_calls: &mut nested_calls,
        check_block_pending_mut_during_run,
    };
    let inv = ApplyInvocation {
        receiver: root_account,
        code: act.account,
        action: Name::from_raw(0), // depth 0
        max_pages: wasm_cfg.max_pages,
        max_call_depth: wasm_cfg.max_call_depth,
        deadline_us,
    };
    let outcome = pinned
        .execute(
            &inv,
            &mut host,
            env.block_num,
            root_account,
            act.account,
            act.name,
        )
        .expect("execute root");
    let outputs = host.runtime.into_backend().into_outputs();
    (outcome, outputs, nested_calls)
}

fn run_on_exec_thread<F: FnOnce() + Send + 'static>(name: &str, f: F) {
    let stack_bytes = DEFAULT_EXECUTION_THREAD_STACK_BYTES.max(
        required_execution_thread_stack_bytes(&WasmConfig::SPRING_DEFAULT),
    );
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(stack_bytes)
        .spawn(f)
        .expect("spawn 32 MiB execution test thread")
        .join()
        .expect("execution test thread panicked");
}

#[test]
fn stage1_nested_run_reads_and_writes_state_and_no_pending_limits_borrow_hazard() {
    run_on_exec_thread("stage1-nested-rw", || {
        stage1_nested_run_reads_and_writes_state_inner();
    });
}

fn stage1_nested_run_reads_and_writes_state_inner() {
    let (mut state, wasm_cfg) = setup_test_state();
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");
    let table = well_known_name("items").as_u64();

    // Contract `alice`: stores row (pk=1, val=42), calls `bob`, then reads `bob`'s row (pk=2)
    // and asserts its value is 99.
    let alice_wat = format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "db_find_i64" (func $db_find (param i64 i64 i64 i64) (result i32)))
          (import "env" "db_get_i64" (func $db_get (param i32 i32 i32) (result i32)))
          (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (local $itr i32)
            ;; Store 42u64 at pk=1 in alice's table
            (i64.store (i32.const 0) (i64.const 42))
            (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 1) (i32.const 0) (i32.const 8)))
            ;; Invoke nested frame on `bob`
            (if (i32.ne (call $nested_call (i64.const {bob_raw}) (i32.const {magic}) (i32.const 0) (i32.const 0)) (i32.const 0))
              (then (unreachable))
            )
            ;; Read bob's row pk=2 and verify it equals 99
            (local.set $itr (call $db_find (i64.const {bob_raw}) (i64.const {bob_raw}) (i64.const {table}) (i64.const 2)))
            (if (i32.lt_s (local.get $itr) (i32.const 0))
              (then (unreachable))
            )
            (drop (call $db_get (local.get $itr) (i32.const 16) (i32.const 8)))
            (if (i64.ne (i64.load (i32.const 16)) (i64.const 99))
              (then (unreachable))
            )
          )
        )
        "#,
        bob_raw = bob.as_u64() as i64,
        magic = TEST_NESTED_CALL_MAGIC as i32,
    );

    // Contract `bob`: reads `alice`'s row pk=1 (asserting 42), checks `get_sender == alice`,
    // and stores row (pk=2, val=99) in `bob`'s table.
    let bob_wat = format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "db_find_i64" (func $db_find (param i64 i64 i64 i64) (result i32)))
          (import "env" "db_get_i64" (func $db_get (param i32 i32 i32) (result i32)))
          (import "env" "get_sender" (func $get_sender (result i64)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (local $itr i32)
            ;; Verify immediate caller is alice (A2)
            (if (i64.ne (call $get_sender) (i64.const {alice_raw}))
              (then (unreachable))
            )
            ;; Read alice's row pk=1 and assert 42
            (local.set $itr (call $db_find (i64.const {alice_raw}) (i64.const {alice_raw}) (i64.const {table}) (i64.const 1)))
            (if (i32.lt_s (local.get $itr) (i32.const 0))
              (then (unreachable))
            )
            (drop (call $db_get (local.get $itr) (i32.const 0) (i32.const 8)))
            (if (i64.ne (i64.load (i32.const 0)) (i64.const 42))
              (then (unreachable))
            )
            ;; Write 99u64 at pk=2 in bob's table
            (i64.store (i32.const 8) (i64.const 99))
            (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 2) (i32.const 8) (i32.const 8)))
          )
        )
        "#,
        alice_raw = alice.as_u64() as i64,
    );

    deploy_contract(&mut state, alice, false, &alice_wat);
    deploy_contract(&mut state, bob, false, &bob_wat);

    let mut wasm_cache = PreparedCache::new(ExecutionTier::Winch, &wasm_cfg, None).expect("cache");
    let mut tx_pending = BTreeMap::new();
    let (outcome, outputs, nested_calls) = run_root_with_nested_host(
        &mut state,
        &mut wasm_cache,
        &wasm_cfg,
        alice,
        false,
        &mut tx_pending,
        true, // verifies `env.block_pending_limits.borrow_mut()` succeeds during WASM run!
    );

    assert_eq!(outcome, ExecutionOutcome::Completed);
    assert_eq!(
        wasm_cache.stats().stack_fallbacks,
        0,
        "Winch nested R/W must execute natively without stack fallback"
    );
    assert_eq!(wasm_cache.stats().pool_fallbacks, 0);
    assert_eq!(nested_calls, vec![(1, alice, bob, false)]);
    // Both alice and bob rows are committed in state and both RAM deltas merged.
    assert!(
        state
            .kv_exists(alice.as_u64(), alice.as_u64(), table, 1)
            .expect("get alice row")
    );
    assert!(
        state
            .kv_exists(bob.as_u64(), bob.as_u64(), table, 2)
            .expect("get bob row")
    );
    assert!(outputs.validate_ram_usage.contains(&alice));
    assert!(outputs.validate_ram_usage.contains(&bob));
}

#[test]
fn stage1_rolled_back_nested_run_restores_state_pending_limits_and_preserves_console() {
    run_on_exec_thread("stage1-nested-rollback", || {
        stage1_rolled_back_nested_run_inner();
    });
}

fn stage1_rolled_back_nested_run_inner() {
    let (mut state, wasm_cfg) = setup_test_state();
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");
    let table = well_known_name("items").as_u64();

    // `alice` (privileged) sets alice's resource limits, writes pk=1, then calls `bob` with
    // `TEST_FLAG_EXPECT_ROLLBACK` (returns -10001). Then `alice` checks `bob`'s row is gone.
    let alice_wat = format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "db_find_i64" (func $db_find (param i64 i64 i64 i64) (result i32)))
          (import "env" "set_resource_limits" (func $set_rl (param i64 i64 i64 i64)))
          (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (call $set_rl (local.get $r) (i64.const 500000) (i64.const 200) (i64.const 300))
            (i64.store (i32.const 0) (i64.const 77))
            (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 1) (i32.const 0) (i32.const 8)))
            ;; Call bob, which writes state + resource limits + console, then rolls back (-10001)
            (if (i32.ne (call $nested_call (i64.const {bob_raw}) (i32.const {magic_rb}) (i32.const 0) (i32.const 0)) (i32.const -10001))
              (then (unreachable))
            )
            ;; Verify bob's row pk=2 was rolled back (db_find returns -1)
            (if (i32.ge_s (call $db_find (i64.const {bob_raw}) (i64.const {bob_raw}) (i64.const {table}) (i64.const 2)) (i32.const 0))
              (then (unreachable))
            )
          )
        )
        "#,
        bob_raw = bob.as_u64() as i64,
        magic_rb = (TEST_NESTED_CALL_MAGIC | TEST_FLAG_EXPECT_ROLLBACK) as i32,
    );

    // `bob` (privileged) mutates its table, mutates pending resource limits, and prints console.
    let bob_wat = format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "set_resource_limits" (func $set_rl (param i64 i64 i64 i64)))
          (import "env" "prints_l" (func $prints_l (param i32 i32)))
          (memory (export "memory") 1)
          (data (i32.const 64) "bob-rolled-back")
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (call $prints_l (i32.const 64) (i32.const 15))
            (call $set_rl (local.get $r) (i64.const 999999) (i64.const 999) (i64.const 999))
            (i64.store (i32.const 0) (i64.const 88))
            (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 2) (i32.const 0) (i32.const 8)))
          )
        )
        "#
    );

    deploy_contract(&mut state, alice, true, &alice_wat);
    deploy_contract(&mut state, bob, true, &bob_wat);

    let mut wasm_cache = PreparedCache::new(ExecutionTier::Winch, &wasm_cfg, None).expect("cache");
    let mut tx_pending = BTreeMap::new();
    let (outcome, outputs, _) = run_root_with_nested_host(
        &mut state,
        &mut wasm_cache,
        &wasm_cfg,
        alice,
        true,
        &mut tx_pending,
        false,
    );

    assert_eq!(outcome, ExecutionOutcome::Completed);
    assert_eq!(
        wasm_cache.stats().stack_fallbacks,
        0,
        "Winch nested rollback must execute natively without stack fallback"
    );
    assert_eq!(wasm_cache.stats().pool_fallbacks, 0);
    assert!(
        state
            .kv_exists(alice.as_u64(), alice.as_u64(), table, 1)
            .expect("get alice row")
    );
    assert!(
        !state
            .kv_exists(bob.as_u64(), bob.as_u64(), table, 2)
            .expect("get bob row")
    );
    assert_eq!(
        tx_pending.get(&alice.as_u64()).map(|r| r.ram_bytes),
        Some(500_000)
    );
    assert!(
        !tx_pending.contains_key(&bob.as_u64()),
        "rolled-back callee's pending resource limits must be restored"
    );
    assert!(
        !outputs.validate_ram_usage.contains(&bob),
        "rolled-back callee's RAM deltas must not be merged into caller"
    );
    assert_eq!(
        outputs.console, "bob-rolled-back",
        "console output of a rolled-back frame is preserved (Appendix A.11)"
    );
}

#[test]
fn stage1_nested_frame_enforces_action_scope_isolation_by_construction() {
    let (mut state, wasm_cfg) = setup_test_state();
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");

    let alice_wat = format!(
        r#"
        (module
          (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (drop (call $nested_call (i64.const {bob_raw}) (i32.const {magic}) (i32.const 0) (i32.const 0)))
          )
        )
        "#,
        bob_raw = bob.as_u64() as i64,
        magic = TEST_NESTED_CALL_MAGIC as i32,
    );

    // Callee attempts `require_auth(alice)` — even though `alice` authorized the outer action,
    // `action` is `None` in frames > 0 so it must trap (A1).
    let bob_wat = format!(
        r#"
        (module
          (import "env" "require_auth" (func $require_auth (param i64)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (call $require_auth (i64.const {alice_raw}))
          )
        )
        "#,
        alice_raw = alice.as_u64() as i64,
    );

    deploy_contract(&mut state, alice, false, &alice_wat);
    deploy_contract(&mut state, bob, false, &bob_wat);

    let mut wasm_cache = PreparedCache::new(ExecutionTier::Wasmi, &wasm_cfg, None).expect("cache");
    let mut tx_pending = BTreeMap::new();
    let (outcome, _, _) = run_root_with_nested_host(
        &mut state,
        &mut wasm_cache,
        &wasm_cfg,
        alice,
        false,
        &mut tx_pending,
        false,
    );
    match outcome {
        ExecutionOutcome::Trapped(TrapKind::HostAbort { message }) => {
            assert!(
                message.contains("require_auth is not allowed inside a sync call frame"),
                "expected specific action-scope isolation error, got: {message}"
            );
        }
        other => panic!("require_auth inside nested frame must trap (A1), got {other:?}"),
    }
}

#[test]
fn stage1_two_frames_of_same_contract_run_at_once_and_pinned_module_survives_eviction() {
    run_on_exec_thread("stage1-reentry-eviction", || {
        stage1_two_frames_and_eviction_inner();
    });
}

fn stage1_two_frames_and_eviction_inner() {
    let (mut state, wasm_cfg) = setup_test_state();
    let alice = well_known_name("alice");
    let bob = well_known_name("bob");
    let table = well_known_name("items").as_u64();

    // `alice` runs at depth 0: writes 0x1111_2222_3333_4444 to memory[0], calls `alice` itself
    // (depth 1, read-only), asserts memory[0] is still 0x1111_2222_3333_4444 (B2), then calls
    // `bob` which evicts `alice` from the 1-slot LRU cache (B8), then writes pk=77 to prove
    // `alice`'s pinned module kept running cleanly after eviction!
    let alice_wat = format!(
        r#"
        (module
          (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
          (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
            (if (i64.eq (local.get $a) (i64.const 0))
              (then
                (i64.store (i32.const 0) (i64.const 1229782938247303441))
                ;; Re-enter alice (depth 1, read-only)
                (if (i32.ne (call $nested_call (i64.const {alice_raw}) (i32.const {magic_ro}) (i32.const 0) (i32.const 0)) (i32.const 0))
                  (then (unreachable))
                )
                ;; Verify outer linear memory was NOT clobbered by inner alice frame (B2)
                (if (i64.ne (i64.load (i32.const 0)) (i64.const 1229782938247303441))
                  (then (unreachable))
                )
                ;; Call bob -> evicts alice from 1-slot PreparedCache (B8)
                (if (i32.ne (call $nested_call (i64.const {bob_raw}) (i32.const {magic_ro}) (i32.const 0) (i32.const 0)) (i32.const 0))
                  (then (unreachable))
                )
                ;; Continue running alice after eviction and write pk=77
                (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 77) (i32.const 0) (i32.const 8)))
              )
              (else
                ;; Inner frame of alice: overwrite its own memory[0] with a different value
                (i64.store (i32.const 0) (i64.const -1))
              )
            )
          )
        )
        "#,
        alice_raw = alice.as_u64() as i64,
        bob_raw = bob.as_u64() as i64,
        magic_ro = (TEST_NESTED_CALL_MAGIC | TEST_FLAG_READ_ONLY) as i32,
    );
    let bob_wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "apply") (param i64 i64 i64)
            (i64.store (i32.const 0) (i64.const 555))
          )
        )
    "#;

    deploy_contract(&mut state, alice, false, &alice_wat);
    deploy_contract(&mut state, bob, false, bob_wat);

    // Capacity = 1 forces `bob` to evict `alice` while `alice` is actively running on stack!
    let mut wasm_cache =
        PreparedCache::with_capacity(ExecutionTier::Winch, &wasm_cfg, None, 1).expect("cache");
    let mut tx_pending = BTreeMap::new();
    let (outcome, _, nested_calls) = run_root_with_nested_host(
        &mut state,
        &mut wasm_cache,
        &wasm_cfg,
        alice,
        false,
        &mut tx_pending,
        false,
    );

    assert_eq!(outcome, ExecutionOutcome::Completed);
    assert_eq!(
        wasm_cache.stats().stack_fallbacks,
        0,
        "Winch re-entry + eviction must execute natively without stack fallback"
    );
    assert_eq!(wasm_cache.stats().pool_fallbacks, 0);
    assert_eq!(
        nested_calls,
        vec![(1, alice, alice, true), (1, alice, bob, true)]
    );
    assert!(
        wasm_cache.evictions() >= 1,
        "1-slot cache must have evicted alice while alice was pinned and running (B8)"
    );
    assert!(
        state
            .kv_exists(alice.as_u64(), alice.as_u64(), table, 77)
            .expect("get post-eviction row"),
        "pinned outer frame must finish cleanly after eviction"
    );
}

#[test]
fn stage1_hard_max_depth_16_runs_on_every_execution_tier() {
    run_on_exec_thread("stage1-depth16-all-tiers", || {
        let alice = well_known_name("alice");

        // Recursively nests `alice -> alice -> ...` up to depth 16 (17 simultaneous frames),
        // verifying linear-memory isolation at every depth (B2).
        let wat = format!(
            r#"
            (module
              (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param $r i64) (param $c i64) (param $depth i64)
                (i64.store (i32.const 0) (i64.add (local.get $depth) (i64.const 1000)))
                (if (i64.lt_u (local.get $depth) (i64.const {max_depth}))
                  (then
                    (if (i32.ne (call $nested_call (i64.const {alice_raw}) (i32.const {magic_ro}) (i32.const 0) (i32.const 0)) (i32.const 0))
                      (then (unreachable))
                    )
                  )
                )
                (if (i64.ne (i64.load (i32.const 0)) (i64.add (local.get $depth) (i64.const 1000)))
                  (then (unreachable))
                )
              )
            )
            "#,
            max_depth = TEST_MAX_DEPTH,
            alice_raw = alice.as_u64() as i64,
            magic_ro = (TEST_NESTED_CALL_MAGIC | TEST_FLAG_READ_ONLY) as i32,
        );

        let expected_calls: Vec<NestedCallRecord> = (1..=TEST_MAX_DEPTH)
            .map(|d| (d, alice, alice, true))
            .collect();

        for tier in [
            ExecutionTier::Wasmi,
            ExecutionTier::Winch,
            ExecutionTier::Cranelift,
            ExecutionTier::Tiered,
            ExecutionTier::Lockstep,
        ] {
            let (mut state, wasm_cfg) = setup_test_state();
            deploy_contract(&mut state, alice, false, &wat);
            let mut wasm_cache = PreparedCache::new(tier, &wasm_cfg, None).expect("cache");
            let mut tx_pending = BTreeMap::new();
            let (outcome, _, nested_calls) = run_root_with_nested_host(
                &mut state,
                &mut wasm_cache,
                &wasm_cfg,
                alice,
                false,
                &mut tx_pending,
                false,
            );
            let stats = wasm_cache.stats();
            eprintln!(
                "[stage1_depth16] tier={tier} stack_fallbacks={} pool_fallbacks={}",
                stats.stack_fallbacks, stats.pool_fallbacks
            );
            assert_eq!(
                outcome,
                ExecutionOutcome::Completed,
                "hard max depth {TEST_MAX_DEPTH} must complete cleanly on tier {tier}"
            );
            assert_eq!(
                nested_calls, expected_calls,
                "depth sequence mismatch on tier {tier}"
            );
            assert_eq!(
                stats.stack_fallbacks, 0,
                "32 MiB execution thread must run all frames natively without stack fallback on tier {tier}"
            );
            match tier {
                ExecutionTier::Wasmi | ExecutionTier::Winch | ExecutionTier::Lockstep => {
                    // Winch and Lockstep use the 32-slot primary pool, fitting all 17 frames
                    // (depth 0..=16) natively with zero pool fallbacks.
                    assert_eq!(
                        stats.pool_fallbacks, 0,
                        "tier {tier} must fit all 17 frames in its 32-slot pool with 0 pool fallbacks"
                    );
                }
                ExecutionTier::Cranelift => {
                    assert_eq!(
                        wasm_cache.cached_winch_fallback_count(),
                        0,
                        "Cranelift tier must compile via out-of-process Cranelift without falling back to Winch"
                    );
                    assert_eq!(
                        stats.pool_fallbacks, 0,
                        "Cranelift tier must fit all 17 frames in its 32-slot pool with 0 pool fallbacks"
                    );
                }
                ExecutionTier::Tiered => {
                    // Cold Tiered module runs on the 4-slot lean Winch pool while background
                    // Cranelift compiles; frames 4..=16 (13 frames) cleanly take nested pool fallback.
                    assert_eq!(
                        stats.pool_fallbacks, 13,
                        "cold Tiered tier (4-slot lean Winch pool) must trigger exactly 13 nested pool fallbacks"
                    );
                }
            }
        }
    });
}

const ITERATOR_TIERS: [ExecutionTier; 5] = [
    ExecutionTier::Wasmi,
    ExecutionTier::Winch,
    ExecutionTier::Cranelift,
    ExecutionTier::Tiered,
    ExecutionTier::Lockstep,
];

fn run_iterator_case(
    tier: ExecutionTier,
    alice: Name,
    wat: &str,
) -> (
    ExecutionOutcome,
    crate::host_adapter::ApplyHostOutputs,
    Vec<NestedCallRecord>,
) {
    let (mut state, cfg) = setup_test_state();
    deploy_contract(&mut state, alice, false, wat);
    let mut cache = PreparedCache::new(tier, &cfg, None).expect("cache");
    let result = run_root_with_nested_host(
        &mut state,
        &mut cache,
        &cfg,
        alice,
        false,
        &mut BTreeMap::new(),
        false,
    );
    assert_native_cranelift(tier, &cache);
    result
}

fn assert_native_cranelift(tier: ExecutionTier, cache: &PreparedCache) {
    if matches!(tier, ExecutionTier::Cranelift) {
        assert_eq!(
            cache.cached_winch_fallback_count(),
            0,
            "expected native Cranelift"
        );
    }
}

#[test]
fn stage1_descendant_erase_is_visible_only_through_committed_savepoints() {
    run_on_exec_thread("nested-iterator", || {
        let alice = well_known_name("alice");
        // Re-enter twice. The middle frame never looks up the row, so it must
        // forward the erase even though it has no matching iterator of its own.
        let wat = format!(
            r#"(module
              (import "env" "db_store_i64" (func $store (param i64 i64 i64 i64 i32 i32) (result i32)))
              (import "env" "db_find_i64" (func $find (param i64 i64 i64 i64) (result i32)))
              (import "env" "prints_l" (func $print (param i32 i32)))
              (import "env" "db_update_i64" (func $update (param i32 i64 i32 i32)))
              (import "env" "db_remove_i64" (func $erase (param i32)))
              (import "env" "db_get_i64" (func $get (param i32 i32 i32) (result i32)))
              (import "env" "db_end_i64" (func $end (param i64 i64 i64) (result i32)))
              (import "env" "db_previous_i64" (func $prev (param i32 i32) (result i32)))
              (import "env" "get_code_hash" (func $call (param i64 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 32) "before stale read")
              (func $read (param $it i32) (result i64)
                (drop (call $get (local.get $it) (i32.const 0) (i32.const 8)))
                (i64.load (i32.const 0)))
              (func (export "apply") (param $r i64) (param i64) (param $depth i64)
                (local $old i32) (local $old_end i32) (local $survivor i32)
                (if (i64.eq (local.get $depth) (i64.const 2)) (then
                  (call $erase (call $find (local.get $r) (local.get $r) (i64.const 1) (i64.const 7)))
                  (i64.store (i32.const 0) (i64.const 99))
                  ;; The same primary key in table 2 is updated in place.
                  (call $update (call $find (local.get $r) (local.get $r) (i64.const 2) (i64.const 7))
                    (local.get $r) (i32.const 0) (i32.const 8))
                  (drop (call $store (local.get $r) (i64.const 1) (local.get $r) (i64.const 7) (i32.const 0) (i32.const 8)))
                  (return)))
                (if (i64.eq (local.get $depth) (i64.const 1)) (then
                  (if (call $call (local.get $r) (i32.const {commit}) (i32.const 0) (i32.const 0)) (then unreachable))
                  (return)))
                (i64.store (i32.const 0) (i64.const 42))
                (local.set $old (call $store (local.get $r) (i64.const 1) (local.get $r) (i64.const 7) (i32.const 0) (i32.const 8)))
                (local.set $survivor (call $store (local.get $r) (i64.const 2) (local.get $r) (i64.const 7) (i32.const 0) (i32.const 8)))
                (local.set $old_end (call $end (local.get $r) (local.get $r) (i64.const 1)))
                ;; Inner commit, outer rollback. Both original handles must still work.
                (if (i32.ne (call $call (local.get $r) (i32.const {rollback}) (i32.const 0) (i32.const 0)) (i32.const -10001)) (then unreachable))
                (if (i64.ne (call $read (local.get $old)) (i64.const 42)) (then unreachable))
                (if (i64.ne (call $read (local.get $survivor)) (i64.const 42)) (then unreachable))
                (if (i32.ne (call $prev (local.get $old_end) (i32.const 8)) (local.get $old)) (then unreachable))
                ;; Both commit. The retired end is empty and a fresh lookup sees the replacement.
                (if (call $call (local.get $r) (i32.const {commit}) (i32.const 0) (i32.const 0)) (then unreachable))
                (if (i32.ne (call $prev (local.get $old_end) (i32.const 8)) (i32.const -1)) (then unreachable))
                (if (i64.ne (call $read (call $find (local.get $r) (local.get $r) (i64.const 1) (i64.const 7))) (i64.const 99)) (then unreachable))
                (if (i64.ne (call $read (local.get $survivor)) (i64.const 99)) (then unreachable))
                (call $print (i32.const 32) (i32.const 17))
                ;; The old handle must trap, even after looking the same key up again.
                (drop (call $read (local.get $old)))))"#,
            commit = TEST_NESTED_CALL_MAGIC,
            rollback = TEST_NESTED_CALL_MAGIC | TEST_FLAG_EXPECT_ROLLBACK,
        );

        for tier in ITERATOR_TIERS {
            let (outcome, outputs, calls) = run_iterator_case(tier, alice, &wat);
            assert_eq!(
                outputs.console, "before stale read",
                "{tier:?}: {outcome:?}"
            );
            assert_eq!(calls.len(), 4, "{tier:?}: {outcome:?}");
            assert!(
                matches!(&outcome, ExecutionOutcome::Trapped(TrapKind::HostAbort { message })
                    if message.contains("dereference of deleted object")),
                "{tier:?}: {outcome:?}"
            );
        }
    });
}

#[test]
fn stage1_rollback_restores_secondary_row_and_end_after_table_recreation() {
    run_on_exec_thread("nested-secondary-rollback", || {
        let alice = well_known_name("alice");
        for family in ["idx64", "idx128", "idx256", "idx_double", "idx_long_double"] {
            // The zeroed key at 64 is valid in every family. idx256 additionally
            // takes its length in 128-bit words. Keep the primary output at 32.
            let (length_param, length_arg) = if family == "idx256" {
                ("i32", "(i32.const 2)")
            } else {
                ("", "")
            };
            let wat = format!(
                r#"(module
                  (import "env" "db_{family}_store" (func $store (param i64 i64 i64 i64 i32 {length_param}) (result i32)))
                  (import "env" "db_{family}_remove" (func $remove (param i32)))
                  (import "env" "db_{family}_end" (func $end (param i64 i64 i64) (result i32)))
                  (import "env" "db_{family}_previous" (func $prev (param i32 i32) (result i32)))
                  (import "env" "db_{family}_next" (func $next (param i32 i32) (result i32)))
                  (import "env" "get_code_hash" (func $call (param i64 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (func (export "apply") (param $r i64) (param i64) (param $depth i64)
                    (local $row i32) (local $old_end i32)
                    (if (i64.eq (local.get $depth) (i64.const 1)) (then
                      ;; Erase the only row, dropping the table, then replace it with PK 9.
                      (call $remove (call $prev (call $end (local.get $r) (local.get $r) (i64.const 1)) (i32.const 32)))
                      (if (i32.ne (call $end (local.get $r) (local.get $r) (i64.const 1)) (i32.const -1)) (then unreachable))
                      (drop (call $store (local.get $r) (i64.const 1) (local.get $r) (i64.const 9) (i32.const 64) {length_arg}))
                      (return)))
                    (local.set $row (call $store (local.get $r) (i64.const 1) (local.get $r) (i64.const 7) (i32.const 64) {length_arg}))
                    (local.set $old_end (call $end (local.get $r) (local.get $r) (i64.const 1)))
                    (if (i32.ne (call $call (local.get $r) (i32.const {rollback}) (i32.const 0) (i32.const 0)) (i32.const -10001)) (then unreachable))
                    ;; Step both ways using the caller's pre-call handles.
                    (if (i32.ne (call $next (local.get $row) (i32.const 32)) (local.get $old_end)) (then unreachable))
                    (if (i32.ne (call $prev (local.get $old_end) (i32.const 32)) (local.get $row)) (then unreachable))
                    (if (i64.ne (i64.load (i32.const 32)) (i64.const 7)) (then unreachable))))"#,
                rollback = TEST_NESTED_CALL_MAGIC | TEST_FLAG_EXPECT_ROLLBACK,
            );
            for tier in ITERATOR_TIERS {
                let (outcome, _, calls) = run_iterator_case(tier, alice, &wat);
                assert_eq!(outcome, ExecutionOutcome::Completed, "{family} on {tier}");
                assert_eq!(calls, [(1, alice, alice, false)], "{family} on {tier}");
            }
        }
    });
}

/// A callee that runs out of time fails its own transaction and nothing else (B3, F1).
///
/// The next transaction that runs the calling contract must complete, and every frame must
/// start with clean memory and globals.
#[test]
fn stage1_timeout_in_nested_frame_leaves_the_caller_usable() {
    run_on_exec_thread("stage1-nested-timeout", || {
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let spinning_wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64) (loop $spin (br $spin)))
            )
        "#;
        let returning_wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64))
            )
        "#;

        for tier in ITERATOR_TIERS {
            for callee_depth in [1, TEST_MAX_DEPTH] {
                // `alice` nests into itself until `bob` is at `callee_depth`. Every frame checks
                // that it starts with clean memory and globals, then makes them dirty.
                let alice_wat = format!(
                    r#"
                    (module
                      (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
                      (memory (export "memory") 1)
                      (global $entered (mut i32) (i32.const 0))
                      (func (export "apply") (param $r i64) (param $c i64) (param $depth i64)
                        (if (i32.or (global.get $entered) (i64.ne (i64.load (i32.const 0)) (i64.const 0)))
                          (then (unreachable))
                        )
                        (global.set $entered (i32.const 1))
                        (i64.store (i32.const 0) (i64.const -1))
                        (if (i32.ne
                              (call $nested_call
                                (select
                                  (i64.const {alice_raw})
                                  (i64.const {bob_raw})
                                  (i64.lt_u (local.get $depth) (i64.const {last_alice_depth})))
                                (i32.const {magic_ro}) (i32.const 0) (i32.const 0))
                              (i32.const 0))
                          (then (unreachable))
                        )
                      )
                    )
                    "#,
                    alice_raw = alice.as_u64() as i64,
                    bob_raw = bob.as_u64() as i64,
                    last_alice_depth = callee_depth - 1,
                    magic_ro = (TEST_NESTED_CALL_MAGIC | TEST_FLAG_READ_ONLY) as i32,
                );

                let (mut state, wasm_cfg) = setup_test_state();
                deploy_contract(&mut state, alice, false, &alice_wat);
                deploy_contract(&mut state, bob, false, spinning_wat);
                let mut wasm_cache = PreparedCache::new(tier, &wasm_cfg, None).expect("cache");
                let mut run = |state: &mut ChainState<MemBackend>, root: Name, deadline_us: u64| {
                    let (outcome, _, nested_calls) = run_root_with_nested_host_until(
                        state,
                        &mut wasm_cache,
                        &wasm_cfg,
                        root,
                        false,
                        &mut BTreeMap::new(),
                        false,
                        deadline_us,
                    );
                    (outcome, nested_calls)
                };
                let timed_out = ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded);

                // An ordinary timeout first. It also compiles `bob` outside the limit below.
                let (outcome, _) = run(&mut state, bob, 1_000);
                assert_eq!(outcome, timed_out, "ordinary timeout on tier {tier}");

                // The time must run out in `bob`. On a slow machine it can run out on the way
                // there. That says nothing about this test, so try again with more time.
                let mut deadline_us = 50_000;
                let outcome = loop {
                    let (outcome, calls) = run(&mut state, alice, deadline_us);
                    if calls.last() == Some(&(callee_depth, alice, bob, true)) {
                        break outcome;
                    }
                    deadline_us *= 2;
                    assert!(
                        deadline_us <= TEST_DEADLINE_US,
                        "bob was not reached at depth {callee_depth} on tier {tier}: {outcome:?}"
                    );
                };
                assert_eq!(
                    outcome, timed_out,
                    "timeout at depth {callee_depth} must fail the transaction on tier {tier}"
                );

                deploy_contract(&mut state, bob, false, returning_wat);
                let (outcome, calls) = run(&mut state, alice, TEST_DEADLINE_US);
                assert_eq!(
                    outcome,
                    ExecutionOutcome::Completed,
                    "caller must run normally after a timeout at depth {callee_depth} on tier {tier}"
                );
                assert_eq!(calls.len(), usize::from(callee_depth), "tier {tier}");
                assert_native_cranelift(tier, &wasm_cache);
            }
        }
    });
}

/// RAM of a row stored in a call and erased in an ordinary action, and the other way round (A7).
///
/// The row is billed the same either way, the erase brings usage back to zero, and the caller
/// pays nothing.
#[test]
fn stage1_ram_is_billed_the_same_in_calls_and_actions() {
    run_on_exec_thread("stage1-ram-call-action", || {
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let table = well_known_name("items").as_u64();

        // `bob` stores a 1,000-byte row if it is missing and erases it if it is there.
        let bob_wat = format!(
            r#"
            (module
              (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
              (import "env" "db_find_i64" (func $db_find (param i64 i64 i64 i64) (result i32)))
              (import "env" "db_remove_i64" (func $db_remove (param i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                (local $itr i32)
                (local.set $itr (call $db_find (local.get $r) (local.get $r) (i64.const {table}) (i64.const 1)))
                (if (i32.lt_s (local.get $itr) (i32.const 0))
                  (then
                    (drop (call $db_store (local.get $r) (i64.const {table}) (local.get $r) (i64.const 1) (i32.const 0) (i32.const 1000)))
                  )
                  (else (call $db_remove (local.get $itr)))
                )
              )
            )
            "#
        );
        let alice_wat = format!(
            r#"
            (module
              (import "env" "get_code_hash" (func $nested_call (param i64 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "apply") (param i64 i64 i64)
                (if (i32.ne (call $nested_call (i64.const {bob_raw}) (i32.const {magic}) (i32.const 0) (i32.const 0)) (i32.const 0))
                  (then (unreachable))
                )
              )
            )
            "#,
            bob_raw = bob.as_u64() as i64,
            magic = TEST_NESTED_CALL_MAGIC as i32,
        );

        for tier in ITERATOR_TIERS {
            // With `alice` as the root, `bob` runs in a call. With `bob` as the root, in an action.
            let [billed_in_call, billed_in_action] =
                [(alice, bob), (bob, alice)].map(|(store_root, erase_root)| {
                    let (mut state, wasm_cfg) = setup_test_state();
                    deploy_contract(&mut state, alice, false, &alice_wat);
                    deploy_contract(&mut state, bob, false, &bob_wat);
                    let mut wasm_cache = PreparedCache::new(tier, &wasm_cfg, None).expect("cache");
                    let mut run = |root: Name| {
                        let (outcome, _, _) = run_root_with_nested_host(
                            &mut state,
                            &mut wasm_cache,
                            &wasm_cfg,
                            root,
                            false,
                            &mut BTreeMap::new(),
                            false,
                        );
                        assert_eq!(outcome, ExecutionOutcome::Completed, "tier {tier}");
                        let row_exists = state
                            .kv_exists(bob.as_u64(), bob.as_u64(), table, 1)
                            .expect("look up bob's row");
                        let [alice_ram, bob_ram] = [alice, bob].map(|account| {
                            state
                                .get_resource_usage(account.as_u64())
                                .expect("get resource usage")
                                .expect("resource usage exists")
                                .ram_usage
                        });
                        assert_eq!(alice_ram, 0, "the caller pays nothing on tier {tier}");
                        (row_exists, bob_ram)
                    };

                    let (stored, billed) = run(store_root);
                    assert!(stored, "row must be stored on tier {tier}");
                    assert_eq!(
                        run(erase_root),
                        (false, 0),
                        "erasing must return the RAM usage to its start on tier {tier}"
                    );
                    assert_native_cranelift(tier, &wasm_cache);
                    billed
                });
            assert!(billed_in_call > 1_000, "tier {tier}: {billed_in_call}");
            assert_eq!(billed_in_call, billed_in_action, "tier {tier}");
        }
    });
}
