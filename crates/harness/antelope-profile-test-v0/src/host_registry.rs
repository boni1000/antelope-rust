//! Dev-only `test_v0` host-function registry and execution profile wiring for Step 3 PR 3.
//!
//! Registers non-Spring `test_v0` host functions (`test_v0_add`, `test_v0_mem_sum`, and
//! protocol-feature-gated `test_v0_gated_xor`) into a [`HostDispatchTable`] and
//! [`RegistryExecutionProfile`] without ever polluting Spring's built-in registry.

use std::sync::Arc;

use antelope_host::{
    CustomHostCallContext, GuardPageSemantics, HostDispatchTable, HostDispatchTableBuilder,
    HostError,
};
use antelope_primitives::Checksum256;
use antelope_wasm_frontend::{
    HostActivation, HostRegistryError, ModuleHostFunctionSpec, ProfileId, RegistryExecutionProfile,
    WasmValType,
};

/// `test_v0` genesis host function: `env.test_v0_add(a: i64, b: i64) -> i64`.
pub const TEST_V0_ADD_NAME: &str = "test_v0_add";

/// `test_v0` genesis host function: `env.test_v0_mem_sum(ptr: i32, len: i32) -> i32`.
///
/// Validates `[ptr, ptr + len)` with Antelope guard-page semantics and returns the wrapping
/// `u32` byte sum.
pub const TEST_V0_MEM_SUM_NAME: &str = "test_v0_mem_sum";

/// `test_v0` protocol-feature-gated host function: `env.test_v0_gated_xor(a: i64, b: i64) -> i64`.
///
/// Registered in the `test_v0` registry, yet unlinkable at both `setcode` and `apply` (and
/// rejected at runtime) unless [`TEST_V0_GATED_FEATURE_DIGEST`] is activated.
pub const TEST_V0_GATED_XOR_NAME: &str = "test_v0_gated_xor";

/// Deterministic protocol-feature digest gating [`TEST_V0_GATED_XOR_NAME`] in `test_v0`.
pub const TEST_V0_GATED_FEATURE_DIGEST: Checksum256 = Checksum256([0x7E; 32]);

/// Returns the declarative specifications for all `test_v0` profile-module host functions.
pub fn test_v0_module_host_specs() -> Vec<ModuleHostFunctionSpec> {
    vec![
        ModuleHostFunctionSpec::new(
            TEST_V0_ADD_NAME,
            vec![WasmValType::I64, WasmValType::I64],
            vec![WasmValType::I64],
            HostActivation::ProfileGenesis,
        ),
        ModuleHostFunctionSpec::new(
            TEST_V0_MEM_SUM_NAME,
            vec![WasmValType::I32, WasmValType::I32],
            vec![WasmValType::I32],
            HostActivation::ProfileGenesis,
        ),
        ModuleHostFunctionSpec::new(
            TEST_V0_GATED_XOR_NAME,
            vec![WasmValType::I64, WasmValType::I64],
            vec![WasmValType::I64],
            HostActivation::ProtocolFeature(TEST_V0_GATED_FEATURE_DIGEST),
        ),
    ]
}

fn handle_test_v0_add(ctx: &mut CustomHostCallContext<'_>) -> Result<Option<u64>, HostError> {
    if ctx.args.len() != 2 {
        return Err(HostError::Execution {
            reason: format!(
                "{TEST_V0_ADD_NAME} requires 2 arguments, got {}",
                ctx.args.len()
            ),
        });
    }
    Ok(Some(ctx.args[0].wrapping_add(ctx.args[1])))
}

fn handle_test_v0_mem_sum(ctx: &mut CustomHostCallContext<'_>) -> Result<Option<u64>, HostError> {
    if ctx.args.len() != 2 {
        return Err(HostError::Execution {
            reason: format!(
                "{TEST_V0_MEM_SUM_NAME} requires 2 arguments, got {}",
                ctx.args.len()
            ),
        });
    }
    let range =
        GuardPageSemantics::validate_span(ctx.view, ctx.args[0] as u32, ctx.args[1] as u32, 1)?;
    let sum = ctx.mem[range]
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
    Ok(Some(u64::from(sum)))
}

fn handle_test_v0_gated_xor(ctx: &mut CustomHostCallContext<'_>) -> Result<Option<u64>, HostError> {
    if ctx.args.len() != 2 {
        return Err(HostError::Execution {
            reason: format!(
                "{TEST_V0_GATED_XOR_NAME} requires 2 arguments, got {}",
                ctx.args.len()
            ),
        });
    }
    Ok(Some(ctx.args[0] ^ ctx.args[1]))
}

/// Builds the validated [`HostDispatchTable`] for `test_v0`, preserving all 200 core
/// intrinsics untouched and assigning deterministic sorted numeric IDs to built-in
/// extensions and `test_v0` module host functions.
pub fn build_test_v0_dispatch_table() -> Result<Arc<HostDispatchTable>, HostRegistryError> {
    let specs = test_v0_module_host_specs();
    let table = HostDispatchTableBuilder::new()
        .register(specs[0].clone(), handle_test_v0_add)
        .register(specs[1].clone(), handle_test_v0_mem_sum)
        .register(specs[2].clone(), handle_test_v0_gated_xor)
        .build()?;
    Ok(Arc::new(table))
}

/// Builds a [`RegistryExecutionProfile`] backed by `table`'s [`antelope_wasm_frontend::HostFunctionRegistry`].
pub fn build_test_v0_execution_profile(table: &HostDispatchTable) -> Arc<RegistryExecutionProfile> {
    Arc::new(RegistryExecutionProfile::new(
        ProfileId::LEGACY,
        table.registry_arc(),
    ))
}

/// Convenience constructor returning the paired `test_v0` [`RegistryExecutionProfile`] and
/// [`HostDispatchTable`].
pub fn build_test_v0_execution_host()
-> Result<(Arc<RegistryExecutionProfile>, Arc<HostDispatchTable>), HostRegistryError> {
    let table = build_test_v0_dispatch_table()?;
    let profile = build_test_v0_execution_profile(&table);
    Ok((profile, table))
}
