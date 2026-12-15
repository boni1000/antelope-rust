//! Layer 5 stock CLI binary for `antelope-node`.
//!
//! Only core's built-in `"spring"` profile is registered (`&[]`); any custom or test profile
//! module must live in a separate binary or harness crate that invokes [`antelope_node::run`].

use antelope_node::{Cli, exec_stack};
use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    // PRR-075: every subcommand runs on an execution-sized thread and Tokio runtime. The
    // platform main thread (about 1 MiB on Windows) is too small for block application and
    // WASM execution, which `replay` and `shadow` perform from the async command body. The
    // chain's `wasm_config` is not known yet, so use the baseline (Spring defaults and
    // `max_call_depth = 1024`); `run` sizes its chain writer from the active config.
    let stack_bytes = exec_stack::baseline_execution_thread_stack_bytes();
    exec_stack::run_on_execution_thread("antelope-node-main", stack_bytes, move || {
        let cli = Cli::parse();
        exec_stack::execution_runtime(stack_bytes)?.block_on(antelope_node::run(cli, &[]))
    })
}
