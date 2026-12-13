//! End-to-end tests for the heap-backed Rust contract SDK and the sandbox features a contract
//! that holds funds needs:
//! - typed rows, the `Pack`/`Unpack` codec, assets and symbols
//! - tables with 64-bit and 128-bit secondary indexes, and a singleton
//! - transfer notifications, inline actions through `eosio.code`, action return values
//! - several actions in one transaction, block advance, and table queries by index and bounds

use antelope_playground::compiler::{compile_contract, probe_capabilities};
use antelope_playground::sandbox::{
    ActionRequest, ExecutionReport, ExecutionStatus, PlaygroundSandbox, SandboxConfig, TableQuery,
};
use antelope_playground::types::{CompileRequest, CompiledContract, CompilerFrontend};
use serde_json::{Value, json};

const TOKEN_SOURCE: &str = include_str!("../sdk/examples/token.rs");
const LOCKBOX_SOURCE: &str = include_str!("../sdk/examples/lockbox.rs");

fn rust_ready() -> bool {
    let ready = probe_capabilities().rust_frontend_ready;
    if !ready {
        eprintln!("skipping: rustc with wasm32-unknown-unknown is not available");
    }
    ready
}

fn compile(name: &str, source: &str) -> CompiledContract {
    let compiled = compile_contract(&CompileRequest {
        name: name.to_owned(),
        frontend: CompilerFrontend::Rust,
        source: source.to_owned(),
        abi_json: None,
    })
    .unwrap_or_else(|e| panic!("{name} must compile: {e:?}"));
    assert!(
        compiled.mvp_valid,
        "{name} must pass WebAssembly MVP validation: {:?}",
        compiled.diagnostics
    );
    compiled
}

fn deploy(sb: &mut PlaygroundSandbox, account: &str, contract: &CompiledContract) {
    let result = sb
        .deploy_contract(
            account,
            &contract.wasm_bytes,
            contract.abi_json.as_deref(),
            &contract.abi_binary,
        )
        .expect("deploy");
    assert!(
        result.success,
        "deploy to {account} failed: {:?}",
        result.diagnostics
    );
}

fn assert_executed(report: &ExecutionReport, what: &str) {
    assert_eq!(
        report.status,
        ExecutionStatus::Executed,
        "{what} should execute, got error {:?}",
        report.error
    );
}

fn assert_rejected(report: &ExecutionReport, needle: &str) {
    assert_ne!(
        report.status,
        ExecutionStatus::Executed,
        "expected a rejection containing {needle:?}"
    );
    let error = report.error.clone().unwrap_or_default();
    assert!(
        error.contains(needle),
        "expected error containing {needle:?}, got {error:?}"
    );
}

/// Reads a 64-bit ABI integer, which JSON carries as a number or as a decimal string.
fn as_u64(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or_else(|| panic!("not a 64-bit integer: {value}"))
}

fn transfer(from: &str, to: &str, quantity: &str) -> ActionRequest {
    ActionRequest::json(
        "token",
        "transfer",
        from,
        json!({ "from": from, "to": to, "quantity": quantity, "memo": "" }),
    )
}

fn balance(sb: &PlaygroundSandbox, owner: &str) -> String {
    let rows = sb
        .query_table("token", owner, "accounts", 10)
        .expect("accounts")
        .rows;
    rows.first()
        .and_then(|r| r.json.as_ref())
        .and_then(|j| j.get("balance"))
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_owned()
}

/// Boots a sandbox with the token deployed on `token`, the lockbox on `lockbox`, and 100 TOK each
/// for alice and bob.
fn boot() -> PlaygroundSandbox {
    let mut sb = PlaygroundSandbox::new(SandboxConfig::default()).expect("boot sandbox");
    sb.create_account("token", -1).expect("create token");
    sb.create_account("lockbox", -1).expect("create lockbox");
    deploy(&mut sb, "token", &compile("token", TOKEN_SOURCE));
    deploy(&mut sb, "lockbox", &compile("lockbox", LOCKBOX_SOURCE));

    // create + issue in one transaction
    let report = sb
        .execute_transaction(&[
            ActionRequest::json(
                "token",
                "create",
                "token",
                json!({ "issuer": "dev", "maximum_supply": "1000000.0000 TOK" }),
            ),
            ActionRequest::json(
                "token",
                "issue",
                "dev",
                json!({ "to": "dev", "quantity": "1000.0000 TOK", "memo": "genesis" }),
            ),
        ])
        .expect("create + issue");
    assert_executed(&report, "create + issue");
    for holder in ["alice", "bob"] {
        let report = sb
            .execute_action(transfer("dev", holder, "100.0000 TOK"))
            .expect("fund");
        assert_executed(&report, "fund holder");
    }
    sb
}

#[test]
fn token_example_matches_the_standard_token_behaviour() {
    if !rust_ready() {
        return;
    }
    let mut sb = boot();

    assert_eq!(balance(&sb, "dev"), "800.0000 TOK");
    assert_eq!(balance(&sb, "alice"), "100.0000 TOK");

    // The supply row is scoped by symbol code.
    let stat = sb.query_table("token", "TOK", "stat", 10).expect("stat");
    assert_eq!(stat.rows.len(), 1);
    let row = stat.rows[0].json.as_ref().expect("decoded stat row");
    assert_eq!(row["supply"], "1000.0000 TOK");
    assert_eq!(row["max_supply"], "1000000.0000 TOK");
    assert_eq!(row["issuer"], "dev");

    // Rejections carry the contract's own messages.
    let overdrawn = sb
        .execute_action(transfer("alice", "bob", "100.0001 TOK"))
        .expect("run");
    assert_rejected(&overdrawn, "overdrawn balance");
    let wrong_precision = sb
        .execute_action(transfer("alice", "bob", "1.00 TOK"))
        .expect("run");
    assert_rejected(&wrong_precision, "symbol precision mismatch");
    let to_self = sb
        .execute_action(transfer("alice", "alice", "1.0000 TOK"))
        .expect("run");
    assert_rejected(&to_self, "cannot transfer to self");
    let forged = sb
        .execute_action(ActionRequest::json(
            "token",
            "transfer",
            "bob",
            json!({ "from": "alice", "to": "bob", "quantity": "1.0000 TOK", "memo": "" }),
        ))
        .expect("run");
    assert_ne!(
        forged.status,
        ExecutionStatus::Executed,
        "bob cannot move alice's tokens"
    );

    // Both sides of a transfer are notified.
    let ok = sb
        .execute_action(transfer("alice", "bob", "25.5000 TOK"))
        .expect("run");
    assert_executed(&ok, "transfer");
    let root = &ok.action_traces[0];
    let notified: Vec<&str> = root
        .inline_traces
        .iter()
        .map(|t| t.receiver.as_str())
        .collect();
    assert_eq!(notified, ["alice", "bob"]);
    assert_eq!(balance(&sb, "alice"), "74.5000 TOK");
    assert_eq!(balance(&sb, "bob"), "125.5000 TOK");

    // A transaction is all or nothing: the second action fails, so the first is undone too.
    let atomic = sb
        .execute_transaction(&[
            transfer("alice", "bob", "10.0000 TOK"),
            transfer("alice", "bob", "1000.0000 TOK"),
        ])
        .expect("run");
    assert_rejected(&atomic, "overdrawn balance");
    assert_eq!(balance(&sb, "alice"), "74.5000 TOK");

    // open / close manage an empty balance row.
    let open = sb
        .execute_action(ActionRequest::json(
            "token",
            "open",
            "charlie",
            json!({ "owner": "charlie", "symbol": "4,TOK", "ram_payer": "charlie" }),
        ))
        .expect("run");
    assert_executed(&open, "open");
    assert_eq!(balance(&sb, "charlie"), "0.0000 TOK");
    let close = sb
        .execute_action(ActionRequest::json(
            "token",
            "close",
            "charlie",
            json!({ "owner": "charlie", "symbol": "4,TOK" }),
        ))
        .expect("run");
    assert_executed(&close, "close");
    assert_eq!(balance(&sb, "charlie"), "none");

    // retire shrinks the supply.
    let retire = sb
        .execute_action(ActionRequest::json(
            "token",
            "retire",
            "dev",
            json!({ "quantity": "300.0000 TOK", "memo": "" }),
        ))
        .expect("run");
    assert_executed(&retire, "retire");
    let stat = sb.query_table("token", "TOK", "stat", 10).expect("stat");
    assert_eq!(
        stat.rows[0].json.as_ref().expect("row")["supply"],
        "700.0000 TOK"
    );
}

#[test]
fn lockbox_example_exercises_indexes_notifications_inline_actions_and_time() {
    if !rust_ready() {
        return;
    }
    let mut sb = boot();

    // Three deposits: two from alice, one from bob. Each arrives as a transfer notification.
    for (from, quantity) in [
        ("alice", "10.0000 TOK"),
        ("bob", "7.0000 TOK"),
        ("alice", "5.0000 TOK"),
    ] {
        let report = sb
            .execute_action(transfer(from, "lockbox", quantity))
            .expect("deposit");
        assert_executed(&report, "deposit");
    }
    assert_eq!(balance(&sb, "lockbox"), "22.0000 TOK");

    let all = sb
        .query_table("lockbox", "lockbox", "deposits", 10)
        .expect("deposits");
    assert_eq!(all.rows.len(), 3);
    let first = all.rows[0].json.as_ref().expect("decoded deposit");
    assert_eq!(as_u64(&first["id"]), 1);
    assert_eq!(first["owner"], "alice");
    assert_eq!(first["contract"], "token");
    assert_eq!(first["quantity"], "10.0000 TOK");

    // The singleton tracks the next id.
    let config = sb
        .query_table("lockbox", "lockbox", "config", 10)
        .expect("config");
    assert_eq!(
        as_u64(&config.rows[0].json.as_ref().expect("config row")["next_id"]),
        4
    );

    // Secondary index 1 (position 2, 128-bit): (owner, id). Bounds select alice's deposits.
    let alice_raw = u128::from(
        "alice"
            .parse::<antelope_primitives::Name>()
            .expect("name")
            .as_u64(),
    ) << 64;
    let lower = alice_raw.to_string();
    let upper = (alice_raw | u128::from(u64::MAX)).to_string();
    let by_owner = sb
        .query_table_rows(
            &TableQuery::primary("lockbox", "lockbox", "deposits")
                .index(2, "i128")
                .bounds(Some(&lower), Some(&upper)),
        )
        .expect("query by owner");
    let ids: Vec<u64> = by_owner.rows.iter().map(|r| r.primary_key).collect();
    assert_eq!(ids, [1, 3]);

    // Secondary index 2 (position 3, 64-bit): unlock time, newest first.
    let by_unlock = sb
        .query_table_rows(
            &TableQuery::primary("lockbox", "lockbox", "deposits")
                .index(3, "i64")
                .reversed(),
        )
        .expect("query by unlock time");
    let ids: Vec<u64> = by_unlock.rows.iter().map(|r| r.primary_key).collect();
    assert_eq!(ids, [3, 2, 1]);

    // A simulated action walks the index inside the contract and returns a value.
    let count = sb
        .simulate_action(ActionRequest::json(
            "lockbox",
            "count",
            "alice",
            json!({ "owner": "alice" }),
        ))
        .expect("count");
    assert_executed(&count, "count");
    assert_eq!(count.action_traces[0].return_value_json, Some(json!(2)));

    // Still locked.
    let withdraw = |id: u64| {
        ActionRequest::json(
            "lockbox",
            "withdraw",
            "alice",
            json!({ "owner": "alice", "id": id }),
        )
    };
    let early = sb.execute_action(withdraw(1)).expect("run");
    assert_rejected(&early, "deposit is still locked");

    // Move time past the 60 second lock.
    let before = sb.status().expect("status").head_block_time_us;
    let after = sb.advance_blocks(130).expect("advance").head_block_time_us;
    assert_eq!(after - before, 130 * 500_000);

    // Without the code permission the contract may not send the payout.
    let no_permission = sb.execute_action(withdraw(1)).expect("run");
    assert_ne!(no_permission.status, ExecutionStatus::Executed);
    assert_eq!(balance(&sb, "alice"), "85.0000 TOK");

    sb.grant_code_permission("lockbox")
        .expect("grant code permission");

    // Someone else cannot take alice's deposit.
    let theft = sb
        .execute_action(ActionRequest::json(
            "lockbox",
            "withdraw",
            "bob",
            json!({ "owner": "bob", "id": 1 }),
        ))
        .expect("run");
    assert_rejected(&theft, "deposit belongs to another account");

    let paid = sb.execute_action(withdraw(1)).expect("run");
    assert_executed(&paid, "withdraw");
    assert_eq!(
        paid.action_traces[0].return_value_json,
        Some(json!("10.0000 TOK"))
    );
    let inline = &paid.action_traces[0].inline_traces[0];
    assert_eq!(
        (inline.account.as_str(), inline.action.as_str()),
        ("token", "transfer")
    );
    assert_eq!(
        inline.decoded_json.as_ref().expect("decoded transfer")["memo"],
        "deposit 1 unlocked"
    );
    assert_eq!(balance(&sb, "alice"), "95.0000 TOK");

    // The payout notifies the lockbox as sender; that must not create a deposit.
    let left = sb
        .query_table("lockbox", "lockbox", "deposits", 10)
        .expect("deposits");
    assert_eq!(
        left.rows.iter().map(|r| r.primary_key).collect::<Vec<_>>(),
        [2, 3]
    );

    // Anyone can sweep: it erases rows while walking the unlock-time index.
    let sweep = sb
        .execute_action(ActionRequest::json(
            "lockbox",
            "sweep",
            "charlie",
            json!({ "limit": 10 }),
        ))
        .expect("run");
    assert_executed(&sweep, "sweep");
    assert_eq!(sweep.action_traces[0].return_value_json, Some(json!(2)));
    assert_eq!(balance(&sb, "alice"), "100.0000 TOK");
    assert_eq!(balance(&sb, "bob"), "100.0000 TOK");
    assert_eq!(balance(&sb, "lockbox"), "0.0000 TOK");
    assert!(
        sb.query_table("lockbox", "lockbox", "deposits", 10)
            .expect("deposits")
            .rows
            .is_empty()
    );

    // Pausing is admin only and stops new deposits.
    let not_admin = sb
        .execute_action(ActionRequest::json(
            "lockbox",
            "setconfig",
            "alice",
            json!({ "paused": true, "lock_seconds": 0 }),
        ))
        .expect("run");
    assert_ne!(not_admin.status, ExecutionStatus::Executed);
    let pause = sb
        .execute_action(ActionRequest::json(
            "lockbox",
            "setconfig",
            "lockbox",
            json!({ "paused": true, "lock_seconds": 0 }),
        ))
        .expect("run");
    assert_executed(&pause, "setconfig");
    let refused = sb
        .execute_action(transfer("alice", "lockbox", "1.0000 TOK"))
        .expect("run");
    assert_rejected(&refused, "deposits are paused");
    assert_eq!(balance(&sb, "alice"), "100.0000 TOK");
}

#[test]
fn contracts_that_never_allocate_get_no_heap_code() {
    if !rust_ready() {
        return;
    }
    let compiled = compile(
        "noalloc",
        r#"use antelope_sdk::*;
#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, _action: u64) {
    if code == receiver {
        require_auth(receiver);
        print_u64(current_time());
    }
}
"#,
    );
    assert!(
        !compiled.uses_memory_grow,
        "an allocation-free contract must not grow memory"
    );
    assert!(
        compiled.wasm_bytes.len() < 1_024,
        "an allocation-free contract should stay tiny, got {} bytes",
        compiled.wasm_bytes.len()
    );
}

/// Calls one MCP tool and returns its decoded JSON result, failing the test on a tool error.
async fn mcp_call(
    mcp: &antelope_playground::mcp::McpServer,
    name: &str,
    arguments: Value,
) -> Value {
    let response = mcp
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .await
        .expect("tool call must produce a response");
    let result = response
        .get("result")
        .unwrap_or_else(|| panic!("{name}: {response}"));
    assert_eq!(result["isError"], false, "{name} failed: {result}");
    let text = result["content"][0]["text"].as_str().expect("tool text");
    serde_json::from_str(text).expect("tool result is JSON")
}

#[tokio::test]
async fn mcp_tools_cover_the_whole_flow_of_a_contract_that_holds_funds() {
    if !rust_ready() {
        return;
    }
    let hub = antelope_playground::server::PlaygroundHub::new(SandboxConfig::default())
        .expect("boot hub");
    let mcp = antelope_playground::mcp::McpServer::new(hub);

    for (account, source) in [("token", TOKEN_SOURCE), ("lockbox", LOCKBOX_SOURCE)] {
        let deployed = mcp_call(
            &mcp,
            "contract_deploy",
            json!({ "account": account, "frontend": "rust", "source": source, "auto_create_account": true }),
        )
        .await;
        assert_eq!(deployed["success"], true, "deploy to {account} failed");
    }

    // The SDK reference served to agents includes the heap-backed half.
    let sdk = mcp
        .handle_value(json!({
            "jsonrpc": "2.0", "id": 2, "method": "resources/read",
            "params": { "uri": "playground://sdk/rust" }
        }))
        .await
        .expect("resource response");
    let sdk_text = sdk["result"]["contents"][0]["text"]
        .as_str()
        .expect("sdk text");
    for needle in [
        "pub struct Table<R: Row>",
        "pub struct Asset",
        "pub struct ContractHeap",
    ] {
        assert!(
            sdk_text.contains(needle),
            "SDK reference is missing `{needle}`"
        );
    }

    let issued = mcp_call(
        &mcp,
        "tx_transact",
        json!({ "actions": [
            { "account": "token", "action": "create", "actor": "token",
              "args_json": { "issuer": "alice", "maximum_supply": "1000.0000 TOK" } },
            { "account": "token", "action": "issue", "actor": "alice",
              "args_json": { "to": "alice", "quantity": "50.0000 TOK", "memo": "" } }
        ] }),
    )
    .await;
    assert_eq!(issued["status"], "executed", "{issued}");

    // A dry run reports the outcome and leaves state alone.
    let dry = mcp_call(
        &mcp,
        "tx_transact",
        json!({ "simulate": true, "actions": [
            { "account": "token", "action": "transfer", "actor": "alice",
              "args_json": { "from": "alice", "to": "bob", "quantity": "50.0000 TOK", "memo": "" } }
        ] }),
    )
    .await;
    assert_eq!(dry["status"], "executed");
    assert_eq!(dry["simulated"], true);

    let deposit = mcp_call(
        &mcp,
        "tx_execute",
        json!({ "account": "token", "action": "transfer", "actor": "alice",
                "args_json": { "from": "alice", "to": "lockbox", "quantity": "20.0000 TOK", "memo": "" } }),
    )
    .await;
    assert_eq!(deposit["status"], "executed", "{deposit}");

    let alice_raw = u128::from(
        "alice"
            .parse::<antelope_primitives::Name>()
            .expect("name")
            .as_u64(),
    ) << 64;
    let rows = mcp_call(
        &mcp,
        "table_query",
        json!({ "code": "lockbox", "table": "deposits", "index_position": 2, "key_type": "i128",
                "lower_bound": alice_raw.to_string(), "reverse": true }),
    )
    .await;
    assert_eq!(rows["rows"].as_array().map(Vec::len), Some(1));
    assert_eq!(rows["rows"][0]["json"]["quantity"], "20.0000 TOK");

    let advanced = mcp_call(&mcp, "chain_advance", json!({ "blocks": 125 })).await;
    assert!(advanced["head_block_num"].as_u64().is_some_and(|n| n > 225));

    let granted = mcp_call(&mcp, "account_grant_code", json!({ "account": "lockbox" })).await;
    assert_eq!(granted["name"], "lockbox");

    let withdrawn = mcp_call(
        &mcp,
        "tx_execute",
        json!({ "account": "lockbox", "action": "withdraw", "actor": "alice",
                "args_json": { "owner": "alice", "id": 1 } }),
    )
    .await;
    assert_eq!(withdrawn["status"], "executed", "{withdrawn}");
    assert_eq!(
        withdrawn["action_traces"][0]["return_value_json"],
        "20.0000 TOK"
    );

    let balance = mcp_call(
        &mcp,
        "table_query",
        json!({ "code": "token", "scope": "alice", "table": "accounts" }),
    )
    .await;
    assert_eq!(balance["rows"][0]["json"]["balance"], "50.0000 TOK");
}
