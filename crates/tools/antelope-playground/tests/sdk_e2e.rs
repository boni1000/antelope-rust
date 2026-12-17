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

/// Sandbox settings for tests that are not about the per-transaction time limit.
///
/// The default limit is 150 ms of wall-clock time, and it is also the chain's
/// `max_transaction_cpu_usage`. A debug build on a busy CI runner can take longer than that to
/// deploy or run a contract, which then fails with a deadline error or is refused when the block
/// is validated (issue #164). These tests use the largest accepted limit instead.
fn patient_config() -> SandboxConfig {
    SandboxConfig {
        max_transaction_time_ms: 30_000,
        ..SandboxConfig::default()
    }
}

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
    let mut sb = PlaygroundSandbox::new(patient_config()).expect("boot sandbox");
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
    let hub = antelope_playground::server::PlaygroundHub::new(patient_config()).expect("boot hub");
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

// ---------------------------------------------------------------------------
// 256-bit integers, full-width multiply-divide, square root, long abort messages
// ---------------------------------------------------------------------------

const MATH_SOURCE: &str = r#"
//@abi action muldiv(values:uint128[], up:bool) -> uint128[]
//@abi action divrem(values:uint128[]) -> uint128[]
//@abi action mulwide(values:uint128[]) -> uint128[]
//@abi action shifts(hi:uint128, lo:uint128, bits:uint32) -> uint128[]
//@abi action sqrt(values:uint64[]) -> uint64[]
//@abi action isqrt(values:uint128[]) -> uint128[]
//@abi action echo(value:float64) -> float64
//@abi action decimal(hi:uint128, lo:uint128) -> string
//@abi action bebytes(hi:uint128, lo:uint128) -> checksum256
//@abi action longmsg(len:uint32)
//@abi action giveup()
use antelope_sdk::*;

fn word(v: U256, out: &mut Vec<u128>) {
    out.push(v.hi());
    out.push(v.lo());
}

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    let mut a = ActionArgs::read();
    let mut out: Vec<u128> = Vec::new();
    if action == name("muldiv") {
        let v: Vec<u128> = a.next_arg();
        let up: bool = a.next_arg();
        for c in v.chunks(3) {
            let r = if up { mul_div_ceil(c[0], c[1], c[2]) } else { mul_div(c[0], c[1], c[2]) };
            out.push(r.is_some() as u128);
            out.push(r.unwrap_or(0));
        }
        set_return(&out);
    } else if action == name("divrem") {
        let v: Vec<u128> = a.next_arg();
        for c in v.chunks(4) {
            match U256::new(c[0], c[1]).div_rem(U256::new(c[2], c[3])) {
                Some((q, r)) => {
                    word(q, &mut out);
                    word(r, &mut out);
                }
                None => out.extend_from_slice(&[u128::MAX; 4]),
            }
        }
        set_return(&out);
    } else if action == name("mulwide") {
        let v: Vec<u128> = a.next_arg();
        for c in v.chunks(4) {
            let (x, y) = (U256::new(c[0], c[1]), U256::new(c[2], c[3]));
            word(x.wrapping_mul(y), &mut out);
            out.push(x.checked_mul(y).is_some() as u128);
            word(x.wrapping_add(y), &mut out);
            out.push(x.checked_add(y).is_some() as u128);
            word(x.wrapping_sub(y), &mut out);
            out.push(x.checked_sub(y).is_some() as u128);
            word(U256::mul_u128(c[1], c[3]), &mut out);
        }
        set_return(&out);
    } else if action == name("shifts") {
        let x = U256::new(a.next_arg(), a.next_arg());
        let bits: u32 = a.next_arg();
        word(x.shl(bits), &mut out);
        word(x.shr(bits), &mut out);
        word(x.sar(bits), &mut out);
        out.push(x.leading_zeros() as u128);
        out.push(x.bits() as u128);
        set_return(&out);
    } else if action == name("sqrt") {
        let v: Vec<u64> = a.next_arg();
        let r: Vec<u64> = v.iter().map(|b| sqrt_f64(f64::from_bits(*b)).to_bits()).collect();
        set_return(&r);
    } else if action == name("isqrt") {
        let v: Vec<u128> = a.next_arg();
        let r: Vec<u128> = v.iter().map(|x| isqrt_u128(*x)).collect();
        set_return(&r);
    } else if action == name("echo") {
        let x: f64 = a.next_arg();
        set_return(&x);
    } else if action == name("decimal") {
        let x = U256::new(a.next_arg(), a.next_arg());
        set_return(&format!("{}", x));
    } else if action == name("bebytes") {
        let x = U256::new(a.next_arg(), a.next_arg());
        let bytes = x.to_be_bytes();
        check(U256::from_be_bytes(&bytes) == x, "bytes do not round trip");
        set_return(&bytes);
    } else if action == name("longmsg") {
        let len: u32 = a.next_arg();
        let mut msg = String::new();
        let mut i = 0u32;
        while i < len {
            msg.push((b'a' + (i % 26) as u8) as char);
            i += 1;
        }
        check(false, &msg);
    } else if action == name("giveup") {
        abort();
    }
}
"#;

/// Small deterministic generator, so the cases are the same on every run.
struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A 128-bit value of a random width, biased towards the edges of that width.
    fn next_u128(&mut self) -> u128 {
        let raw = (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64());
        let width = (self.next_u64() % 129) as u32;
        let value = if width == 0 { 0 } else { raw >> (128 - width) };
        match self.next_u64() % 8 {
            0 if width > 0 => u128::MAX >> (128 - width),
            1 if width > 0 => 1u128 << (width - 1),
            2 => value | 1,
            _ => value,
        }
    }
}

type Wide = (u128, u128); // (high, low)

fn wide_add(a: Wide, b: Wide) -> (Wide, bool) {
    let (lo, c) = a.1.overflowing_add(b.1);
    let (hi, o1) = a.0.overflowing_add(b.0);
    let (hi, o2) = hi.overflowing_add(u128::from(c));
    ((hi, lo), o1 || o2)
}

fn wide_sub(a: Wide, b: Wide) -> (Wide, bool) {
    let (lo, c) = a.1.overflowing_sub(b.1);
    let (hi, o1) = a.0.overflowing_sub(b.0);
    let (hi, o2) = hi.overflowing_sub(u128::from(c));
    ((hi, lo), o1 || o2)
}

fn wide_shl1(a: Wide) -> (Wide, bool) {
    (((a.0 << 1) | (a.1 >> 127), a.1 << 1), a.0 >> 127 != 0)
}

/// Shift-and-add product modulo 2^256, with a flag for a lost carry.
fn wide_mul(a: Wide, b: Wide) -> (Wide, bool) {
    let mut acc = (0u128, 0u128);
    let mut overflow = false;
    let mut shifted = a;
    let mut shifted_lost = false;
    for bit in 0..256u32 {
        let set = if bit < 128 {
            (b.1 >> bit) & 1
        } else {
            (b.0 >> (bit - 128)) & 1
        };
        if set == 1 {
            let (sum, carry) = wide_add(acc, shifted);
            acc = sum;
            overflow |= carry || shifted_lost;
        }
        let (next, lost) = wide_shl1(shifted);
        shifted = next;
        shifted_lost |= lost;
    }
    (acc, overflow)
}

/// Restoring division, one bit at a time.
fn wide_div_rem(a: Wide, d: Wide) -> (Wide, Wide) {
    let mut q = (0u128, 0u128);
    let mut r = (0u128, 0u128);
    for bit in (0..256u32).rev() {
        let (shifted, lost) = wide_shl1(r);
        r = shifted;
        let set = if bit < 128 {
            (a.1 >> bit) & 1
        } else {
            (a.0 >> (bit - 128)) & 1
        };
        r.1 |= set;
        if lost || r >= d {
            r = wide_sub(r, d).0;
            if bit < 128 {
                q.1 |= 1u128 << bit;
            } else {
                q.0 |= 1u128 << (bit - 128);
            }
        }
    }
    (q, r)
}

fn u128s(value: &Value) -> Vec<u128> {
    value
        .as_array()
        .expect("array of numbers")
        .iter()
        .map(|v| match v {
            Value::String(s) => s.parse::<u128>().expect("decimal string"),
            other => u128::from(other.as_u64().expect("number")),
        })
        .collect()
}

fn strs(values: &[u128]) -> Vec<String> {
    values.iter().map(u128::to_string).collect()
}

fn call_math(sb: &mut PlaygroundSandbox, action: &str, args: Value) -> Value {
    let report = sb
        .execute_action(ActionRequest::json("math", action, "dev", args))
        .expect("call");
    assert_executed(&report, action);
    report.action_traces[0]
        .return_value_json
        .clone()
        .expect("decoded return value")
}

#[test]
fn wide_integers_square_root_and_long_messages_match_a_reference() {
    if !rust_ready() {
        return;
    }
    let mut sb = PlaygroundSandbox::new(patient_config()).expect("boot sandbox");
    sb.create_account("math", -1).expect("create math");
    deploy(&mut sb, "math", &compile("math", MATH_SOURCE));
    let mut rng = TestRng(0x9E37_79B9_7F4A_7C15);

    // Division of 256 by 256 bits, including every divisor length the long division handles.
    let mut checked = 0usize;
    for round in 0..40 {
        let mut cases: Vec<[u128; 4]> = (0..15)
            .map(|_| {
                let mut c = [
                    rng.next_u128(),
                    rng.next_u128(),
                    rng.next_u128(),
                    rng.next_u128(),
                ];
                match rng.next_u64() % 4 {
                    0 => c[2] = 0,
                    1 => {
                        c[2] = 0;
                        c[3] &= u128::from(u64::MAX);
                    }
                    _ => {}
                }
                c
            })
            .collect();
        if round == 0 {
            cases[0] = [u128::MAX, u128::MAX, 0, 1];
            cases[1] = [u128::MAX, u128::MAX, u128::MAX, u128::MAX];
            cases[2] = [u128::MAX, u128::MAX, 0, 0];
            cases[3] = [1u128 << 127, 0, 1u128 << 63, u128::MAX];
            // The textbook case where the quotient digit estimate is one too large and the
            // divisor has to be added back.
            cases[4] = [
                0x7fff_ffff_ffff_ffff_8000_0000_0000_0000,
                0,
                0x8000_0000_0000_0000,
                1,
            ];
            cases[5] = [0, 7, 1, 0];
        }
        let flat: Vec<u128> = cases.iter().flatten().copied().collect();
        let got = u128s(&call_math(
            &mut sb,
            "divrem",
            json!({ "values": strs(&flat) }),
        ));
        for (i, c) in cases.iter().enumerate() {
            let want = if c[2] == 0 && c[3] == 0 {
                [u128::MAX; 4]
            } else {
                let (q, r) = wide_div_rem((c[0], c[1]), (c[2], c[3]));
                [q.0, q.1, r.0, r.1]
            };
            assert_eq!(&got[i * 4..i * 4 + 4], &want, "div_rem of {c:x?}");
            checked += 1;
        }
    }
    assert_eq!(checked, 600);

    // Multiplication, addition and subtraction, wrapping and checked.
    for _ in 0..48 {
        let cases: Vec<[u128; 4]> = (0..5)
            .map(|_| {
                let mut c = [
                    rng.next_u128(),
                    rng.next_u128(),
                    rng.next_u128(),
                    rng.next_u128(),
                ];
                if rng.next_u64().is_multiple_of(3) {
                    c[0] = 0;
                }
                if rng.next_u64().is_multiple_of(3) {
                    c[2] = 0;
                }
                c
            })
            .collect();
        let flat: Vec<u128> = cases.iter().flatten().copied().collect();
        let got = u128s(&call_math(
            &mut sb,
            "mulwide",
            json!({ "values": strs(&flat) }),
        ));
        for (i, c) in cases.iter().enumerate() {
            let (x, y) = ((c[0], c[1]), (c[2], c[3]));
            let (product, lost) = wide_mul(x, y);
            let (sum, carried) = wide_add(x, y);
            let (diff, borrowed) = wide_sub(x, y);
            let (full, _) = wide_mul((0, c[1]), (0, c[3]));
            let want = [
                product.0,
                product.1,
                u128::from(!lost),
                sum.0,
                sum.1,
                u128::from(!carried),
                diff.0,
                diff.1,
                u128::from(!borrowed),
                full.0,
                full.1,
            ];
            assert_eq!(&got[i * 11..i * 11 + 11], &want, "arithmetic on {c:x?}");
        }
    }

    // a * b / d with the product at full width, rounded down and up.
    for round in 0..40 {
        let up = round % 2 == 1;
        let mut cases: Vec<[u128; 3]> = (0..30)
            .map(|_| [rng.next_u128(), rng.next_u128(), rng.next_u128()])
            .collect();
        cases[0] = [u128::MAX, u128::MAX, u128::MAX];
        cases[1] = [u128::MAX, u128::MAX, u128::MAX - 1];
        cases[2] = [5, 7, 0];
        cases[3] = [1u128 << 64, 1u128 << 64, 1];
        cases[4] = [u128::MAX, 3, 3];
        let flat: Vec<u128> = cases.iter().flatten().copied().collect();
        let got = u128s(&call_math(
            &mut sb,
            "muldiv",
            json!({ "values": strs(&flat), "up": up }),
        ));
        for (i, c) in cases.iter().enumerate() {
            let want = if c[2] == 0 {
                None
            } else {
                let (product, _) = wide_mul((0, c[0]), (0, c[1]));
                let (q, r) = wide_div_rem(product, (0, c[2]));
                let (q, over) = if up && r != (0, 0) {
                    wide_add(q, (0, 1))
                } else {
                    (q, false)
                };
                (q.0 == 0 && !over).then_some(q.1)
            };
            let have = (got[i * 2] == 1).then_some(got[i * 2 + 1]);
            assert_eq!(have, want, "mul_div (up: {up}) of {c:x?}");
        }
    }

    // Shifts and bit counts.
    for bits in [0u32, 1, 63, 64, 65, 127, 128, 129, 191, 255, 256, 300] {
        for (hi, lo) in [
            (u128::MAX, u128::MAX),
            (1u128 << 127, 1),
            (0x0123_4567_89ab_cdef_0011_2233_4455_6677, u128::MAX / 3),
            (0, 1u128 << 100),
            (0, 0),
        ] {
            let got = u128s(&call_math(
                &mut sb,
                "shifts",
                json!({ "hi": hi.to_string(), "lo": lo.to_string(), "bits": bits }),
            ));
            let mut shl = (hi, lo);
            let mut shr = (hi, lo);
            let mut sar = (hi, lo);
            let negative = hi >> 127 != 0;
            for _ in 0..bits.min(256) {
                shl = wide_shl1(shl).0;
                shr = ((shr.0 >> 1), (shr.1 >> 1) | (shr.0 << 127));
                sar = (
                    (sar.0 >> 1) | (u128::from(negative) << 127),
                    (sar.1 >> 1) | (sar.0 << 127),
                );
            }
            let leading = if hi != 0 {
                hi.leading_zeros()
            } else {
                128 + lo.leading_zeros()
            };
            let want = [
                shl.0,
                shl.1,
                shr.0,
                shr.1,
                sar.0,
                sar.1,
                u128::from(leading),
                u128::from(256 - leading),
            ];
            assert_eq!(got, want, "shift of ({hi:x}, {lo:x}) by {bits}");
        }
    }

    // Decimal text and big-endian bytes.
    assert_eq!(
        call_math(
            &mut sb,
            "decimal",
            json!({ "hi": u128::MAX.to_string(), "lo": u128::MAX.to_string() })
        ),
        json!("115792089237316195423570985008687907853269984665640564039457584007913129639935")
    );
    assert_eq!(
        call_math(&mut sb, "decimal", json!({ "hi": "0", "lo": "0" })),
        json!("0")
    );
    assert_eq!(
        call_math(&mut sb, "decimal", json!({ "hi": "1", "lo": "0" })),
        json!("340282366920938463463374607431768211456")
    );
    assert_eq!(
        call_math(&mut sb, "bebytes", json!({ "hi": "1", "lo": "258" })),
        json!("0000000000000000000000000000000100000000000000000000000000000102")
    );

    // Square root: the host's own IEEE result is the reference.
    let mut specials: Vec<u64> = vec![
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.0f64.to_bits(),
        2.0f64.to_bits(),
        4.0f64.to_bits(),
        f64::MAX.to_bits(),
        f64::MIN_POSITIVE.to_bits(),
        1,                     // smallest subnormal
        0x000f_ffff_ffff_ffff, // largest subnormal
        f64::INFINITY.to_bits(),
        (1u64 << 53) as f64 as u64,
        ((1u128 << 127) as f64).to_bits(),
        (u128::MAX as f64).to_bits(),
    ];
    specials.extend((0..40u64).map(|i| ((i * i) as f64).to_bits()));
    let mut sqrt_cases = 0usize;
    for round in 0..30 {
        let values: Vec<u64> = if round == 0 {
            specials.clone()
        } else {
            (0..100)
                .map(|_| match rng.next_u64() % 4 {
                    // Any non-negative finite pattern.
                    0 => rng.next_u64() % 0x7ff0_0000_0000_0000,
                    // Products of two token amounts, the case contracts meet.
                    1 => (rng.next_u128() as f64).to_bits(),
                    // Perfect squares and their neighbours, where rounding is decided.
                    2 => {
                        let root = (rng.next_u64() >> (rng.next_u64() % 40)) as f64;
                        (root * root).to_bits() + rng.next_u64() % 3 - 1
                    }
                    _ => ((rng.next_u64() >> (rng.next_u64() % 64)) as f64).to_bits(),
                })
                .collect()
        };
        let got = call_math(&mut sb, "sqrt", json!({ "values": values }));
        let got: Vec<u64> = got.as_array().expect("array").iter().map(as_u64).collect();
        for (bits, have) in values.iter().zip(&got) {
            let want = f64::from_bits(*bits).sqrt().to_bits();
            assert_eq!(*have, want, "sqrt of bit pattern {bits:#x}");
            sqrt_cases += 1;
        }
    }
    assert!(sqrt_cases > 2_900);
    let got = call_math(
        &mut sb,
        "sqrt",
        json!({ "values": [(-1.0f64).to_bits(), f64::NEG_INFINITY.to_bits(), f64::NAN.to_bits()] }),
    );
    for v in got.as_array().expect("array") {
        assert!(f64::from_bits(as_u64(v)).is_nan(), "expected NaN, got {v}");
    }

    // Integer square root.
    let values: Vec<u128> = (0..60)
        .map(|i| match i {
            0 => 0,
            1 => 1,
            2 => u128::MAX,
            3 => (1u128 << 64) * (1u128 << 63),
            _ => rng.next_u128(),
        })
        .collect();
    let got = u128s(&call_math(
        &mut sb,
        "isqrt",
        json!({ "values": strs(&values) }),
    ));
    for (n, root) in values.iter().zip(&got) {
        assert!(root * root <= *n, "isqrt({n}) = {root} is too large");
        let next = root + 1;
        assert!(
            next.checked_mul(next).is_none_or(|sq| sq > *n),
            "isqrt({n}) = {root} is too small"
        );
    }

    // A 64-bit float survives the codec bit for bit.
    assert_eq!(
        call_math(&mut sb, "echo", json!({ "value": 0.1 })),
        json!(0.1)
    );

    // An abort message longer than 255 bytes arrives whole.
    let long: String = (0..600u32)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    let report = sb
        .execute_action(ActionRequest::json(
            "math",
            "longmsg",
            "dev",
            json!({ "len": 600 }),
        ))
        .expect("call");
    assert_rejected(&report, &long);

    // `abort()` ends the action with a trap, not an assertion message, the way a C++ contract's
    // uncaught library error does.
    let report = sb
        .execute_action(ActionRequest::json("math", "giveup", "dev", json!({})))
        .expect("call");
    assert_eq!(report.status, ExecutionStatus::Trapped, "{report:?}");
    let error = report.error.clone().unwrap_or_default();
    assert!(error.contains("abort() called"), "{error}");
}

// ---------------------------------------------------------------------------
// A contract that pays out of a balance held by another account
// ---------------------------------------------------------------------------

const PAYER_SOURCE: &str = r#"
//@abi action pay(to:name, quantity:asset)
use antelope_sdk::*;

struct Transfer {
    from: Name,
    to: Name,
    quantity: Asset,
    memo: String,
}
impl Pack for Transfer {
    fn pack(&self, out: &mut Vec<u8>) {
        self.from.pack(out);
        self.to.pack(out);
        self.quantity.pack(out);
        self.memo.pack(out);
    }
}

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver || action != name("pay") {
        return;
    }
    let mut a = ActionArgs::read();
    let to: Name = a.next_arg();
    let quantity: Asset = a.next_arg();
    let vault = Name::new("vault");
    Action::new(
        Name::new("token"),
        Name::new("transfer"),
        PermissionLevel::active(vault),
        &Transfer { from: vault, to, quantity, memo: String::from("payout") },
    )
    .send();
}
"#;

#[test]
fn a_contract_can_be_trusted_with_another_accounts_active_permission() {
    if !rust_ready() {
        return;
    }
    let mut sb = boot();
    sb.create_account("payer", -1).expect("create payer");
    sb.create_account("vault", -1).expect("create vault");
    deploy(&mut sb, "payer", &compile("payer", PAYER_SOURCE));
    let funded = sb
        .execute_action(transfer("dev", "vault", "50.0000 TOK"))
        .expect("fund vault");
    assert_executed(&funded, "fund vault");

    let pay = || {
        ActionRequest::json(
            "payer",
            "pay",
            "bob",
            json!({ "to": "bob", "quantity": "5.0000 TOK" }),
        )
    };

    // The contract's own code permission does not let it spend the vault's balance.
    sb.grant_code_permission("payer").expect("grant own code");
    let refused = sb.execute_action(pay()).expect("run");
    assert_ne!(refused.status, ExecutionStatus::Executed);
    assert_eq!(balance(&sb, "vault"), "50.0000 TOK");

    // An account that does not exist cannot be trusted.
    assert!(sb.grant_code_permission_to("vault", &["nobody"]).is_err());
    assert!(sb.grant_code_permission_to("vault", &[]).is_err());

    // Once the vault trusts the contract's code, the payout goes through. Naming the contract
    // twice, or out of order with another one, is accepted.
    sb.grant_code_permission_to("vault", &["token", "payer", "payer"])
        .expect("grant the vault's active permission to the payer contract");
    let paid = sb.execute_action(pay()).expect("run");
    assert_executed(&paid, "payout from the vault");
    assert_eq!(balance(&sb, "vault"), "45.0000 TOK");
    assert_eq!(balance(&sb, "bob"), "105.0000 TOK");

    // The vault can still sign for itself.
    let own = sb
        .execute_action(transfer("vault", "alice", "1.0000 TOK"))
        .expect("run");
    assert_executed(&own, "the vault's own transfer");
}
