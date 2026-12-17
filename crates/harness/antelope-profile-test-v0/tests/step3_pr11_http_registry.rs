//! Step 3 PR 11: immutable startup chain HTTP route registry and profile-scoped error mapping,
//! exercised through the dev-only `test_v0` profile module.
//!
//! Proves that:
//! - `test_v0`'s new routes, its declared `/v1/chain/get_info` override and its chain validation
//!   error rule all work while `test_v0` is selected, and are unreachable/inactive under
//!   `spring`, whose route table, `/v1/node/get_supported_apis` listing and responses stay
//!   byte-identical to stock Spring with `test_v0` compiled in;
//! - startup refuses (fail closed) any module registering, overriding or shadowing a reserved
//!   core/admin/producer/observability route or an undeclared core/module collision;
//! - module routes inherit every core middleware limit with zero opt-out, never leak internal
//!   details, and never appear on the monitor listener;
//! - the startup banner logs each declared override on one line naming profile and path.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use antelope_chain::{
    AccountQueryInfo, Asset, ChainError, ChainInfoSnapshot, CurrencyStats, ProducersQueryRequest,
    ProducersQueryResult, RawCodeAndAbi, TableRowsRawResult, TableRowsRequest, TransactionTrace,
};
use antelope_node::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, HttpApiServer, SpringErrorResponse,
    current_request_context,
};
use antelope_node::http_routes::{
    AssertionCodeMapping, ChainRouteRegistry, MAX_MODULE_ERROR_DETAIL_BYTES,
    MAX_MODULE_INTAKE_CALLS_PER_REQUEST, MAX_MODULE_READ_CALLS_PER_REQUEST,
    MODULE_RESPONSE_TOO_LARGE_MESSAGE, ModuleRoute, ModuleRouteKind, ModuleRouteRequest,
    ModuleRouteResponse, ProfileHttpRoutes, RouteMethods, RouteOwner, RouteRegistryError,
};
use antelope_node::monitor::{
    BlockLogBoundsFn, MonitorConfig, MonitorServer, TelemetryHub, TelemetryInit,
};
use antelope_node::{
    Cli, ProfileModule, ProfileModuleDescriptor, ProfileRegistry, ProfileStorageSchema,
    ProfileValidationError, ResolvedProfile, reject_unclaimed_extension_keys, run,
};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, FcEncode, FcWriter, Name, PROFILE_INTERFACE_VERSION,
    PackedTransaction, SignedBlock, TimingSpec, Transaction, TransactionHeader, WirePublicKey,
};
use antelope_profile_test_v0::http_routes::{
    TEST_V0_CHAIN_PING_ROUTE, TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE, TEST_V0_FROZEN_ACCOUNT_MESSAGE,
    TEST_V0_GET_INFO_PROFILE_FIELD, TEST_V0_NOT_FOUND_ASSERT_CODE, TEST_V0_OVERRIDDEN_CORE_ROUTE,
    TEST_V0_PROFILE_INFO_ROUTE, TEST_V0_SUBMIT_TX_ROUTE, TEST_V0_UNPROCESSABLE_ASSERT_CODE,
};
use antelope_profile_test_v0::{
    TEST_V0_MODULE, TEST_V0_MODULE_NAME, TEST_V0_MODULE_VERSION, TEST_V0_PROFILE_ID,
};
use clap::Parser;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PRODUCER_TOKEN: &str = "pr11-secret-bearer-token";

// =============================================================================
// Fixtures
// =============================================================================

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn write_spec_toml(dir: &Path, filename: &str, profile: &str) -> PathBuf {
    let base = fs::read_to_string(workspace_root().join("specs").join("vaulta.toml"))
        .expect("read vaulta.toml");
    let header = format!("[extensions]\nprofile = \"{profile}\"");
    let patched = base.replacen("[extensions]", &header, 1);
    let path = dir.join(filename);
    fs::write(&path, patched).expect("write spec");
    path
}

fn resolve(registry: &ProfileRegistry<'_>, profile: &str) -> ResolvedProfile {
    if profile == "spring" {
        return registry.builtin_spring();
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = write_spec_toml(tmp.path(), "spec.toml", profile);
    registry
        .load_and_resolve_spec(&path)
        .expect("resolve spec")
        .1
}

fn test_v0_registry() -> Arc<ChainRouteRegistry> {
    let profiles = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("profile registry");
    let active = resolve(&profiles, TEST_V0_PROFILE_ID);
    Arc::new(ChainRouteRegistry::build(&profiles, active).expect("test_v0 route registry"))
}

fn spring_registry_with_test_v0_compiled_in() -> Arc<ChainRouteRegistry> {
    let profiles = ProfileRegistry::new(&[&TEST_V0_MODULE]).expect("profile registry");
    let active = profiles.builtin_spring();
    Arc::new(ChainRouteRegistry::build(&profiles, active).expect("spring route registry"))
}

fn sample_info() -> ChainInfoSnapshot {
    ChainInfoSnapshot {
        chain_id: Checksum256::from_bytes([0x11; 32]),
        head_block_num: 4242,
        head_block_id: Checksum256::from_bytes([0x22; 32]),
        head_block_slot: BlockSlot::new(1000),
        head_block_time_us: 1_700_000_000_000_000,
        head_block_producer: Name::from_raw(1),
        last_irreversible_block_num: 4240,
        last_irreversible_block_id: Checksum256::from_bytes([0x33; 32]),
        last_irreversible_block_time_us: Some(1_699_999_999_000_000),
        fork_db_head_block_num: 4242,
        fork_db_head_block_id: Checksum256::from_bytes([0x22; 32]),
        earliest_available_block_num: 1,
        virtual_block_cpu_limit: 200_000,
        virtual_block_net_limit: 1_048_576,
        block_cpu_limit: 200_000,
        block_net_limit: 1_048_576,
        total_cpu_weight: 10,
        total_net_weight: 20,
    }
}

fn assert_code_host_abort(code: u64) -> String {
    format!(
        "WASM trap on acct <= acct::act: HostAbort {{ message: \"assertion failure with error code: {code}\" }}"
    )
}

fn spoof_assert_message_host_abort(code: u64) -> String {
    format!(
        "WASM trap on spoofacct <= spoofacct::act: HostAbort {{ message: \"assertion failure with message: assertion failure with error code: {code}\" }}"
    )
}

fn sample_packed_tx_json() -> String {
    let trx = Transaction {
        header: TransactionHeader {
            expiration: 1_700_000_060,
            ref_block_num: 1,
            ref_block_prefix: 2,
            max_net_usage_words: antelope_primitives::VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: antelope_primitives::VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions: Vec::new(),
        transaction_extensions: Vec::new(),
    };
    let mut writer = FcWriter::new();
    trx.fc_encode(&mut writer).expect("encode tx");
    let packed_trx_bytes = writer.into_bytes();
    let packed_hex = packed_trx_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    json!({
        "signatures": [],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": packed_hex,
    })
    .to_string()
}

fn sample_tx_trace() -> TransactionTrace {
    TransactionTrace {
        id: Checksum256::from_bytes([0xAB; 32]),
        block_num: 4242,
        block_time: BlockSlot::new(1000),
        receipt: None,
        net_usage: 0,
        scheduled: false,
        action_traces: Vec::new(),
    }
}

/// Minimal chain service: configurable `get_info`, assertion-code / `HostAbort` / core error
/// cases on `get_account` and `push_transaction`, call counters, and optional `RequestContext`
/// recording.
struct Pr11Service {
    get_info_delay: Option<Duration>,
    head_block_num: AtomicU32,
    advance_head_per_read: bool,
    info_calls: AtomicUsize,
    push_calls: AtomicUsize,
    compute_calls: AtomicUsize,
    push_error: Mutex<Option<ChainError>>,
    observed_deadlines: Mutex<Vec<Instant>>,
    observed_cancel_ptrs: Mutex<Vec<usize>>,
}

impl Pr11Service {
    fn new() -> Self {
        Self {
            get_info_delay: None,
            head_block_num: AtomicU32::new(4242),
            advance_head_per_read: false,
            info_calls: AtomicUsize::new(0),
            push_calls: AtomicUsize::new(0),
            compute_calls: AtomicUsize::new(0),
            push_error: Mutex::new(None),
            observed_deadlines: Mutex::new(Vec::new()),
            observed_cancel_ptrs: Mutex::new(Vec::new()),
        }
    }

    fn with_push_error(err: ChainError) -> Self {
        let svc = Self::new();
        *svc.push_error.lock().unwrap() = Some(err);
        svc
    }
}

fn unused<T>() -> Result<T, ApiError> {
    Err(ApiError::Internal("not used by this test".into()))
}

impl ChainApiService for Pr11Service {
    fn timing_spec(&self) -> TimingSpec {
        TimingSpec::ANTELOPE_500MS
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        self.info_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(delay) = self.get_info_delay {
            std::thread::sleep(delay);
        }
        let mut info = sample_info();
        let bn = if self.advance_head_per_read {
            self.head_block_num.fetch_add(1, Ordering::Relaxed)
        } else {
            self.head_block_num.load(Ordering::Relaxed)
        };
        info.head_block_num = bn;
        Ok(info)
    }

    fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        Err(ApiError::UnknownBlock("no blocks in this fixture".into()))
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        let reason = match account.to_string().as_str() {
            "frozenacct" => assert_code_host_abort(TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE),
            "notfoundacct" => assert_code_host_abort(TEST_V0_NOT_FOUND_ASSERT_CODE),
            "badinputacct" => assert_code_host_abort(TEST_V0_UNPROCESSABLE_ASSERT_CODE),
            "unmappedacct" => assert_code_host_abort(999_999),
            "spoofacct" => spoof_assert_message_host_abort(TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE),
            "authabort" => {
                "WASM trap on authabort <= authabort::act: HostAbort { message: \"missing authority of alice\" }".to_owned()
            }
            "plainabort" => {
                "WASM trap on plainabort <= plainabort::act: HostAbort { message: \"abort() called\" }".to_owned()
            }
            "deadabort" => {
                "WASM trap on deadabort <= deadabort::act: HostAbort { message: \"transaction execution deadline exceeded\" }".to_owned()
            }
            "coreauth" => "missing authority of alice".to_owned(),
            "coredup" => "duplicate transaction 1111".to_owned(),
            "coredead" => "deadline exceeded".to_owned(),
            "coreoverload" => {
                return Err(ApiError::Spring(
                    antelope_node::http_api::SpringRpcError::ServiceUnavailable(
                        "server overloaded".into(),
                    ),
                ));
            }
            other => return Err(ApiError::UnknownAccount(other.to_owned())),
        };
        Err(ApiError::from(ChainError::ValidationFailed {
            block_num: 7,
            reason,
        }))
    }

    fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
        unused()
    }

    fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
        unused()
    }

    fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
        unused()
    }

    fn get_table_rows_raw(&self, _req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        unused()
    }

    fn get_currency_balance(
        &self,
        _code: Name,
        _account: Name,
        _symbol_filter: Option<&str>,
    ) -> Result<Vec<Asset>, ApiError> {
        unused()
    }

    fn get_currency_stats(
        &self,
        _code: Name,
        _symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        unused()
    }

    fn get_producers_raw(
        &self,
        _req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        unused()
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        _available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        unused()
    }

    fn push_transaction(
        &self,
        _packed_trx: &PackedTransaction,
        _read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        self.push_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(ctx) = current_request_context() {
            self.observed_deadlines.lock().unwrap().push(ctx.deadline);
            self.observed_cancel_ptrs
                .lock()
                .unwrap()
                .push(Arc::as_ptr(&ctx.cancel) as usize);
        }
        if let Some(err) = self.push_error.lock().unwrap().clone() {
            return Err(ApiError::from(err));
        }
        Ok(sample_tx_trace())
    }

    fn compute_transaction(
        &self,
        _packed_trx: &PackedTransaction,
    ) -> Result<TransactionTrace, ApiError> {
        self.compute_calls.fetch_add(1, Ordering::Relaxed);
        Ok(sample_tx_trace())
    }
}

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

fn config_with(registry: Arc<ChainRouteRegistry>) -> HttpApiConfig {
    let mut cfg = HttpApiConfig::new(loopback());
    cfg.route_registry = registry;
    cfg
}

fn request(method: &str, path: &str, body: &str, extra_headers: &str) -> Vec<u8> {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Sends a raw HTTP/1.1 request and reads the response until EOF.
async fn raw_exchange(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let _ = stream.write_all(req).await;
    let _ = stream.flush().await;
    let mut resp = Vec::new();
    match tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut resp)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) if !resp.is_empty() && err.kind() == std::io::ErrorKind::ConnectionReset => {}
        Ok(Err(err)) => panic!("read error from {addr}: {err}"),
        Err(_) => panic!("timed out waiting for {addr}"),
    }
    String::from_utf8_lossy(&resp).into_owned()
}

fn split_response(raw: &str) -> (u16, &str, &str) {
    let (headers, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("missing header delimiter: {raw:?}"));
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed status line: {raw:?}"));
    (status, headers, body)
}

async fn call(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let raw = raw_exchange(addr, &request(method, path, body, "")).await;
    let (status, _, body) = split_response(&raw);
    let val = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("bad JSON ({e}): {body:?}"))
    };
    (status, val)
}

/// Asserts the canonical Spring error envelope with no internal detail leaks.
fn assert_canonical_error(body: &Value, status: u16, secrets: &[&str]) -> SpringErrorResponse {
    let raw = body.to_string();
    let err: SpringErrorResponse = serde_json::from_value(body.clone())
        .unwrap_or_else(|e| panic!("not a Spring error envelope ({e}): {raw}"));
    assert_eq!(err.code, status, "{raw}");
    let top: Vec<&String> = body.as_object().expect("object").keys().collect();
    assert_eq!(top, ["code", "error", "message"], "{raw}");
    assert!(!err.error.details.is_empty(), "{raw}");
    for detail in &err.error.details {
        assert_eq!(detail.file, "antelope_node", "{raw}");
        assert_eq!(detail.line_number, 0, "{raw}");
    }
    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "stack backtrace",
        "panicked at",
        "crates/",
        "crates\\\\",
        ".rs:",
        "c:\\\\users",
        "/home/",
        "/users/",
    ] {
        assert!(!lower.contains(forbidden), "leaked {forbidden:?}: {raw}");
    }
    for secret in secrets {
        assert!(!raw.contains(secret), "leaked secret: {raw}");
    }
    err
}

// =============================================================================
// 1. Spring parity with `test_v0` compiled in
// =============================================================================

#[tokio::test]
async fn spring_route_table_and_supported_apis_byte_identical_with_test_v0_compiled_in() {
    let stock = ChainRouteRegistry::spring();
    let with_test_v0 = spring_registry_with_test_v0_compiled_in();

    assert_eq!(with_test_v0.profile_id(), "spring");
    assert_eq!(with_test_v0.route_table(), stock.route_table());
    assert_eq!(
        with_test_v0.base_supported_apis(),
        stock.base_supported_apis()
    );
    assert!(with_test_v0.declared_overrides().is_empty());
    assert!(with_test_v0.declared_intake_delegations().is_empty());
    assert!(!with_test_v0.has_assertion_code_mapper());
    assert!(
        stock
            .route_table()
            .iter()
            .all(|row| row.owner == RouteOwner::Core)
    );
    for row in stock.route_table() {
        assert!(
            row.path.starts_with("/v1/chain/") || row.path == "/v1/node/get_supported_apis",
            "unexpected core route {}",
            row.path
        );
    }

    // Byte-identical HTTP responses across every config flag combination that changes the
    // supported API listing, for the listing itself, the overridden core route, the test_v0
    // routes (unknown under spring) and the error-mapped account query.
    for (account_queries, producer_api, snapshot_api) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
        (true, true, true),
    ] {
        let mut handles = Vec::new();
        for registry in [Arc::clone(&stock), Arc::clone(&with_test_v0)] {
            let mut cfg = config_with(registry);
            cfg.enable_account_queries = account_queries;
            cfg.enable_producer_api = producer_api;
            cfg.enable_admin_snapshot_api = snapshot_api;
            handles.push(
                HttpApiServer::bind(cfg, Arc::new(Pr11Service::new()))
                    .await
                    .expect("bind"),
            );
        }
        let probes: [(&str, &str, &str); 13] = [
            ("GET", "/v1/node/get_supported_apis", ""),
            ("POST", "/v1/node/get_supported_apis", "{}"),
            ("GET", TEST_V0_OVERRIDDEN_CORE_ROUTE, ""),
            ("POST", "/v1/chain/get_info/", ""),
            ("GET", TEST_V0_PROFILE_INFO_ROUTE, ""),
            ("POST", TEST_V0_PROFILE_INFO_ROUTE, "{}"),
            ("POST", TEST_V0_CHAIN_PING_ROUTE, "{}"),
            ("GET", TEST_V0_CHAIN_PING_ROUTE, ""),
            ("POST", TEST_V0_SUBMIT_TX_ROUTE, "{}"),
            (
                "POST",
                "/v1/chain/get_account",
                r#"{"account_name":"frozenacct"}"#,
            ),
            (
                "POST",
                "/v1/chain/get_account",
                r#"{"account_name":"spoofacct"}"#,
            ),
            ("GET", "/v1/chain/get_block", ""),
            ("PUT", TEST_V0_PROFILE_INFO_ROUTE, ""),
        ];
        for (method, path, body) in probes {
            let req = request(method, path, body, "");
            let a = raw_exchange(handles[0].local_addr(), &req).await;
            let b = raw_exchange(handles[1].local_addr(), &req).await;
            assert_eq!(
                a, b,
                "spring responses diverged with test_v0 compiled in: {method} {path} flags=({account_queries},{producer_api},{snapshot_api})"
            );
        }
        let (status, apis) = call(
            handles[1].local_addr(),
            "GET",
            "/v1/node/get_supported_apis",
            "",
        )
        .await;
        assert_eq!(status, 200);
        let listed: Vec<&str> = apis["apis"]
            .as_array()
            .expect("apis")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        assert!(!listed.iter().any(|p| p.contains("test_v0")), "{listed:?}");
        for handle in handles {
            handle.wait_stopped().await.expect("stop");
        }
    }
}

// =============================================================================
// 2. test_v0 routes, declared override and error rule: active only under test_v0
// =============================================================================

#[tokio::test]
async fn test_v0_routes_override_and_error_mapping_active_only_under_test_v0() {
    let registry = test_v0_registry();
    assert_eq!(registry.profile_id(), TEST_V0_PROFILE_ID);
    assert_eq!(registry.module_name(), TEST_V0_MODULE_NAME);
    assert_eq!(registry.module_version(), TEST_V0_MODULE_VERSION);
    assert!(registry.has_assertion_code_mapper());
    let overrides = registry.declared_overrides();
    assert_eq!(overrides.len(), 1);
    assert_eq!(overrides[0].profile_id, TEST_V0_PROFILE_ID);
    assert_eq!(overrides[0].module_name, TEST_V0_MODULE_NAME);
    assert_eq!(overrides[0].module_version, TEST_V0_MODULE_VERSION);
    assert_eq!(overrides[0].path, TEST_V0_OVERRIDDEN_CORE_ROUTE);
    assert!(!overrides[0].allow_intake_delegation);

    let delegations = registry.declared_intake_delegations();
    assert_eq!(delegations.len(), 1);
    assert_eq!(delegations[0].profile_id, TEST_V0_PROFILE_ID);
    assert_eq!(delegations[0].module_name, TEST_V0_MODULE_NAME);
    assert_eq!(delegations[0].module_version, TEST_V0_MODULE_VERSION);
    assert_eq!(delegations[0].path, TEST_V0_SUBMIT_TX_ROUTE);

    let table = registry.route_table();
    let owner_of = |path: &str| {
        table
            .iter()
            .find(|row| row.path == path)
            .map(|row| row.owner)
    };
    assert_eq!(
        owner_of(TEST_V0_PROFILE_INFO_ROUTE),
        Some(RouteOwner::Profile {
            profile_id: TEST_V0_PROFILE_ID,
            kind: ModuleRouteKind::Add
        })
    );
    assert_eq!(
        owner_of(TEST_V0_OVERRIDDEN_CORE_ROUTE),
        Some(RouteOwner::Profile {
            profile_id: TEST_V0_PROFILE_ID,
            kind: ModuleRouteKind::Override
        })
    );
    assert_eq!(
        owner_of(TEST_V0_SUBMIT_TX_ROUTE),
        Some(RouteOwner::Profile {
            profile_id: TEST_V0_PROFILE_ID,
            kind: ModuleRouteKind::Add
        })
    );
    // Every other core route is untouched and still core-owned.
    let stock = ChainRouteRegistry::spring().route_table();
    for row in &stock {
        if row.path != TEST_V0_OVERRIDDEN_CORE_ROUTE {
            assert!(table.contains(row), "core route changed: {row:?}");
        }
    }
    assert_eq!(table.len(), stock.len() + 3);

    let test_v0 = HttpApiServer::bind(
        config_with(Arc::clone(&registry)),
        Arc::new(Pr11Service::new()),
    )
    .await
    .expect("bind test_v0");
    let spring = HttpApiServer::bind(
        config_with(spring_registry_with_test_v0_compiled_in()),
        Arc::new(Pr11Service::new()),
    )
    .await
    .expect("bind spring");
    let (t, s) = (test_v0.local_addr(), spring.local_addr());

    // A. New route under the module's own prefix (GET and POST).
    for (method, body) in [("GET", ""), ("POST", "{\"x\":1}")] {
        let (status, val) = call(t, method, TEST_V0_PROFILE_INFO_ROUTE, body).await;
        assert_eq!(status, 200, "{val}");
        assert_eq!(val["profile"], TEST_V0_PROFILE_ID);
        assert_eq!(val["route"], TEST_V0_PROFILE_INFO_ROUTE);
        assert_eq!(val["method"], method);
        assert_eq!(val["head_block_num"], 4242);
        assert_eq!(val["read_block_num"], 4242);
        assert_eq!(val["body_bytes"], body.len());
    }
    // Trailing slashes normalize exactly like core routes; any non-canonical spelling (percent-
    // encoded, dot-segment, doubled slash, upper-case) of BOTH module routes AND overridden core
    // routes MUST answer 404.
    let (status, _) = call(t, "GET", "/v1/test_v0/get_profile_info/", "").await;
    assert_eq!(status, 200);
    for (method, spelling) in [
        // Module route under `/v1/<own_profile_id>/*`
        ("GET", "/v1/TEST_V0/get_profile_info"),
        ("GET", "/v1/test_v0/GET_PROFILE_INFO"),
        ("GET", "/v1/test_v0/%67et_profile_info"),
        ("GET", "/v1/test_v0/get%5Fprofile_info"),
        ("GET", "/v1/test_v0/./get_profile_info"),
        ("GET", "/v1/chain/../test_v0/get_profile_info"),
        ("GET", "/v1/test_v0//get_profile_info"),
        ("GET", "//v1/test_v0/get_profile_info"),
        // Module route under `/v1/chain/*`
        ("POST", "/v1/CHAIN/test_v0_ping"),
        ("POST", "/v1/chain/TEST_V0_PING"),
        ("POST", "/v1/chain/%74est_v0_ping"),
        ("POST", "/v1/chain/foo/../test_v0_ping"),
        ("POST", "/v1/chain//test_v0_ping"),
        // Overridden core route (`/v1/chain/get_info`)
        ("GET", "/v1/CHAIN/get_info"),
        ("GET", "/v1/chain/GET_INFO"),
        ("GET", "/v1/chain/%67et_info"),
        ("GET", "/v1/chain/%70/../get_info"),
        ("GET", "/v1/chain/foo/../get_info"),
        ("GET", "/v1/chain/./get_info"),
        ("GET", "/v1/chain//get_info"),
        ("GET", "//v1/chain/get_info"),
        // Protected intake route non-canonical spellings
        ("POST", "/v1/CHAIN/push_transaction"),
        ("POST", "/v1/chain/%70ush_transaction"),
        ("POST", "/v1/chain/foo/../push_transaction"),
        ("POST", "/v1/chain//push_transaction"),
    ] {
        let (status, val) = call(t, method, spelling, "{}").await;
        assert_eq!(status, 404, "{method} {spelling}: {val}");
        assert_canonical_error(&val, 404, &[]);
    }

    // B. New `/v1/chain/*` route: POST only, the method set is part of the route.
    let (status, val) = call(t, "POST", TEST_V0_CHAIN_PING_ROUTE, "{}").await;
    assert_eq!(status, 200, "{val}");
    assert_eq!(val, json!({ "pong": true, "profile": TEST_V0_PROFILE_ID }));
    let (status, val) = call(t, "GET", TEST_V0_CHAIN_PING_ROUTE, "").await;
    assert_eq!(status, 405, "{val}");
    let err = assert_canonical_error(&val, 405, &[]);
    assert_eq!(err.error.name, "invalid_http_request");
    assert_eq!(
        err.error.details[0].message,
        format!("endpoint '{TEST_V0_CHAIN_PING_ROUTE}' requires POST, got 'GET'")
    );

    // C. Declared override of core `/v1/chain/get_info`: the core response plus one field.
    let (status, core_info) = call(s, "GET", TEST_V0_OVERRIDDEN_CORE_ROUTE, "").await;
    assert_eq!(status, 200);
    assert!(core_info.get(TEST_V0_GET_INFO_PROFILE_FIELD).is_none());
    for method in ["GET", "POST"] {
        let (status, info) = call(t, method, TEST_V0_OVERRIDDEN_CORE_ROUTE, "").await;
        assert_eq!(status, 200, "{info}");
        let mut expected = core_info.clone();
        expected[TEST_V0_GET_INFO_PROFILE_FIELD] = json!(TEST_V0_PROFILE_ID);
        assert_eq!(info, expected);
    }

    // D. Supported API listing names the active module's added routes, sorted.
    let (_, spring_apis) = call(s, "GET", "/v1/node/get_supported_apis", "").await;
    let (_, test_apis) = call(t, "GET", "/v1/node/get_supported_apis", "").await;
    let mut expected: Vec<String> = spring_apis["apis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .chain([
            TEST_V0_PROFILE_INFO_ROUTE.to_owned(),
            TEST_V0_CHAIN_PING_ROUTE.to_owned(),
            TEST_V0_SUBMIT_TX_ROUTE.to_owned(),
        ])
        .collect();
    expected.sort();
    let listed: Vec<String> = test_apis["apis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, expected);

    // E. Profile-scoped assertion-code error mapping: contract `eosio_assert_code` `HostAbort`
    //    maps to allowed HTTP statuses (409/404/422) under `test_v0` only; unmapped codes,
    //    `eosio_assert_message` spoofs, non-assertion `HostAbort`s, and core error classes stay
    //    strictly under core's Spring classification.
    let frozen = r#"{"account_name":"frozenacct"}"#;
    let (status, val) = call(t, "POST", "/v1/chain/get_account", frozen).await;
    assert_eq!(status, 409, "{val}");
    let err = assert_canonical_error(&val, 409, &[]);
    assert_eq!(err.message, "Conflict");
    assert_eq!(err.error.code, 3_050_004);
    assert_eq!(err.error.name, "eosio_assert_code_exception");
    assert_eq!(err.error.details[0].message, TEST_V0_FROZEN_ACCOUNT_MESSAGE);
    assert_eq!(err.error.details[0].method, "/v1/chain/get_account");

    // Spring keeps today's exact classification (`eosio_assert_code_exception`, HTTP 500).
    let (status, val) = call(s, "POST", "/v1/chain/get_account", frozen).await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &[]);
    assert_eq!(err.error.code, 3_050_004);
    assert_eq!(err.error.name, "eosio_assert_code_exception");

    // Additional mapped assertion codes (404, 422) and unmapped code (500 fallback).
    for (acct, expected_t_status) in [
        ("notfoundacct", 404),
        ("badinputacct", 422),
        ("unmappedacct", 500),
    ] {
        let body = format!(r#"{{"account_name":"{acct}"}}"#);
        let (status, val) = call(t, "POST", "/v1/chain/get_account", &body).await;
        assert_eq!(status, expected_t_status, "{acct} under test_v0: {val}");
        let err = assert_canonical_error(&val, expected_t_status, &[]);
        assert_eq!(err.error.code, 3_050_004);
        assert_eq!(err.error.name, "eosio_assert_code_exception");

        let (status, val) = call(s, "POST", "/v1/chain/get_account", &body).await;
        assert_eq!(status, 500, "{acct} under spring: {val}");
        assert_canonical_error(&val, 500, &[]);
    }

    // Explicit HostAbort + core error class protection:
    // - `eosio_assert_message` spoofing `"assertion failure with error code: 4242001"` -> 500 `3050003`
    // - non-assertion `HostAbort` (`missing authority`, `abort() called`, `deadline`) -> core status
    // - core error classes (`auth`, `duplicate`, `deadline`, `overload`) -> core status unchanged
    for (acct, expected_status, expected_code, expected_name) in [
        (
            "spoofacct",
            500,
            3_050_003,
            "eosio_assert_message_exception",
        ),
        ("authabort", 401, 3_090_003, "unsatisfied_authorization"),
        ("plainabort", 500, 3_050_008, "abort_called"),
        ("deadabort", 408, 3_080_006, "deadline_exception"),
        ("coreauth", 401, 3_090_003, "unsatisfied_authorization"),
        ("coredup", 409, 3_040_008, "tx_duplicate"),
        ("coredead", 408, 3_080_006, "deadline_exception"),
        ("coreoverload", 503, 3_000_000, "chain_exception"),
    ] {
        let body = format!(r#"{{"account_name":"{acct}"}}"#);
        for addr in [t, s] {
            let (status, val) = call(addr, "POST", "/v1/chain/get_account", &body).await;
            assert_eq!(status, expected_status, "{acct}: {val}");
            let err = assert_canonical_error(&val, expected_status, &[]);
            assert_eq!(err.error.code, expected_code, "{acct}: {val}");
            assert_eq!(err.error.name, expected_name, "{acct}: {val}");
        }
    }

    // F. Under spring every test_v0 route is an unknown endpoint.
    for (method, path) in [
        ("GET", TEST_V0_PROFILE_INFO_ROUTE),
        ("POST", TEST_V0_PROFILE_INFO_ROUTE),
        ("POST", TEST_V0_CHAIN_PING_ROUTE),
        ("POST", TEST_V0_SUBMIT_TX_ROUTE),
    ] {
        let (status, val) = call(s, method, path, "{}").await;
        assert_eq!(status, 404, "{path}: {val}");
        let err = assert_canonical_error(&val, 404, &[]);
        assert_eq!(err.error.name, "invalid_http_request");
    }

    test_v0.wait_stopped().await.expect("stop");
    spring.wait_stopped().await.expect("stop");
}

// =============================================================================
// 3. Fail-closed startup refusal
// =============================================================================

struct RouteProbeModule {
    descriptor: ProfileModuleDescriptor,
    routes: ProfileHttpRoutes,
}

impl RouteProbeModule {
    const fn new(profile_id: &'static str, routes: &'static [ModuleRoute]) -> Self {
        Self {
            descriptor: ProfileModuleDescriptor {
                profile_id,
                module_name: "pr11-route-probe",
                module_version: "0.0.1",
                interface_version: PROFILE_INTERFACE_VERSION,
                storage_schema_version: 1,
            },
            routes: ProfileHttpRoutes {
                routes,
                assertion_code_mapper: None,
            },
        }
    }
}

impl ProfileModule for RouteProbeModule {
    fn descriptor(&self) -> ProfileModuleDescriptor {
        self.descriptor
    }

    fn validate_spec(&self, spec: &ChainSpec) -> Result<(), ProfileValidationError> {
        reject_unclaimed_extension_keys(self.descriptor.profile_id, spec, &[])
    }

    fn storage_schema(&self) -> ProfileStorageSchema {
        ProfileStorageSchema::SPRING
    }

    fn snapshot_schema(&self) -> antelope_node::ProfileSnapshotSchema {
        antelope_node::ProfileSnapshotSchema::SPRING
    }

    fn register_protocol_features(
        &self,
        _registry: &mut antelope_chain::ProtocolFeatureRegistryBuilder,
    ) -> Result<(), antelope_chain::FeatureRegistryError> {
        Ok(())
    }

    fn custom_feature_policy(&self) -> antelope_chain::CustomFeaturePolicy {
        antelope_chain::CustomFeaturePolicy::InheritDeclared
    }

    fn ship_tables(&self) -> antelope_node::ProfileShipTables {
        antelope_node::ProfileShipTables::NONE
    }

    fn native_action_overrides(&self) -> antelope_node::ProfileNativeActionOverrides {
        antelope_node::ProfileNativeActionOverrides::NONE
    }

    fn action_hooks(&self) -> antelope_node::ProfileActionHooks {
        antelope_node::ProfileActionHooks::NONE
    }

    fn http_routes(&self) -> ProfileHttpRoutes {
        self.routes
    }
}

fn ok_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Ok(ModuleRouteResponse::ok(json!({ "ok": true })))
}

fn leak(route: ModuleRoute) -> &'static [ModuleRoute] {
    Box::leak(Box::new([route]))
}

fn refusal(profile_id: &'static str, routes: &'static [ModuleRoute]) -> RouteRegistryError {
    let module = RouteProbeModule::new(profile_id, routes);
    let profiles = ProfileRegistry::new(&[&module]).expect("profile registry");
    // Declarations of every compiled-in module are validated even when spring is selected.
    let err = ChainRouteRegistry::build(&profiles, profiles.builtin_spring())
        .expect_err("route registration must be refused");
    let err_text = err.to_string();
    assert!(!err_text.is_empty());
    err
}

#[test]
fn startup_refuses_reserved_shadowing_and_undeclared_collisions() {
    use RouteMethods::{GetOnly, GetOrPost, PostOnly};

    // A. Reserved prefixes, including prefix, trailing slash, case, percent-encoding, dot-segment
    //    and different-method shadowing attempts, as new routes or declared overrides.
    let reserved = [
        "/healthz",
        "/healthz/live",
        "/HEALTHZ",
        "/metrics",
        "/metrics/",
        "/metrics/extra",
        "/api",
        "/api/snapshot",
        "/API/Snapshot",
        "/v1/producer/pause",
        "/v1/producer/pause/",
        "/v1/producer/new_admin_route",
        "/V1/PRODUCER/pause",
        "/v1/%70roducer/pause",
        "/v1/%2570roducer/pause",
        "/v1/chain/../producer/pause",
        "/v1/chain/./../ha/handoff",
        "/v1/test_v0/../../v1/node/get_supported_apis",
        "/v1/ha/status",
        "/v1/ha/takeover",
        "/v1/node/get_supported_apis",
        "/v1/node/get_supported_apis/",
        "/v1/Node/Get_Supported_Apis",
        "/v1/node/anything",
        "/v1/monitor/status",
        "//v1//producer//pause",
        "\\v1\\producer\\pause",
    ];
    for path in reserved {
        for methods in [GetOrPost, PostOnly, GetOnly] {
            for route in [
                ModuleRoute::add(path, methods, ok_handler),
                ModuleRoute::override_core(path, methods, ok_handler),
            ] {
                let err = refusal("pr11probe", leak(route));
                assert!(
                    matches!(err, RouteRegistryError::ReservedRoute { .. }),
                    "{path:?} {methods:?}: {err}"
                );
            }
        }
    }

    // A profile whose id equals a reserved namespace cannot claim it either.
    for (profile, path) in [("producer", "/v1/producer/x"), ("node", "/v1/node/x")] {
        let err = refusal(profile, leak(ModuleRoute::add(path, GetOrPost, ok_handler)));
        assert!(
            matches!(err, RouteRegistryError::ReservedRoute { .. }),
            "{err}"
        );
    }
    for (profile, path) in [("net", "/v1/net/x"), ("trace_api", "/v1/trace_api/x")] {
        let err = refusal(profile, leak(ModuleRoute::add(path, GetOrPost, ok_handler)));
        assert!(
            matches!(err, RouteRegistryError::ReservedNamespace { .. }),
            "{err}"
        );
    }

    // B. Undeclared collisions with core `/v1/chain/*` routes, under any method set (including a
    //    method the core route does not accept) and including config-gated core routes.
    for path in [
        "/v1/chain/get_info",
        "/v1/chain/get_block",
        "/v1/chain/push_transaction",
        "/v1/chain/get_accounts_by_authorizers",
        "/v1/chain/get_light_stream_info",
    ] {
        for methods in [GetOrPost, PostOnly, GetOnly] {
            let err = refusal(
                "pr11probe",
                leak(ModuleRoute::add(path, methods, ok_handler)),
            );
            assert!(
                matches!(err, RouteRegistryError::UndeclaredCoreCollision { .. }),
                "{path} {methods:?}: {err}"
            );
        }
    }

    // C. Non-canonical spellings that could shadow a core route (or anything else).
    for path in [
        "/v1/chain/get_info/",
        "/v1/chain/GET_INFO",
        "/v1/chain/Get_Info",
        "/v1/chain/get%5Finfo",
        "/v1/chain/./get_info",
        "/v1/chain//get_info",
        "/v1/chain/get_info?x=1",
        "/v1/chain/get info",
        "/v1/chain",
        "/v1/chain/",
        "v1/chain/new_route",
        "/v2/chain/new_route",
        "/v1/pr11probe/",
        "",
    ] {
        let err = refusal(
            "pr11probe",
            leak(ModuleRoute::add(path, GetOrPost, ok_handler)),
        );
        assert!(
            matches!(err, RouteRegistryError::NonCanonicalPath { .. }),
            "{path:?}: {err}"
        );
    }

    // D. Namespaces other than `/v1/chain/*` and the module's own `/v1/<profile_id>/*`.
    for path in ["/v1/test_v0/x", "/v1/other/x", "/v1/spring/x"] {
        let err = refusal(
            "pr11probe",
            leak(ModuleRoute::add(path, GetOrPost, ok_handler)),
        );
        assert!(
            matches!(err, RouteRegistryError::DisallowedNamespace { .. }),
            "{path}: {err}"
        );
    }

    // E. Overrides must name an always-on core `/v1/chain/*` route.
    for path in ["/v1/chain/not_a_core_route", "/v1/pr11probe/get_info"] {
        let err = refusal(
            "pr11probe",
            leak(ModuleRoute::override_core(path, GetOrPost, ok_handler)),
        );
        assert!(
            matches!(err, RouteRegistryError::OverrideTargetNotCore { .. }),
            "{path}: {err}"
        );
    }
    for path in [
        "/v1/chain/get_accounts_by_authorizers",
        "/v1/chain/get_light_stream_info",
    ] {
        let err = refusal(
            "pr11probe",
            leak(ModuleRoute::override_core(path, GetOrPost, ok_handler)),
        );
        assert!(
            matches!(err, RouteRegistryError::OverrideGatedCoreRoute { .. }),
            "{path}: {err}"
        );
    }

    // E2. Protected transaction intake routes are NEVER overridable (all 5 single-tx routes
    //     plus batch `push_transactions`), including under non-canonical spellings.
    for path in [
        "/v1/chain/push_transaction",
        "/v1/chain/push_transactions",
        "/v1/chain/send_transaction",
        "/v1/chain/send_transaction2",
        "/v1/chain/compute_transaction",
        "/v1/chain/send_read_only_transaction",
    ] {
        for methods in [GetOrPost, PostOnly, GetOnly] {
            let err = refusal(
                "pr11probe",
                leak(ModuleRoute::override_core(path, methods, ok_handler)),
            );
            assert!(
                matches!(err, RouteRegistryError::OverrideProtectedIntakeRoute { .. }),
                "{path} {methods:?}: {err}"
            );
        }
    }
    for non_canon in [
        "/v1/chain/%70ush_transaction",
        "/v1/CHAIN/push_transaction",
        "/v1/chain/push_transaction/",
        "/v1/chain//push_transaction",
        "/v1/chain/foo/../send_transaction",
        "/v1/chain/SEND_TRANSACTION2",
        "/v1/chain/%63ompute_transaction",
        "/v1/chain/send_read_only_transaction/",
    ] {
        let err = refusal(
            "pr11probe",
            leak(ModuleRoute::override_core(non_canon, PostOnly, ok_handler)),
        );
        assert!(
            matches!(err, RouteRegistryError::NonCanonicalPath { .. }),
            "{non_canon}: {err}"
        );
    }

    // F. Duplicate declarations within one module, and collisions between two modules.
    static DUPLICATE: [ModuleRoute; 2] = [
        ModuleRoute::add("/v1/chain/pr11_dup", RouteMethods::PostOnly, ok_handler),
        ModuleRoute::add("/v1/chain/pr11_dup", RouteMethods::GetOnly, ok_handler),
    ];
    let err = refusal("pr11probe", &DUPLICATE);
    assert!(
        matches!(err, RouteRegistryError::DuplicateModuleRoute { .. }),
        "{err}"
    );
    static SHARED: [ModuleRoute; 1] = [ModuleRoute::add(
        "/v1/chain/pr11_shared",
        RouteMethods::PostOnly,
        ok_handler,
    )];
    let first = RouteProbeModule::new("pr11first", &SHARED);
    let second = RouteProbeModule::new("pr11second", &SHARED);
    let profiles = ProfileRegistry::new(&[&first, &second]).expect("profile registry");
    for active in [profiles.builtin_spring(), resolve(&profiles, "pr11first")] {
        let err = ChainRouteRegistry::build(&profiles, active).expect_err("collision");
        assert_eq!(
            err,
            RouteRegistryError::ModuleRouteCollision {
                path: "/v1/chain/pr11_shared",
                first_profile: "pr11first",
                second_profile: "pr11second",
            }
        );
    }
    // A collision with test_v0's own new routes is refused too.
    static COPYCAT: [ModuleRoute; 1] = [ModuleRoute::add(
        TEST_V0_CHAIN_PING_ROUTE,
        RouteMethods::GetOnly,
        ok_handler,
    )];
    let copycat = RouteProbeModule::new("pr11copycat", &COPYCAT);
    let profiles = ProfileRegistry::new(&[&TEST_V0_MODULE, &copycat]).expect("profile registry");
    let err = ChainRouteRegistry::build(&profiles, profiles.builtin_spring()).expect_err("copycat");
    assert!(
        matches!(err, RouteRegistryError::ModuleRouteCollision { .. }),
        "{err}"
    );

    // G. Two modules may each declare an override of the same core route; only the selected
    //    profile's override is ever active.
    static OVERRIDE_INFO: [ModuleRoute; 1] = [ModuleRoute::override_core(
        "/v1/chain/get_info",
        RouteMethods::GetOrPost,
        ok_handler,
    )];
    let other = RouteProbeModule::new("pr11other", &OVERRIDE_INFO);
    let profiles = ProfileRegistry::new(&[&TEST_V0_MODULE, &other]).expect("profile registry");
    let spring = ChainRouteRegistry::build(&profiles, profiles.builtin_spring()).expect("spring");
    assert_eq!(
        spring.route_table(),
        ChainRouteRegistry::spring().route_table()
    );
    let other_active =
        ChainRouteRegistry::build(&profiles, resolve(&profiles, "pr11other")).expect("other");
    assert_eq!(other_active.declared_overrides().len(), 1);
    assert_eq!(other_active.declared_overrides()[0].profile_id, "pr11other");
    assert!(
        !other_active
            .route_table()
            .iter()
            .any(|row| row.path.contains("test_v0"))
    );
}

#[tokio::test]
async fn node_run_refuses_bad_route_registration_before_touching_disk() {
    static BAD: [ModuleRoute; 1] = [ModuleRoute::add(
        "/v1/producer/pause",
        RouteMethods::PostOnly,
        ok_handler,
    )];
    let bad = RouteProbeModule::new("pr11bad", &BAD);
    let tmp = tempfile::tempdir().expect("tempdir");
    let spring_spec = write_spec_toml(tmp.path(), "spring.toml", "spring");
    let data_dir = tmp.path().join("refused-data-dir");
    let log_file = tmp.path().join("refused-logs").join("node.log");
    let cli = Cli::try_parse_from([
        "antelope-node",
        "run",
        "--spec",
        spring_spec.to_str().unwrap(),
        "--snapshot",
        "missing.bin",
        "--backend",
        "mem",
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--log-file",
        log_file.to_str().unwrap(),
    ])
    .expect("parse run CLI");
    let err = run(cli, &[&bad])
        .await
        .expect_err("node startup must refuse a reserved route registration");
    let text = format!("{err:#}");
    assert!(
        text.contains("invalid profile chain HTTP route registration")
            && text.contains("/v1/producer"),
        "{text}"
    );
    assert!(!data_dir.exists(), "data_dir must not be created");
    assert!(!log_file.exists(), "log_file must not be created");
}

// =============================================================================
// 4. Core middleware applies to module routes with zero opt-out
// =============================================================================

#[tokio::test]
async fn test_v0_routes_inherit_core_middleware_limits_and_never_leak() {
    let mut cfg = config_with(test_v0_registry());
    cfg.max_body_bytes = 512;
    cfg.max_header_bytes = 1024;
    cfg.request_timeout = Duration::from_millis(400);
    cfg.cors_origin = Some("*".into());
    cfg.enable_producer_api = true;
    cfg.producer_api_token = Some(PRODUCER_TOKEN.into());
    let handle = HttpApiServer::bind(cfg.clone(), Arc::new(Pr11Service::new()))
        .await
        .expect("bind");
    let addr = handle.local_addr();
    let secrets = [PRODUCER_TOKEN];

    for route in [
        TEST_V0_PROFILE_INFO_ROUTE,
        TEST_V0_CHAIN_PING_ROUTE,
        TEST_V0_OVERRIDDEN_CORE_ROUTE,
    ] {
        // 413: body above `max_body_bytes`, before any handler runs.
        let big = format!("{{\"pad\":\"{}\"}}", "a".repeat(4096));
        let raw = raw_exchange(addr, &request("POST", route, &big, "")).await;
        let (status, _, body) = split_response(&raw);
        assert_eq!(status, 413, "{route}: {raw}");
        let val: Value = serde_json::from_str(body).expect("json");
        let err = assert_canonical_error(&val, 413, &secrets);
        assert_eq!(err.error.name, "invalid_http_request");

        // 431: header block above `max_header_bytes`.
        let fat = format!("X-Pad: {}\r\n", "h".repeat(2048));
        let raw = raw_exchange(addr, &request("POST", route, "{}", &fat)).await;
        let (status, _, body) = split_response(&raw);
        assert_eq!(status, 431, "{route}: {raw}");
        let val: Value = serde_json::from_str(body).expect("json");
        assert_canonical_error(&val, 431, &secrets);

        // 400: request smuggling guard (Content-Length together with Transfer-Encoding).
        let smuggle = format!(
            "POST {route} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{{}}"
        );
        let raw = raw_exchange(addr, smuggle.as_bytes()).await;
        let (status, _, _) = split_response(&raw);
        assert_eq!(status, 400, "{route}: {raw}");

        // 405: verbs other than GET/POST are refused before the registry is consulted.
        let raw = raw_exchange(addr, &request("PUT", route, "{}", "")).await;
        let (status, _, body) = split_response(&raw);
        assert_eq!(status, 405, "{route}: {raw}");
        let val: Value = serde_json::from_str(body).expect("json");
        assert_canonical_error(&val, 405, &secrets);

        // CORS: OPTIONS preflight answered by core; normal responses carry the core headers.
        let raw = raw_exchange(addr, &request("OPTIONS", route, "", "")).await;
        let (status, headers, _) = split_response(&raw);
        assert_eq!(status, 204, "{route}: {raw}");
        assert!(headers.contains("Access-Control-Allow-Origin: *"), "{raw}");
        let raw = raw_exchange(addr, &request("POST", route, "{}", "")).await;
        let (status, headers, body) = split_response(&raw);
        assert_eq!(status, 200, "{route}: {raw}");
        assert!(headers.contains("Access-Control-Allow-Origin: *"), "{raw}");
        assert!(!body.contains(PRODUCER_TOKEN), "{raw}");

        // A Bearer token on a module route is neither required nor echoed.
        let auth = format!("Authorization: Bearer {PRODUCER_TOKEN}\r\n");
        let raw = raw_exchange(addr, &request("POST", route, "{}", &auth)).await;
        let (status, _, body) = split_response(&raw);
        assert_eq!(status, 200, "{route}: {raw}");
        assert!(!body.contains(PRODUCER_TOKEN), "{raw}");
    }

    // Privileged routes keep core loopback + Bearer enforcement in front of the registry.
    let raw = raw_exchange(addr, &request("POST", "/v1/producer/pause", "", "")).await;
    let (status, _, body) = split_response(&raw);
    assert_eq!(status, 401, "{raw}");
    let val: Value = serde_json::from_str(body).expect("json");
    assert_canonical_error(&val, 401, &secrets);
    let wrong = "Authorization: Bearer not-the-token\r\n";
    let raw = raw_exchange(addr, &request("POST", "/v1/ha/status", "", wrong)).await;
    let (status, _, _) = split_response(&raw);
    assert_eq!(status, 403, "{raw}");
    // Dot segments and module prefixes never reach a privileged handler.
    for path in [
        "/v1/test_v0/../producer/pause",
        "/v1/chain/../producer/pause",
        "/v1/test_v0/producer/pause",
    ] {
        let raw = raw_exchange(addr, &request("POST", path, "", "")).await;
        let (status, _, _) = split_response(&raw);
        assert_eq!(status, 404, "{path}: {raw}");
    }
    handle.wait_stopped().await.expect("stop");

    // 408: a slow module route is timed out and cancelled by core.
    let mut slow_svc = Pr11Service::new();
    slow_svc.get_info_delay = Some(Duration::from_millis(1500));
    let slow = HttpApiServer::bind(cfg, Arc::new(slow_svc))
        .await
        .expect("bind slow");
    for route in [TEST_V0_PROFILE_INFO_ROUTE, TEST_V0_OVERRIDDEN_CORE_ROUTE] {
        let raw = raw_exchange(slow.local_addr(), &request("POST", route, "{}", "")).await;
        let (status, _, body) = split_response(&raw);
        assert_eq!(status, 408, "{route}: {raw}");
        let val: Value = serde_json::from_str(body).expect("json");
        let err = assert_canonical_error(&val, 408, &secrets);
        assert_eq!(err.error.name, "deadline_exception");
    }
    slow.wait_stopped().await.expect("stop");
}

fn panicking_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    panic!("internal failure at crates/secret/src/lib.rs:42 with Bearer {PRODUCER_TOKEN}");
}

fn bogus_status_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Ok(ModuleRouteResponse::with_status(
        302,
        json!({ "location": "elsewhere" }),
    ))
}

fn bogus_error_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Err(ApiError::Spring(
        antelope_node::http_api::SpringRpcError::InvalidHttpRequest {
            http_code: 999,
            detail: "bogus status".into(),
        },
    ))
}

fn huge_error_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Err(ApiError::BadRequest("x".repeat(64 * 1024)))
}

fn core_probe_handler(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    // Module handlers can only reach core `/v1/chain/*` handlers, never node/producer/HA ones.
    for path in [
        "/v1/node/get_supported_apis",
        "/v1/producer/pause",
        "/v1/ha/status",
        "/v1/producer/create_snapshot",
    ] {
        match req.invoke_core_chain_route(path, b"") {
            Err(ApiError::NotFound(_)) => {}
            other => {
                return Err(ApiError::Internal(format!(
                    "core route {path} was reachable: {other:?}"
                )));
            }
        }
    }
    req.invoke_core_chain_route("/v1/chain/get_info", b"")
        .map(|(status, val)| ModuleRouteResponse::with_status(status, val))
}

fn oversized_core_call_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let huge = vec![b' '; 4096];
    req.invoke_core_chain_route("/v1/chain/get_info", &huge)
        .map(|(status, val)| ModuleRouteResponse::with_status(status, val))
}

fn panicking_assertion_mapper(_code: u64) -> Option<AssertionCodeMapping> {
    panic!("mapper panic at crates/secret/src/err.rs:99 with Bearer {PRODUCER_TOKEN}");
}

fn oversized_response_handler(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Ok(ModuleRouteResponse::ok(json!({
        "leaked_secret": PRODUCER_TOKEN,
        "blob": "Z".repeat(8192),
    })))
}

fn bounded_ok_response_handler(
    _: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    Ok(ModuleRouteResponse::ok(json!({ "ok": true })))
}

#[tokio::test]
async fn module_route_errors_and_panics_are_sanitized_into_canonical_envelope() {
    static ROUTES: [ModuleRoute; 8] = [
        ModuleRoute::add(
            "/v1/pr11probe/panic",
            RouteMethods::GetOrPost,
            panicking_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/redirect",
            RouteMethods::GetOrPost,
            bogus_status_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/bogus_error",
            RouteMethods::GetOrPost,
            bogus_error_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/huge_error",
            RouteMethods::GetOrPost,
            huge_error_handler,
        ),
        ModuleRoute::add(
            "/v1/chain/pr11_core_probe",
            RouteMethods::GetOnly,
            core_probe_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/oversized_core_call",
            RouteMethods::GetOrPost,
            oversized_core_call_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/oversized_response",
            RouteMethods::GetOrPost,
            oversized_response_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11probe/small_response",
            RouteMethods::GetOrPost,
            bounded_ok_response_handler,
        ),
    ];
    let mut probe = RouteProbeModule::new("pr11probe", &ROUTES);
    probe.routes.assertion_code_mapper = Some(panicking_assertion_mapper);
    let profiles = ProfileRegistry::new(&[&probe]).expect("profile registry");
    let registry = Arc::new(
        ChainRouteRegistry::build(&profiles, resolve(&profiles, "pr11probe")).expect("registry"),
    );
    let mut cfg = config_with(registry);
    cfg.max_body_bytes = 512;
    cfg.max_module_response_bytes = 2048;
    cfg.producer_api_token = Some(PRODUCER_TOKEN.into());
    cfg.enable_producer_api = true;
    let handle = HttpApiServer::bind(cfg, Arc::new(Pr11Service::new()))
        .await
        .expect("bind");
    let addr = handle.local_addr();
    let secrets = [PRODUCER_TOKEN];

    let (status, val) = call(addr, "POST", "/v1/pr11probe/panic", "{}").await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &secrets);
    assert_eq!(err.error.name, "chain_exception");
    assert_eq!(err.error.details[0].message, "profile route handler failed");
    // The worker survives a module panic.
    let (status, _) = call(addr, "GET", "/v1/chain/get_info", "").await;
    assert_eq!(status, 200);

    // Oversized module response is rejected BEFORE writing with HTTP 500 + fixed safe body
    // (no truncation, no payload/secret leak), and subsequent requests succeed.
    let (status, val) = call(addr, "GET", "/v1/pr11probe/oversized_response", "").await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &secrets);
    assert_eq!(err.error.name, "chain_exception");
    assert_eq!(
        err.error.details[0].message,
        MODULE_RESPONSE_TOO_LARGE_MESSAGE
    );
    assert_eq!(
        err.error.details[0].method,
        "/v1/pr11probe/oversized_response"
    );
    assert!(!val.to_string().contains("ZZZZ"));
    let (status, val) = call(addr, "GET", "/v1/pr11probe/small_response", "").await;
    assert_eq!(status, 200, "{val}");
    assert_eq!(val, json!({ "ok": true }));

    for path in ["/v1/pr11probe/redirect", "/v1/pr11probe/bogus_error"] {
        let (status, val) = call(addr, "GET", path, "").await;
        assert_eq!(status, 500, "{path}: {val}");
        let err = assert_canonical_error(&val, 500, &secrets);
        assert_eq!(err.error.name, "chain_exception");
    }

    let (status, val) = call(addr, "GET", "/v1/pr11probe/huge_error", "").await;
    assert_eq!(status, 400, "{val}");
    let err = assert_canonical_error(&val, 400, &secrets);
    assert!(err.error.details[0].message.len() <= MAX_MODULE_ERROR_DETAIL_BYTES);
    assert_eq!(err.error.details[0].method, "/v1/pr11probe/huge_error");

    let (status, val) = call(addr, "GET", "/v1/chain/pr11_core_probe", "").await;
    assert_eq!(status, 200, "{val}");
    assert_eq!(val["head_block_num"], 4242);
    // Method laundering: a POST to a GET-only module route is refused by core.
    let (status, val) = call(addr, "POST", "/v1/chain/pr11_core_probe", "{}").await;
    assert_eq!(status, 405, "{val}");
    let err = assert_canonical_error(&val, 405, &secrets);
    assert_eq!(
        err.error.details[0].message,
        "endpoint '/v1/chain/pr11_core_probe' requires GET, got 'POST'"
    );

    // `invoke_core_chain_route` enforces `max_body_bytes` (413) even when a module handler
    // synthesizes an oversized body internally.
    let (status, val) = call(addr, "POST", "/v1/pr11probe/oversized_core_call", "{}").await;
    assert_eq!(status, 413, "{val}");
    let err = assert_canonical_error(&val, 413, &secrets);
    assert_eq!(err.error.name, "invalid_http_request");

    // A panicking profile `AssertionCodeMapper` is caught and falls back to core's Spring
    // `eosio_assert_code_exception` (500) without crashing the worker or leaking the panic.
    let (status, val) = call(
        addr,
        "POST",
        "/v1/chain/get_account",
        r#"{"account_name":"frozenacct"}"#,
    )
    .await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &secrets);
    assert_eq!(err.error.code, 3_050_004);
    assert_eq!(err.error.name, "eosio_assert_code_exception");
    handle.wait_stopped().await.expect("stop");
}

// =============================================================================
// 5. Monitor listener never mounts module routes
// =============================================================================

#[tokio::test]
async fn monitor_listener_never_mounts_module_routes() {
    let telemetry = TelemetryHub::new(TelemetryInit {
        network: "pr11-monitor".into(),
        chain_id: Checksum256::from_bytes([0x11; 32]),
        backend: "mem",
        engine: "wasmi",
        timing: TimingSpec::ANTELOPE_500MS,
        boot_mode_label: "in-memory".into(),
        data_dir: PathBuf::from("nonexistent-pr11-data"),
        state_path: None,
        blocks_dir: PathBuf::from("nonexistent-pr11-blocks"),
        fork_db_path: PathBuf::from("nonexistent-pr11-forkdb"),
        configured_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        p2p_listen: None,
        monitor_listen: Some(loopback()),
        deep_api_listen: None,
        wormdb_endpoint: None,
        producer_names: Vec::new(),
        finalizer_keys_count: 0,
    });
    let bounds: BlockLogBoundsFn = Arc::new(|| (1, 1));
    let monitor = MonitorServer::bind(
        MonitorConfig {
            listen_addr: loopback(),
            max_connections: 4,
            stream_interval_ms: 250,
        },
        telemetry,
        Arc::new(RwLock::new(None)),
        bounds,
    )
    .await
    .expect("bind monitor");
    let addr = monitor.local_addr();
    let raw = raw_exchange(addr, &request("GET", "/healthz", "", "")).await;
    assert_eq!(split_response(&raw).0, 200, "{raw}");
    for (method, path) in [
        ("GET", TEST_V0_PROFILE_INFO_ROUTE),
        ("POST", TEST_V0_PROFILE_INFO_ROUTE),
        ("POST", TEST_V0_CHAIN_PING_ROUTE),
        ("GET", TEST_V0_OVERRIDDEN_CORE_ROUTE),
    ] {
        let raw = raw_exchange(addr, &request(method, path, "{}", "")).await;
        let (status, _, body) = split_response(&raw);
        assert_ne!(status, 200, "{method} {path}: {raw}");
        assert!(!body.contains(TEST_V0_PROFILE_ID), "{raw}");
    }
    drop(monitor);
}

// =============================================================================
// 6. Startup banner
// =============================================================================

#[derive(Clone, Default)]
struct CaptureSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CaptureSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_banner(registry: &ChainRouteRegistry) -> String {
    let sink = CaptureSink::default();
    let writer = sink.clone();
    let subscriber = antelope_node::logging::build_single_writer_subscriber(
        antelope_node::logging::LogFormat::Compact,
        tracing_subscriber::EnvFilter::new("info"),
        move || writer.clone(),
        false,
    );
    tracing::subscriber::with_default(subscriber, || registry.log_startup_banner());
    String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8 log")
}

#[test]
fn startup_banner_logs_each_declared_override_and_delegation_with_module_version() {
    let logged = capture_banner(&test_v0_registry());
    let overrides: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("HTTP ROUTE OVERRIDE"))
        .collect();
    assert_eq!(overrides.len(), 1, "{logged}");
    assert!(
        overrides[0].contains(&format!(
            "profile={TEST_V0_PROFILE_ID} module={TEST_V0_MODULE_NAME} version={TEST_V0_MODULE_VERSION} path=/v1/chain/get_info methods=GET|POST intake_delegation=false"
        )),
        "{}",
        overrides[0]
    );
    let delegations: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("HTTP ROUTE INTAKE DELEGATION"))
        .collect();
    assert_eq!(delegations.len(), 1, "{logged}");
    assert!(
        delegations[0].contains(&format!(
            "profile={TEST_V0_PROFILE_ID} module={TEST_V0_MODULE_NAME} version={TEST_V0_MODULE_VERSION} path={TEST_V0_SUBMIT_TX_ROUTE} methods=POST kind=add"
        )),
        "{}",
        delegations[0]
    );
    let adds: Vec<&str> = logged
        .lines()
        .filter(|l| l.contains("HTTP ROUTE ADD"))
        .collect();
    assert_eq!(adds.len(), 3, "{logged}");
    for path in [
        TEST_V0_CHAIN_PING_ROUTE,
        TEST_V0_PROFILE_INFO_ROUTE,
        TEST_V0_SUBMIT_TX_ROUTE,
    ] {
        assert!(
            adds.iter().any(|l| {
                l.contains(&format!(
                    "module={TEST_V0_MODULE_NAME} version={TEST_V0_MODULE_VERSION} path={path}"
                ))
            }),
            "missing add banner for {path}: {logged}"
        );
    }
    assert!(
        logged.contains(&format!(
            "HTTP ASSERTION ERROR RULES profile={TEST_V0_PROFILE_ID} module={TEST_V0_MODULE_NAME} version={TEST_V0_MODULE_VERSION}"
        )),
        "{logged}"
    );

    // Spring (stock or with test_v0 compiled in) logs nothing, keeping Spring logs unchanged.
    assert_eq!(capture_banner(&ChainRouteRegistry::spring()), "");
    assert_eq!(
        capture_banner(&spring_registry_with_test_v0_compiled_in()),
        ""
    );
}

// =============================================================================
// 7. Restricted invoke_core_chain_route (read-only default, declared intake, caps, outer ctx)
// =============================================================================

fn undeclared_intake_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let target = std::str::from_utf8(req.body())
        .map_err(|_| ApiError::BadRequest("bad path".into()))?
        .trim();
    let tx = sample_packed_tx_json();
    let (status, val) = req.invoke_core_chain_route(target, tx.as_bytes())?;
    Ok(ModuleRouteResponse::with_status(status, val))
}

fn declared_double_intake_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let tx = sample_packed_tx_json();
    // 1st intake call succeeds (cap == 1).
    let _first = req.invoke_core_chain_route("/v1/chain/push_transaction", tx.as_bytes())?;
    // 2nd intake call in the same request MUST fail closed.
    let (status, val) = req.invoke_core_chain_route("/v1/chain/send_transaction", tx.as_bytes())?;
    Ok(ModuleRouteResponse::with_status(status, val))
}

fn declared_batch_intake_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let batch = format!("[{}]", sample_packed_tx_json());
    let (status, val) =
        req.invoke_core_chain_route("/v1/chain/push_transactions", batch.as_bytes())?;
    Ok(ModuleRouteResponse::with_status(status, val))
}

fn declared_single_intake_ctx_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let outer_ctx = current_request_context().expect("outer RequestContext installed");
    let tx = sample_packed_tx_json();
    let (status, mut val) =
        req.invoke_core_chain_route("/v1/chain/push_transaction", tx.as_bytes())?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "outer_cancel_ptr".to_owned(),
            json!(Arc::as_ptr(&outer_ctx.cancel) as usize),
        );
    }
    Ok(ModuleRouteResponse::with_status(status, val))
}

fn exact_read_cap_handler(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    // Mixes `ModuleChainView::get_info` and `invoke_core_chain_route("/v1/chain/get_info")`
    // up to the exact cap (`MAX_MODULE_READ_CALLS_PER_REQUEST`).
    let half = MAX_MODULE_READ_CALLS_PER_REQUEST / 2;
    let mut blocks = Vec::new();
    for _ in 0..half {
        let read = req.chain().get_info()?;
        blocks.push(read.block_num);
    }
    for _ in half..MAX_MODULE_READ_CALLS_PER_REQUEST {
        let _ = req.invoke_core_chain_route("/v1/chain/get_info", b"")?;
    }
    Ok(ModuleRouteResponse::ok(json!({
        "reads": MAX_MODULE_READ_CALLS_PER_REQUEST,
        "blocks": blocks,
    })))
}

fn over_read_cap_handler(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    for _ in 0..MAX_MODULE_READ_CALLS_PER_REQUEST {
        let _ = req.invoke_core_chain_route("/v1/chain/get_info", b"")?;
    }
    // Call #17 MUST fail closed without hitting the service.
    let _ = req.chain().get_info()?;
    Ok(ModuleRouteResponse::ok(json!({ "unreachable": true })))
}

fn two_reads_block_num_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    let first = req.chain().get_info()?;
    let second = req.chain().get_info()?;
    Ok(ModuleRouteResponse::ok(json!({
        "first_block_num": first.block_num,
        "second_block_num": second.block_num,
    })))
}

fn cancelled_before_intake_handler(
    req: &ModuleRouteRequest<'_>,
) -> Result<ModuleRouteResponse, ApiError> {
    if let Some(ctx) = current_request_context() {
        ctx.cancel.store(true, Ordering::Relaxed);
    }
    let tx = sample_packed_tx_json();
    let (status, val) = req.invoke_core_chain_route("/v1/chain/push_transaction", tx.as_bytes())?;
    Ok(ModuleRouteResponse::with_status(status, val))
}

#[tokio::test]
async fn invoke_core_chain_route_enforces_intake_declaration_caps_and_outer_context() {
    static ROUTES: [ModuleRoute; 8] = [
        ModuleRoute::add(
            "/v1/pr11cap/undeclared_intake",
            RouteMethods::PostOnly,
            undeclared_intake_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11cap/double_intake",
            RouteMethods::PostOnly,
            declared_double_intake_handler,
        )
        .with_intake_delegation(),
        ModuleRoute::add(
            "/v1/pr11cap/batch_intake",
            RouteMethods::PostOnly,
            declared_batch_intake_handler,
        )
        .with_intake_delegation(),
        ModuleRoute::add(
            "/v1/pr11cap/single_intake_ctx",
            RouteMethods::PostOnly,
            declared_single_intake_ctx_handler,
        )
        .with_intake_delegation(),
        ModuleRoute::add(
            "/v1/pr11cap/cancelled_intake",
            RouteMethods::PostOnly,
            cancelled_before_intake_handler,
        )
        .with_intake_delegation(),
        ModuleRoute::add(
            "/v1/pr11cap/exact_read_cap",
            RouteMethods::GetOrPost,
            exact_read_cap_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11cap/over_read_cap",
            RouteMethods::GetOrPost,
            over_read_cap_handler,
        ),
        ModuleRoute::add(
            "/v1/pr11cap/two_reads",
            RouteMethods::GetOrPost,
            two_reads_block_num_handler,
        ),
    ];
    let probe = RouteProbeModule::new("pr11cap", &ROUTES);
    let profiles = ProfileRegistry::new(&[&probe]).expect("profile registry");
    let registry = Arc::new(
        ChainRouteRegistry::build(&profiles, resolve(&profiles, "pr11cap")).expect("registry"),
    );
    let mut svc = Pr11Service::new();
    svc.advance_head_per_read = true;
    let svc = Arc::new(svc);
    let svc_dyn: Arc<dyn ChainApiService> = svc.clone();
    let handle = HttpApiServer::bind(config_with(registry), svc_dyn)
        .await
        .expect("bind");
    let addr = handle.local_addr();

    // 1. Without `.with_intake_delegation()`, EVERY intake route is refused with 403 and the
    //    inner service is NEVER invoked.
    for intake in [
        "/v1/chain/push_transaction",
        "/v1/chain/push_transactions",
        "/v1/chain/send_transaction",
        "/v1/chain/send_transaction2",
        "/v1/chain/compute_transaction",
        "/v1/chain/send_read_only_transaction",
    ] {
        let (status, val) = call(addr, "POST", "/v1/pr11cap/undeclared_intake", intake).await;
        assert_eq!(status, 403, "{intake}: {val}");
        let err = assert_canonical_error(&val, 403, &[]);
        assert_eq!(err.error.name, "plugin_exception");
    }
    assert_eq!(svc.push_calls.load(Ordering::Relaxed), 0);
    assert_eq!(svc.compute_calls.load(Ordering::Relaxed), 0);

    // 2. Even WITH `.with_intake_delegation()`, batch `/v1/chain/push_transactions` is refused.
    let (status, val) = call(addr, "POST", "/v1/pr11cap/batch_intake", "{}").await;
    assert_eq!(status, 403, "{val}");
    assert_canonical_error(&val, 403, &[]);
    assert_eq!(svc.push_calls.load(Ordering::Relaxed), 0);

    // 3. Declared single-tx intake succeeds ONCE and inherits the EXACT outer RequestContext
    //    (same cancel Arc and deadline, never a fresh allowance).
    let (status, val) = call(addr, "POST", "/v1/pr11cap/single_intake_ctx", "{}").await;
    assert_eq!(status, 202, "{val}");
    assert_eq!(svc.push_calls.load(Ordering::Relaxed), 1);
    let outer_ptr = val["outer_cancel_ptr"].as_u64().expect("outer ptr") as usize;
    let observed_ptrs = svc.observed_cancel_ptrs.lock().unwrap().clone();
    assert_eq!(observed_ptrs, vec![outer_ptr]);
    assert_eq!(svc.observed_deadlines.lock().unwrap().len(), 1);

    // 4. Attempting a 2nd intake call in the same request fails closed at cap == 1; service only
    //    receives 1 push call (total becomes 2, not 3).
    assert_eq!(MAX_MODULE_INTAKE_CALLS_PER_REQUEST, 1);
    let (status, val) = call(addr, "POST", "/v1/pr11cap/double_intake", "{}").await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &[]);
    assert!(
        err.error.details[0]
            .message
            .contains("transaction intake delegation limit"),
        "{val}"
    );
    assert_eq!(svc.push_calls.load(Ordering::Relaxed), 2);

    // 4b. Once the outer request's cancel flag is set, `invoke_core_chain_route` returns 408
    //     immediately without ever invoking `service.push_transaction`.
    let (status, val) = call(addr, "POST", "/v1/pr11cap/cancelled_intake", "{}").await;
    assert_eq!(status, 408, "{val}");
    let err = assert_canonical_error(&val, 408, &[]);
    assert_eq!(err.error.name, "deadline_exception");
    assert_eq!(svc.push_calls.load(Ordering::Relaxed), 2);

    // 5. Read calls up to MAX_MODULE_READ_CALLS_PER_REQUEST succeed; read #17 fails closed
    //    without hitting the service a 17th time.
    svc.info_calls.store(0, Ordering::Relaxed);
    let (status, val) = call(addr, "GET", "/v1/pr11cap/exact_read_cap", "").await;
    assert_eq!(status, 200, "{val}");
    assert_eq!(
        svc.info_calls.load(Ordering::Relaxed),
        MAX_MODULE_READ_CALLS_PER_REQUEST
    );

    svc.info_calls.store(0, Ordering::Relaxed);
    let (status, val) = call(addr, "GET", "/v1/pr11cap/over_read_cap", "").await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &[]);
    assert!(
        err.error.details[0]
            .message
            .contains("core chain read limit"),
        "{val}"
    );
    assert_eq!(
        svc.info_calls.load(Ordering::Relaxed),
        MAX_MODULE_READ_CALLS_PER_REQUEST
    );

    // 6. Two reads in one handler expose the exact `block_num` each read observed.
    let (status, val) = call(addr, "GET", "/v1/pr11cap/two_reads", "").await;
    assert_eq!(status, 200, "{val}");
    let b1 = val["first_block_num"].as_u64().expect("first block");
    let b2 = val["second_block_num"].as_u64().expect("second block");
    assert_eq!(b2, b1 + 1, "{val}");

    handle.wait_stopped().await.expect("stop");
}

#[tokio::test]
async fn push_transaction_and_delegated_submit_apply_assertion_code_mapping_under_test_v0() {
    let tx_body = sample_packed_tx_json();
    let assert_err = ChainError::ValidationFailed {
        block_num: 10,
        reason: assert_code_host_abort(TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE),
    };
    let test_v0 = HttpApiServer::bind(
        config_with(test_v0_registry()),
        Arc::new(Pr11Service::with_push_error(assert_err.clone())),
    )
    .await
    .expect("bind test_v0");
    let spring = HttpApiServer::bind(
        config_with(spring_registry_with_test_v0_compiled_in()),
        Arc::new(Pr11Service::with_push_error(assert_err)),
    )
    .await
    .expect("bind spring");

    // Both direct `/v1/chain/push_transaction` and `test_v0`'s declared intake-delegating
    // `/v1/test_v0/submit_tx` surface mapped contract assertion code 4242001 as HTTP 409
    // under `test_v0` (preserved across `ApiError::into_transaction_failure`).
    for path in ["/v1/chain/push_transaction", TEST_V0_SUBMIT_TX_ROUTE] {
        let (status, val) = call(test_v0.local_addr(), "POST", path, &tx_body).await;
        assert_eq!(status, 409, "{path}: {val}");
        let err = assert_canonical_error(&val, 409, &[]);
        assert_eq!(err.error.code, 3_050_004);
        assert_eq!(err.error.name, "eosio_assert_code_exception");
        assert_eq!(err.error.details[0].message, TEST_V0_FROZEN_ACCOUNT_MESSAGE);
    }

    // Under Spring, `/v1/chain/push_transaction` keeps HTTP 500 `eosio_assert_code_exception`.
    let (status, val) = call(
        spring.local_addr(),
        "POST",
        "/v1/chain/push_transaction",
        &tx_body,
    )
    .await;
    assert_eq!(status, 500, "{val}");
    let err = assert_canonical_error(&val, 500, &[]);
    assert_eq!(err.error.code, 3_050_004);
    assert_eq!(err.error.name, "eosio_assert_code_exception");

    test_v0.wait_stopped().await.expect("stop");
    spring.wait_stopped().await.expect("stop");
}
