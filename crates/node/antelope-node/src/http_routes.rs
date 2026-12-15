//! Immutable startup chain HTTP route registry and profile-scoped error mapping.
//!
//! # Invariants
//! - Built **once** at node startup ([`ChainRouteRegistry::build`]) from the startup
//!   [`ProfileRegistry`] and the resolved active profile, then shared read-only (`Arc`) by the
//!   chain API listener ([`crate::http_api::HttpApiServer`]). No runtime registration.
//! - Core's built-in `spring` profile fills the registry with today's exact `/v1/chain/*` routes
//!   ([`CORE_CHAIN_ROUTES`]), today's exact `/v1/node/get_supported_apis` listing, and today's
//!   exact chain validation error classification. Spring registers no module routes.
//! - Module routes live only on the chain API listener and only under `/v1/chain/<name>` or
//!   `/v1/<own_profile_id>/<name>`. Nothing may register, override or shadow `/healthz`,
//!   `/metrics`, `/api/*`, `/v1/producer/*`, `/v1/ha/*`, `/v1/node/*` or `/v1/monitor/*`
//!   (including prefix, trailing slash, case, percent-encoding, dot-segment or different-method
//!   variants): registration requires the canonical lowercase form that request routing matches
//!   byte-for-byte, so registration checks and dispatch can never disagree.
//! - Overriding a core `/v1/chain/*` route must be declared ([`ModuleRouteKind::Override`]), is
//!   active only while the declaring module's profile is selected, and is logged one line each in
//!   the startup banner. Any undeclared collision (with a core route or between two modules)
//!   fails startup closed.
//! - Core access checks (HTTP framing, body/header caps, smuggling guards, CORS/`OPTIONS`,
//!   concurrency semaphore, request timeout/cancel, verb validation, producer/HA loopback and
//!   Bearer checks) all run in core code **before** registry dispatch; module routes cannot opt
//!   out of any of them.
//! - Module handlers are stateless `fn` pointers receiving only the request body, a curated
//!   read-only chain view and the core `/v1/chain/*` handlers; never the node configuration,
//!   request headers, Bearer tokens or another request's context. Their responses and errors are
//!   re-rendered by core into the canonical Spring error envelope.
//! - Profile-scoped chain validation error rules ([`ChainErrorClassifier`]) are stateless `fn`
//!   pointers that pick a canonical [`SpringErrorClass`]; core supplies the code, name, `what`,
//!   HTTP status and detail. They are active only while their profile is selected and never see
//!   contract-originated trap payloads, which keep core's anti-spoofing classification.

use std::cell::Cell;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use antelope_chain::{AccountQueryInfo, ChainInfoSnapshot};
use antelope_primitives::{Checksum256, Name, SignedBlock, TimingSpec};
use serde_json::Value;
use thiserror::Error;

use crate::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, SpringErrorResponse, SpringRpcError,
};
use crate::profile_registry::{ProfileRegistry, ResolvedProfile};

/// Path prefixes that no profile module may register, override, wrap or shadow. Each entry
/// matches the exact path and every subpath.
pub const RESERVED_ROUTE_PREFIXES: &[&str] = &[
    "/healthz",
    "/metrics",
    "/api",
    "/v1/producer",
    "/v1/ha",
    "/v1/node",
    "/v1/monitor",
];

/// `/v1/<namespace>/` segments that a profile cannot claim even when its profile id matches,
/// because they name core or Spring plugin APIs.
pub const RESERVED_ROUTE_NAMESPACES: &[&str] = &[
    "api",
    "db_size",
    "ha",
    "healthz",
    "history",
    "metrics",
    "monitor",
    "net",
    "node",
    "producer",
    "prometheus",
    "resource_monitor",
    "test_control",
    "trace_api",
];

/// Maximum number of routes one profile module may register.
pub const MAX_MODULE_ROUTES: usize = 64;

/// Maximum byte length of a module route path.
pub const MAX_MODULE_ROUTE_PATH_BYTES: usize = 128;

/// Maximum byte length of a module route error detail after core sanitization.
pub const MAX_MODULE_ERROR_DETAIL_BYTES: usize = 1024;

const CHAIN_NAMESPACE: &str = "chain";
const SUPPORTED_APIS_PATH: &str = "/v1/node/get_supported_apis";
const LIGHT_STREAM_INFO_PATH: &str = "/v1/chain/get_light_stream_info";
const ACCOUNT_QUERIES_PATH: &str = "/v1/chain/get_accounts_by_authorizers";

/// HTTP methods accepted by a route. The method set is part of the route identity: a module can
/// change the methods of a core path only through a declared override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteMethods {
    /// `GET` and `POST`.
    GetOrPost,
    /// `POST` only (`GET` answers Spring `405`).
    PostOnly,
    /// `GET` only (`POST` answers Spring `405`). Never used by core routes.
    GetOnly,
}

impl RouteMethods {
    /// Returns `true` iff the request method (already validated as `GET` or `POST`) is accepted.
    #[must_use]
    pub const fn allows(self, is_post: bool) -> bool {
        match self {
            Self::GetOrPost => true,
            Self::PostOnly => is_post,
            Self::GetOnly => !is_post,
        }
    }

    /// Stable label used in route tables and startup banners.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GetOrPost => "GET|POST",
            Self::PostOnly => "POST",
            Self::GetOnly => "GET",
        }
    }
}

/// Core availability gate of a core chain route, evaluated per request exactly as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreRouteGate {
    /// Always served.
    Always,
    /// Served only when the chain service supports the light stream.
    LightStream,
    /// Served only with `enable_account_queries` (Spring `enable-account-queries`).
    AccountQueries,
}

/// Identifier of one core-owned chain API route handler.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreChainRoute {
    AbiBinToJson,
    AbiJsonToBin,
    ComputeTransaction,
    GetAbi,
    GetAccount,
    GetAccountsByAuthorizers,
    GetActionProof,
    GetActivatedProtocolFeatures,
    GetBlock,
    GetBlockHeader,
    GetBlockHeaderState,
    GetBlockInfo,
    GetCode,
    GetCodeHash,
    GetConsensusParameters,
    GetCurrencyBalance,
    GetCurrencyStats,
    GetFinalizerInfo,
    GetInfo,
    GetLightBootstrap,
    GetLightStreamInfo,
    GetProducerSchedule,
    GetProducers,
    GetRawAbi,
    GetRawBlock,
    GetRawCodeAndAbi,
    GetRequiredKeys,
    GetTableByScope,
    GetTableRows,
    GetTransactionId,
    PushTransaction,
    PushTransactions,
    SendReadOnlyTransaction,
    SendTransaction,
    SendTransaction2,
    NodeGetSupportedApis,
}

/// One entry of core's built-in chain route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoreChainRouteSpec {
    /// Canonical request path.
    pub path: &'static str,
    /// Core handler identifier.
    pub route: CoreChainRoute,
    /// Accepted HTTP methods.
    pub methods: RouteMethods,
    /// Per-request availability gate.
    pub gate: CoreRouteGate,
}

const fn core_route(
    path: &'static str,
    route: CoreChainRoute,
    methods: RouteMethods,
    gate: CoreRouteGate,
) -> CoreChainRouteSpec {
    CoreChainRouteSpec {
        path,
        route,
        methods,
        gate,
    }
}

/// Core's built-in Spring chain API route table, strictly sorted by path (unit-tested).
///
/// This is the exact route set, method set and gating the hard-coded router served before the
/// registry existed; `/v1/node/get_supported_apis` is listed so its ownership stays with core.
pub const CORE_CHAIN_ROUTES: &[CoreChainRouteSpec] = {
    use CoreChainRoute as R;
    use CoreRouteGate::{AccountQueries, Always, LightStream};
    use RouteMethods::{GetOrPost, PostOnly};
    &[
        core_route(
            "/v1/chain/abi_bin_to_json",
            R::AbiBinToJson,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/abi_json_to_bin",
            R::AbiJsonToBin,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/compute_transaction",
            R::ComputeTransaction,
            PostOnly,
            Always,
        ),
        core_route("/v1/chain/get_abi", R::GetAbi, PostOnly, Always),
        core_route("/v1/chain/get_account", R::GetAccount, PostOnly, Always),
        core_route(
            ACCOUNT_QUERIES_PATH,
            R::GetAccountsByAuthorizers,
            PostOnly,
            AccountQueries,
        ),
        core_route(
            "/v1/chain/get_action_proof",
            R::GetActionProof,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_activated_protocol_features",
            R::GetActivatedProtocolFeatures,
            PostOnly,
            Always,
        ),
        core_route("/v1/chain/get_block", R::GetBlock, PostOnly, Always),
        core_route(
            "/v1/chain/get_block_header",
            R::GetBlockHeader,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_block_header_state",
            R::GetBlockHeaderState,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_block_info",
            R::GetBlockInfo,
            PostOnly,
            Always,
        ),
        core_route("/v1/chain/get_code", R::GetCode, PostOnly, Always),
        core_route("/v1/chain/get_code_hash", R::GetCodeHash, PostOnly, Always),
        core_route(
            "/v1/chain/get_consensus_parameters",
            R::GetConsensusParameters,
            GetOrPost,
            Always,
        ),
        core_route(
            "/v1/chain/get_currency_balance",
            R::GetCurrencyBalance,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_currency_stats",
            R::GetCurrencyStats,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_finalizer_info",
            R::GetFinalizerInfo,
            GetOrPost,
            Always,
        ),
        core_route("/v1/chain/get_info", R::GetInfo, GetOrPost, Always),
        core_route(
            "/v1/chain/get_light_bootstrap",
            R::GetLightBootstrap,
            GetOrPost,
            Always,
        ),
        core_route(
            LIGHT_STREAM_INFO_PATH,
            R::GetLightStreamInfo,
            GetOrPost,
            LightStream,
        ),
        core_route(
            "/v1/chain/get_producer_schedule",
            R::GetProducerSchedule,
            GetOrPost,
            Always,
        ),
        core_route("/v1/chain/get_producers", R::GetProducers, PostOnly, Always),
        core_route("/v1/chain/get_raw_abi", R::GetRawAbi, PostOnly, Always),
        core_route("/v1/chain/get_raw_block", R::GetRawBlock, PostOnly, Always),
        core_route(
            "/v1/chain/get_raw_code_and_abi",
            R::GetRawCodeAndAbi,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_required_keys",
            R::GetRequiredKeys,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_table_by_scope",
            R::GetTableByScope,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_table_rows",
            R::GetTableRows,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/get_transaction_id",
            R::GetTransactionId,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/push_transaction",
            R::PushTransaction,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/push_transactions",
            R::PushTransactions,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/send_read_only_transaction",
            R::SendReadOnlyTransaction,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/send_transaction",
            R::SendTransaction,
            PostOnly,
            Always,
        ),
        core_route(
            "/v1/chain/send_transaction2",
            R::SendTransaction2,
            PostOnly,
            Always,
        ),
        core_route(
            SUPPORTED_APIS_PATH,
            R::NodeGetSupportedApis,
            GetOrPost,
            Always,
        ),
    ]
};

fn core_route_spec(path: &str) -> Option<&'static CoreChainRouteSpec> {
    CORE_CHAIN_ROUTES
        .binary_search_by(|spec| spec.path.cmp(path))
        .ok()
        .map(|idx| &CORE_CHAIN_ROUTES[idx])
}

/// Whether a module route adds a new path or overrides a core `/v1/chain/*` route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModuleRouteKind {
    /// A new route that must not collide with any core or other module route.
    Add,
    /// An explicitly declared override of the core `/v1/chain/*` route at the same path.
    Override,
}

impl ModuleRouteKind {
    /// Stable label used in route tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Override => "override",
        }
    }
}

/// Stateless module route handler. Errors are re-rendered by core into the canonical Spring
/// error envelope; success statuses outside `200..=299` are refused by core.
pub type ModuleRouteHandler = fn(&ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError>;

/// One route declared by a profile module.
#[derive(Clone, Copy)]
pub struct ModuleRoute {
    /// Canonical path (`/v1/chain/<name>` or `/v1/<profile_id>/<name>`, lowercase
    /// `[a-z0-9_]` segments, no trailing slash).
    pub path: &'static str,
    /// Accepted HTTP methods.
    pub methods: RouteMethods,
    /// New route or declared core override.
    pub kind: ModuleRouteKind,
    /// Stateless handler.
    pub handler: ModuleRouteHandler,
}

impl ModuleRoute {
    /// Declares a new route.
    #[must_use]
    pub const fn add(
        path: &'static str,
        methods: RouteMethods,
        handler: ModuleRouteHandler,
    ) -> Self {
        Self {
            path,
            methods,
            kind: ModuleRouteKind::Add,
            handler,
        }
    }

    /// Declares an explicit override of the core `/v1/chain/*` route at `path`.
    #[must_use]
    pub const fn override_core(
        path: &'static str,
        methods: RouteMethods,
        handler: ModuleRouteHandler,
    ) -> Self {
        Self {
            path,
            methods,
            kind: ModuleRouteKind::Override,
            handler,
        }
    }
}

impl fmt::Debug for ModuleRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleRoute")
            .field("path", &self.path)
            .field("methods", &self.methods)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Canonical Spring error classes a profile error rule may select. HTTP framing, server
/// availability and admin-plugin classes are deliberately absent.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpringErrorClass {
    ChainType,
    Abi,
    Transaction,
    TxNoAuths,
    ExpiredTx,
    TxExpTooFar,
    InvalidRefBlock,
    TxDuplicate,
    ActionValidate,
    AccountNameExists,
    EosioAssertMessage,
    EosioAssertCode,
    InlineActionTooBig,
    UnauthorizedRamUsageIncrease,
    ContractTableQuery,
    Wasm,
    RamUsageExceeded,
    TxNetUsageExceeded,
    TxCpuUsageExceeded,
    Deadline,
    TxDuplicateSig,
    TxIrrelevantSig,
    UnsatisfiedAuthorization,
    IrrelevantAuth,
    UnsupportedFeature,
}

impl SpringErrorClass {
    /// Builds the canonical [`SpringRpcError`] of this class carrying `detail` verbatim.
    #[must_use]
    pub fn into_error(self, detail: String) -> SpringRpcError {
        match self {
            Self::ChainType => SpringRpcError::ChainTypeException(detail),
            Self::Abi => SpringRpcError::AbiException(detail),
            Self::Transaction => SpringRpcError::TransactionException(detail),
            Self::TxNoAuths => SpringRpcError::TxNoAuths(detail),
            Self::ExpiredTx => SpringRpcError::ExpiredTxException(detail),
            Self::TxExpTooFar => SpringRpcError::TxExpTooFarException(detail),
            Self::InvalidRefBlock => SpringRpcError::InvalidRefBlockException(detail),
            Self::TxDuplicate => SpringRpcError::TxDuplicate(detail),
            Self::ActionValidate => SpringRpcError::ActionValidateException(detail),
            Self::AccountNameExists => SpringRpcError::AccountNameExistsException(detail),
            Self::EosioAssertMessage => SpringRpcError::EosioAssertMessageException(detail),
            Self::EosioAssertCode => SpringRpcError::EosioAssertCodeException(detail),
            Self::InlineActionTooBig => SpringRpcError::InlineActionTooBig(detail),
            Self::UnauthorizedRamUsageIncrease => {
                SpringRpcError::UnauthorizedRamUsageIncrease(detail)
            }
            Self::ContractTableQuery => SpringRpcError::ContractTableQueryException(detail),
            Self::Wasm => SpringRpcError::WasmException(detail),
            Self::RamUsageExceeded => SpringRpcError::RamUsageExceeded(detail),
            Self::TxNetUsageExceeded => SpringRpcError::TxNetUsageExceeded(detail),
            Self::TxCpuUsageExceeded => SpringRpcError::TxCpuUsageExceeded(detail),
            Self::Deadline => SpringRpcError::DeadlineException(detail),
            Self::TxDuplicateSig => SpringRpcError::TxDuplicateSig(detail),
            Self::TxIrrelevantSig => SpringRpcError::TxIrrelevantSig(detail),
            Self::UnsatisfiedAuthorization => SpringRpcError::UnsatisfiedAuthorization(detail),
            Self::IrrelevantAuth => SpringRpcError::IrrelevantAuthException(detail),
            Self::UnsupportedFeature => SpringRpcError::UnsupportedFeature(detail),
        }
    }
}

/// Stateless profile-scoped chain validation error rule.
///
/// Receives the validation reason with any `"block validation failed at height N: "` prefix
/// stripped. For non-trap validation errors on the active profile's chain, this rule runs
/// **before** core's Spring validation classifier so the profile can assign a canonical
/// [`SpringErrorClass`]; returning `None` (or panicking, which core catches) falls back to core's
/// Spring classification. Contract-originated `HostAbort` and WASM trap payloads are never
/// offered to profile rules, preserving core's anti-spoofing ordering.
pub type ChainErrorClassifier = fn(&str) -> Option<SpringErrorClass>;

/// Chain HTTP routes and error rules declared by a profile module
/// ([`crate::ProfileModule::http_routes`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProfileHttpRoutes {
    /// Declared routes (new routes and explicit core overrides).
    pub routes: &'static [ModuleRoute],
    /// Optional profile-scoped chain validation error rule.
    pub chain_error_classifier: Option<ChainErrorClassifier>,
}

impl ProfileHttpRoutes {
    /// No routes and no error rules (core's Spring behavior).
    pub const NONE: Self = Self {
        routes: &[],
        chain_error_classifier: None,
    };
}

/// Success response of a module route handler.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleRouteResponse {
    status: u16,
    body: Value,
}

impl ModuleRouteResponse {
    /// `200 OK` with a JSON body.
    #[must_use]
    pub const fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }

    /// Explicit success status (core refuses anything outside `200..=299`).
    #[must_use]
    pub const fn with_status(status: u16, body: Value) -> Self {
        Self { status, body }
    }

    /// HTTP status.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// JSON body.
    #[must_use]
    pub const fn body(&self) -> &Value {
        &self.body
    }
}

/// Core request context shared by core chain handlers and module handlers. Fields stay private
/// to the crate so module handlers never reach the node configuration.
#[derive(Clone, Copy)]
pub(crate) struct CoreDispatch<'a> {
    pub(crate) config: &'a HttpApiConfig,
    pub(crate) service: &'a dyn ChainApiService,
    pub(crate) is_post: bool,
    pub(crate) method: &'a str,
    pub(crate) method_tag: &'a str,
    pub(crate) path: &'a str,
    pub(crate) body: &'a [u8],
    pub(crate) cancel: &'a AtomicBool,
}

/// Request handed to a module route handler.
pub struct ModuleRouteRequest<'a> {
    profile_id: &'static str,
    route_path: &'static str,
    ctx: CoreDispatch<'a>,
}

impl fmt::Debug for ModuleRouteRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleRouteRequest")
            .field("profile_id", &self.profile_id)
            .field("path", &self.route_path)
            .field("method", &self.method())
            .field("body_len", &self.ctx.body.len())
            .finish()
    }
}

impl<'a> ModuleRouteRequest<'a> {
    /// Active profile id that registered this route.
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.profile_id
    }

    /// Canonical registered route path.
    #[must_use]
    pub const fn path(&self) -> &'static str {
        self.route_path
    }

    /// `"GET"` or `"POST"`.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        if self.ctx.is_post { "POST" } else { "GET" }
    }

    /// Request body (already bounded by core's `max_body_bytes`).
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.ctx.body
    }

    /// `true` once core has timed this request out; long handlers should stop early.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ctx.cancel.load(Ordering::Relaxed)
    }

    /// Curated read-only chain view (the same budgeted service core read routes use).
    #[must_use]
    pub fn chain(&self) -> ModuleChainView<'a> {
        ModuleChainView {
            service: self.ctx.service,
        }
    }

    /// Runs the **core** handler of a core `/v1/chain/*` route with `body`, under this request's
    /// method, cancel flag, core gates and core checks (for example the core transaction push
    /// path). Enforces `body.len() <= max_body_bytes` (returning HTTP `413` if exceeded).
    /// Producer, HA, node and module routes are never reachable through this call.
    pub fn invoke_core_chain_route(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Value), ApiError> {
        let max_bytes = self.ctx.config.max_body_bytes;
        if body.len() > max_bytes {
            return Err(ApiError::Spring(SpringRpcError::InvalidHttpRequest {
                http_code: 413,
                detail: format!("HTTP request body exceeded hard limit of {max_bytes} bytes"),
            }));
        }
        let spec = core_route_spec(path)
            .filter(|spec| spec.route != CoreChainRoute::NodeGetSupportedApis)
            .ok_or_else(|| ApiError::NotFound(format!("unknown core chain route '{path}'")))?;
        let ctx = CoreDispatch {
            path: spec.path,
            method_tag: spec.path,
            body,
            ..self.ctx
        };
        crate::http_api::dispatch_core_chain_route(spec, &ctx)
    }
}

/// Curated read-only chain queries available to module route handlers.
#[derive(Clone, Copy)]
pub struct ModuleChainView<'a> {
    service: &'a dyn ChainApiService,
}

impl fmt::Debug for ModuleChainView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleChainView").finish_non_exhaustive()
    }
}

impl ModuleChainView<'_> {
    /// Chain timing specification.
    #[must_use]
    pub fn timing_spec(&self) -> TimingSpec {
        self.service.timing_spec()
    }

    /// Head, LIB and resource limits (as `/v1/chain/get_info`).
    pub fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        self.service.get_info()
    }

    /// Signed block by height or id.
    pub fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        self.service.get_signed_block(lookup)
    }

    /// Account metadata, resources and permissions.
    pub fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        self.service.get_account(account)
    }

    /// Raw binary ABI of `account`.
    pub fn get_abi_bytes(&self, account: Name) -> Result<Vec<u8>, ApiError> {
        self.service.get_abi_bytes(account)
    }

    /// Deployed code hash of `account`.
    pub fn get_code_hash(&self, account: Name) -> Result<Checksum256, ApiError> {
        self.service.get_code_hash(account)
    }
}

/// Module route resolved by the registry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleRouteEntry {
    pub(crate) profile_id: &'static str,
    pub(crate) route: ModuleRoute,
}

/// Dispatch target of a registered path.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RouteTarget {
    Core(&'static CoreChainRouteSpec),
    Module(ModuleRouteEntry),
}

#[derive(Debug, Clone, Copy)]
struct RouteEntry {
    path: &'static str,
    target: RouteTarget,
}

/// Owner of one registered route in [`ChainRouteRegistry::route_table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RouteOwner {
    /// Core built-in route.
    Core,
    /// Profile module route (new route or declared override).
    Profile {
        /// Declaring profile id.
        profile_id: &'static str,
        /// New route or declared override.
        kind: ModuleRouteKind,
    },
}

/// One row of the immutable route table, for inspection and parity tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteTableEntry {
    /// Canonical path.
    pub path: &'static str,
    /// Accepted methods.
    pub methods: RouteMethods,
    /// Core gate (`Always` for module routes).
    pub gate: CoreRouteGate,
    /// Route owner.
    pub owner: RouteOwner,
}

/// A declared override active under the selected profile (logged in the startup banner).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclaredRouteOverride {
    /// Declaring profile id.
    pub profile_id: &'static str,
    /// Overridden core path.
    pub path: &'static str,
    /// Methods accepted by the override.
    pub methods: RouteMethods,
}

/// Startup refusal raised while validating module route declarations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouteRegistryError {
    /// Route targets (or shadows) a reserved core/admin/producer/observability prefix.
    #[error(
        "profile '{profile_id}' may not register, override or shadow reserved route prefix '{reserved}' (declared path {path:?})"
    )]
    ReservedRoute {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
        /// Reserved prefix it targets.
        reserved: &'static str,
    },
    /// Route claims a reserved `/v1/<namespace>/` segment.
    #[error(
        "profile '{profile_id}' may not register routes under reserved namespace '/v1/{namespace}/' (declared path {path:?})"
    )]
    ReservedNamespace {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
        /// Reserved namespace.
        namespace: &'static str,
    },
    /// Path is not in canonical form (lowercase `[a-z0-9_]` segments, no trailing slash, no
    /// percent-encoding or dot segments).
    #[error("profile '{profile_id}' declared non-canonical route path {path:?}: {reason}")]
    NonCanonicalPath {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
        /// Grammar violation.
        reason: &'static str,
    },
    /// Path lies outside `/v1/chain/*` and `/v1/<profile_id>/*`.
    #[error(
        "profile '{profile_id}' may only register routes under '/v1/chain/' or '/v1/{profile_id}/' (declared path {path:?})"
    )]
    DisallowedNamespace {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
    },
    /// New route collides with a core route without a declared override.
    #[error(
        "profile '{profile_id}' route {path:?} collides with a core route; overriding it requires an explicit override declaration"
    )]
    UndeclaredCoreCollision {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
    },
    /// Declared override does not name a core `/v1/chain/*` route.
    #[error(
        "profile '{profile_id}' declared an override of {path:?}, which is not a core /v1/chain route"
    )]
    OverrideTargetNotCore {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
    },
    /// Declared override targets a core route gated by node configuration.
    #[error("profile '{profile_id}' may not override config-gated core route {path:?}")]
    OverrideGatedCoreRoute {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
    },
    /// The same module declared one path twice.
    #[error("profile '{profile_id}' declared route {path:?} more than once")]
    DuplicateModuleRoute {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared path.
        path: &'static str,
    },
    /// Two modules declared the same new route.
    #[error(
        "route {path:?} is declared by both profile '{first_profile}' and profile '{second_profile}'"
    )]
    ModuleRouteCollision {
        /// Colliding path.
        path: &'static str,
        /// First declaring profile.
        first_profile: &'static str,
        /// Second declaring profile.
        second_profile: &'static str,
    },
    /// Module declared too many routes.
    #[error("profile '{profile_id}' declared {count} routes (maximum {max})")]
    TooManyRoutes {
        /// Declaring profile.
        profile_id: &'static str,
        /// Declared count.
        count: usize,
        /// Maximum allowed.
        max: usize,
    },
    /// The active profile handle is not part of the startup profile registry.
    #[error("resolved profile '{profile_id}' is not registered in the startup profile registry")]
    UnknownActiveProfile {
        /// Active profile id.
        profile_id: &'static str,
    },
}

/// Immutable startup chain HTTP route and error-mapping registry.
pub struct ChainRouteRegistry {
    profile_id: &'static str,
    entries: Vec<RouteEntry>,
    base_supported_apis: Vec<&'static str>,
    overrides: Vec<DeclaredRouteOverride>,
    chain_error_classifier: Option<ChainErrorClassifier>,
}

impl fmt::Debug for ChainRouteRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainRouteRegistry")
            .field("profile_id", &self.profile_id)
            .field("routes", &self.entries.len())
            .field("overrides", &self.overrides)
            .field("chain_error_rules", &self.chain_error_classifier.is_some())
            .finish()
    }
}

impl ChainRouteRegistry {
    /// Core's built-in Spring registry: today's exact routes, listing and error classification.
    #[must_use]
    pub fn spring() -> Arc<Self> {
        static SPRING: OnceLock<Arc<ChainRouteRegistry>> = OnceLock::new();
        Arc::clone(SPRING.get_or_init(|| {
            Arc::new(Self::assemble(
                antelope_primitives::SPRING_PROFILE_ID,
                &[],
                None,
            ))
        }))
    }

    /// Validates every compiled-in module's route declarations (fail closed) and builds the
    /// registry for the `active` profile. Spring always yields [`Self::spring`]'s exact table.
    pub fn build(
        profiles: &ProfileRegistry<'_>,
        active: ResolvedProfile,
    ) -> Result<Self, RouteRegistryError> {
        let mut active_routes: Option<ProfileHttpRoutes> = None;
        let mut added_by: Vec<(&'static str, &'static str)> = Vec::new();
        for (resolved, module) in profiles.modules() {
            let profile_id = resolved.profile_id();
            let routes = if resolved.is_spring() {
                ProfileHttpRoutes::NONE
            } else {
                module.http_routes()
            };
            validate_profile_routes(profile_id, &routes)?;
            for route in routes.routes {
                if route.kind != ModuleRouteKind::Add {
                    continue;
                }
                if let Some(&(_, first)) = added_by.iter().find(|(path, _)| *path == route.path) {
                    return Err(RouteRegistryError::ModuleRouteCollision {
                        path: route.path,
                        first_profile: first,
                        second_profile: profile_id,
                    });
                }
                added_by.push((route.path, profile_id));
            }
            if resolved == active {
                active_routes = Some(routes);
            }
        }
        let routes = active_routes.ok_or(RouteRegistryError::UnknownActiveProfile {
            profile_id: active.profile_id(),
        })?;
        Ok(Self::assemble(
            active.profile_id(),
            routes.routes,
            routes.chain_error_classifier,
        ))
    }

    fn assemble(
        profile_id: &'static str,
        module_routes: &'static [ModuleRoute],
        chain_error_classifier: Option<ChainErrorClassifier>,
    ) -> Self {
        let mut entries: Vec<RouteEntry> = CORE_CHAIN_ROUTES
            .iter()
            .map(|spec| RouteEntry {
                path: spec.path,
                target: RouteTarget::Core(spec),
            })
            .collect();
        let mut overrides = Vec::new();
        for route in module_routes {
            let target = RouteTarget::Module(ModuleRouteEntry {
                profile_id,
                route: *route,
            });
            match entries.binary_search_by(|e| e.path.cmp(route.path)) {
                Ok(idx) => {
                    entries[idx].target = target;
                    overrides.push(DeclaredRouteOverride {
                        profile_id,
                        path: route.path,
                        methods: route.methods,
                    });
                }
                Err(idx) => entries.insert(
                    idx,
                    RouteEntry {
                        path: route.path,
                        target,
                    },
                ),
            }
        }

        // Exactly today's base listing: always-on core chain routes, the light stream discovery
        // route (dropped per request when unsupported) and the core node route, plus the active
        // profile's new routes. Config-gated account queries are inserted per request.
        let mut base_supported_apis: Vec<&'static str> = CORE_CHAIN_ROUTES
            .iter()
            .filter(|spec| spec.gate != CoreRouteGate::AccountQueries)
            .map(|spec| spec.path)
            .chain(
                module_routes
                    .iter()
                    .filter(|route| route.kind == ModuleRouteKind::Add)
                    .map(|route| route.path),
            )
            .collect();
        base_supported_apis.sort_unstable();
        base_supported_apis.dedup();

        Self {
            profile_id,
            entries,
            base_supported_apis,
            overrides,
            chain_error_classifier,
        }
    }

    /// Active profile id this registry was built for.
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.profile_id
    }

    /// Immutable route table snapshot, sorted by path.
    #[must_use]
    pub fn route_table(&self) -> Vec<RouteTableEntry> {
        self.entries
            .iter()
            .map(|entry| match entry.target {
                RouteTarget::Core(spec) => RouteTableEntry {
                    path: entry.path,
                    methods: spec.methods,
                    gate: spec.gate,
                    owner: RouteOwner::Core,
                },
                RouteTarget::Module(m) => RouteTableEntry {
                    path: entry.path,
                    methods: m.route.methods,
                    gate: CoreRouteGate::Always,
                    owner: RouteOwner::Profile {
                        profile_id: m.profile_id,
                        kind: m.route.kind,
                    },
                },
            })
            .collect()
    }

    /// Declared overrides active under the selected profile.
    #[must_use]
    pub fn declared_overrides(&self) -> &[DeclaredRouteOverride] {
        &self.overrides
    }

    /// Sorted base `/v1/node/get_supported_apis` listing before per-request config gates.
    #[must_use]
    pub fn base_supported_apis(&self) -> &[&'static str] {
        &self.base_supported_apis
    }

    /// Returns `true` iff the active profile registered a chain validation error rule.
    #[must_use]
    pub const fn has_chain_error_rules(&self) -> bool {
        self.chain_error_classifier.is_some()
    }

    /// Emits one `tracing::info!` line per active module route (declared overrides first), naming
    /// the profile and path. Spring emits nothing.
    pub fn log_startup_banner(&self) {
        for ov in &self.overrides {
            tracing::info!(
                target: "node",
                profile = ov.profile_id,
                path = ov.path,
                methods = ov.methods.as_str(),
                "HTTP ROUTE OVERRIDE profile={} path={} methods={}",
                ov.profile_id,
                ov.path,
                ov.methods.as_str(),
            );
        }
        for entry in &self.entries {
            if let RouteTarget::Module(m) = entry.target
                && m.route.kind == ModuleRouteKind::Add
            {
                tracing::info!(
                    target: "node",
                    profile = m.profile_id,
                    path = entry.path,
                    methods = m.route.methods.as_str(),
                    "HTTP ROUTE ADD profile={} path={} methods={}",
                    m.profile_id,
                    entry.path,
                    m.route.methods.as_str(),
                );
            }
        }
        if self.chain_error_classifier.is_some() {
            tracing::info!(
                target: "node",
                profile = self.profile_id,
                "HTTP ERROR RULES profile={} (chain validation errors)",
                self.profile_id,
            );
        }
    }

    /// Resolves a request path (trailing slashes already trimmed) by exact byte comparison.
    #[inline]
    pub(crate) fn lookup(&self, normalized: &str) -> Option<RouteTarget> {
        self.entries
            .binary_search_by(|e| e.path.cmp(normalized))
            .ok()
            .map(|idx| self.entries[idx].target)
    }

    /// Activates this registry's chain error rule on the current worker thread for one request.
    /// Returns `None` (and touches nothing) when the profile has no rule, as on Spring.
    ///
    /// **Threading invariant:** HTTP request dispatch is strictly synchronous inside
    /// `tokio::task::spawn_blocking` (there is never an `.await` between entering and dropping
    /// this guard), so the thread-local classifier is always scoped to a single request on the
    /// executing blocking thread and restored on drop.
    #[inline]
    pub(crate) fn enter_error_scope(&self) -> Option<ErrorRuleScope> {
        let classifier = self.chain_error_classifier?;
        let prev = ACTIVE_CHAIN_ERROR_CLASSIFIER.with(|c| c.replace(Some(classifier)));
        Some(ErrorRuleScope { prev })
    }
}

/// Validates one module's route declarations in isolation (grammar, reserved prefixes, allowed
/// namespaces, core collisions and duplicates).
pub fn validate_profile_routes(
    profile_id: &'static str,
    routes: &ProfileHttpRoutes,
) -> Result<(), RouteRegistryError> {
    if routes.routes.len() > MAX_MODULE_ROUTES {
        return Err(RouteRegistryError::TooManyRoutes {
            profile_id,
            count: routes.routes.len(),
            max: MAX_MODULE_ROUTES,
        });
    }
    for (idx, route) in routes.routes.iter().enumerate() {
        validate_route(profile_id, route)?;
        if routes.routes[..idx].iter().any(|r| r.path == route.path) {
            return Err(RouteRegistryError::DuplicateModuleRoute {
                profile_id,
                path: route.path,
            });
        }
    }
    Ok(())
}

fn validate_route(profile_id: &'static str, route: &ModuleRoute) -> Result<(), RouteRegistryError> {
    let path = route.path;

    // 1. Reserved prefixes, checked on a folded form (percent-decoded, case-folded, backslashes
    //    and dot segments resolved, slashes collapsed) so every shadowing spelling is named.
    let folded = fold_path(path);
    if let Some(reserved) = RESERVED_ROUTE_PREFIXES
        .iter()
        .copied()
        .find(|prefix| has_path_prefix(&folded, prefix))
    {
        return Err(RouteRegistryError::ReservedRoute {
            profile_id,
            path,
            reserved,
        });
    }

    // 2. Canonical grammar: request routing matches byte-for-byte, so only the canonical
    //    spelling can ever be registered.
    let non_canonical = |reason| RouteRegistryError::NonCanonicalPath {
        profile_id,
        path,
        reason,
    };
    if path.len() > MAX_MODULE_ROUTE_PATH_BYTES {
        return Err(non_canonical("path exceeds 128 bytes"));
    }
    let Some(rest) = path.strip_prefix("/v1/") else {
        return Err(non_canonical("path must start with '/v1/'"));
    };
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.len() < 2 {
        return Err(non_canonical("path must be '/v1/<namespace>/<name>'"));
    }
    for seg in &segments {
        if seg.is_empty() {
            return Err(non_canonical(
                "empty path segment (trailing or repeated '/')",
            ));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(non_canonical(
                "segments must be lowercase [a-z0-9_] (no percent-encoding, dot segments or other characters)",
            ));
        }
    }

    // 3. Namespace: `/v1/chain/*` or the module's own `/v1/<profile_id>/*`.
    let namespace = segments[0];
    if let Some(reserved) = RESERVED_ROUTE_NAMESPACES
        .iter()
        .copied()
        .find(|ns| *ns == namespace)
    {
        return Err(RouteRegistryError::ReservedNamespace {
            profile_id,
            path,
            namespace: reserved,
        });
    }
    let own_namespace = namespace == profile_id && namespace != CHAIN_NAMESPACE;
    if namespace != CHAIN_NAMESPACE && !own_namespace {
        return Err(RouteRegistryError::DisallowedNamespace { profile_id, path });
    }

    // 4. Core collisions: a core path is reachable only through a declared override, and only
    //    always-on core `/v1/chain/*` routes may be overridden.
    let core_spec = core_route_spec(path);
    match route.kind {
        ModuleRouteKind::Add => {
            if core_spec.is_some() {
                return Err(RouteRegistryError::UndeclaredCoreCollision { profile_id, path });
            }
        }
        ModuleRouteKind::Override => {
            let Some(spec) = core_spec.filter(|_| namespace == CHAIN_NAMESPACE) else {
                return Err(RouteRegistryError::OverrideTargetNotCore { profile_id, path });
            };
            if spec.gate != CoreRouteGate::Always {
                return Err(RouteRegistryError::OverrideGatedCoreRoute { profile_id, path });
            }
        }
    }
    Ok(())
}

fn has_path_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Folds a declared path for reserved-prefix detection only (never used for routing).
fn fold_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    for _ in 0..4 {
        let decoded = percent_decode_lossy(&s);
        if decoded == s {
            break;
        }
        s = decoded;
    }
    let lower = s.to_ascii_lowercase();
    let mut out: Vec<&str> = Vec::new();
    for seg in lower.split('/') {
        match seg.trim_matches(|c: char| c.is_ascii_whitespace() || c == ';') {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut folded = String::with_capacity(lower.len() + 1);
    for seg in out {
        folded.push('/');
        folded.push_str(seg);
    }
    if folded.is_empty() {
        folded.push('/');
    }
    folded
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push(hi << 4 | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

thread_local! {
    static ACTIVE_CHAIN_ERROR_CLASSIFIER: Cell<Option<ChainErrorClassifier>> = const { Cell::new(None) };
}

/// Restores the previous per-thread chain error rule when one request finishes.
pub(crate) struct ErrorRuleScope {
    prev: Option<ChainErrorClassifier>,
}

impl Drop for ErrorRuleScope {
    fn drop(&mut self) {
        ACTIVE_CHAIN_ERROR_CLASSIFIER.with(|c| c.set(self.prev));
    }
}

/// Applies the active profile's chain validation error rule, if any. Contract-originated trap
/// payloads are never offered to profile rules, so core's anti-spoofing order holds.
pub(crate) fn classify_validation_with_active_profile(raw: &str) -> Option<SpringRpcError> {
    let classifier = ACTIVE_CHAIN_ERROR_CLASSIFIER.with(Cell::get)?;
    let trimmed = crate::http_api::strip_validation_failed_prefix(raw);
    if crate::http_api::extract_host_abort_message(trimmed).is_some()
        || trimmed.starts_with("WASM trap on ")
    {
        return None;
    }
    catch_unwind(AssertUnwindSafe(|| classifier(trimmed)))
        .ok()
        .flatten()
        .map(|class| class.into_error(raw.to_owned()))
}

/// Runs a module route handler behind core's method check, panic isolation and response
/// validation.
pub(crate) fn run_module_route(
    entry: ModuleRouteEntry,
    ctx: &CoreDispatch<'_>,
) -> Result<(u16, Value), ApiError> {
    if !entry.route.methods.allows(ctx.is_post) {
        let required = if ctx.is_post { "GET" } else { "POST" };
        return Err(ApiError::Spring(SpringRpcError::InvalidHttpRequest {
            http_code: 405,
            detail: format!(
                "endpoint '{}' requires {required}, got '{}'",
                ctx.method_tag, ctx.method
            ),
        }));
    }
    let req = ModuleRouteRequest {
        profile_id: entry.profile_id,
        route_path: entry.route.path,
        ctx: *ctx,
    };
    let handler = entry.route.handler;
    match catch_unwind(AssertUnwindSafe(|| handler(&req))) {
        Ok(Ok(resp)) if (200..=299).contains(&resp.status) => Ok((resp.status, resp.body)),
        Ok(Ok(_)) => Err(ApiError::Internal(
            "profile route handler returned an invalid HTTP status".into(),
        )),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(ApiError::Internal("profile route handler failed".into())),
    }
}

/// Re-validates an error envelope produced for a module route so it is the canonical Spring
/// envelope: a valid error status, `file == "antelope_node"`, `line_number == 0`, the core
/// method tag and a bounded detail.
pub(crate) fn sanitize_module_error_response(
    status: u16,
    mut resp: SpringErrorResponse,
    method_tag: &str,
) -> (u16, SpringErrorResponse) {
    if !(400..=599).contains(&status) || resp.code != status {
        return SpringRpcError::ChainException("profile route handler failed".into())
            .to_spring_response(method_tag);
    }
    for detail in &mut resp.error.details {
        "antelope_node".clone_into(&mut detail.file);
        detail.line_number = 0;
        method_tag.clone_into(&mut detail.method);
        if detail.message.len() > MAX_MODULE_ERROR_DETAIL_BYTES {
            let mut cut = MAX_MODULE_ERROR_DETAIL_BYTES;
            while !detail.message.is_char_boundary(cut) {
                cut -= 1;
            }
            detail.message.truncate(cut);
        }
    }
    (status, resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noop(_: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
        Ok(ModuleRouteResponse::ok(Value::Null))
    }

    #[test]
    fn core_table_is_strictly_sorted_and_matches_spring_listing() {
        assert!(
            CORE_CHAIN_ROUTES.windows(2).all(|w| w[0].path < w[1].path),
            "CORE_CHAIN_ROUTES must stay strictly sorted"
        );
        let spring = ChainRouteRegistry::spring();
        assert!(spring.base_supported_apis().windows(2).all(|w| w[0] < w[1]));
        assert!(spring.declared_overrides().is_empty());
        assert!(!spring.has_chain_error_rules());
        assert!(spring.enter_error_scope().is_none());
        assert_eq!(spring.base_supported_apis().len(), 35);
        assert!(!spring.base_supported_apis().contains(&ACCOUNT_QUERIES_PATH));
        assert!(
            spring
                .base_supported_apis()
                .contains(&LIGHT_STREAM_INFO_PATH)
        );
        assert!(
            spring
                .route_table()
                .iter()
                .all(|row| row.owner == RouteOwner::Core)
        );
    }

    #[test]
    fn spring_base_listing_equals_former_hard_coded_list() {
        // Exact former `BASE_SUPPORTED_APIS` literal (pre-registry `http_api.rs:3053-3089`).
        const FORMER_BASE_SUPPORTED_APIS: &[&str] = &[
            "/v1/chain/abi_bin_to_json",
            "/v1/chain/abi_json_to_bin",
            "/v1/chain/compute_transaction",
            "/v1/chain/get_abi",
            "/v1/chain/get_account",
            "/v1/chain/get_action_proof",
            "/v1/chain/get_activated_protocol_features",
            "/v1/chain/get_block",
            "/v1/chain/get_block_header",
            "/v1/chain/get_block_header_state",
            "/v1/chain/get_block_info",
            "/v1/chain/get_code",
            "/v1/chain/get_code_hash",
            "/v1/chain/get_consensus_parameters",
            "/v1/chain/get_currency_balance",
            "/v1/chain/get_currency_stats",
            "/v1/chain/get_finalizer_info",
            "/v1/chain/get_info",
            "/v1/chain/get_light_bootstrap",
            "/v1/chain/get_light_stream_info",
            "/v1/chain/get_producer_schedule",
            "/v1/chain/get_producers",
            "/v1/chain/get_raw_abi",
            "/v1/chain/get_raw_block",
            "/v1/chain/get_raw_code_and_abi",
            "/v1/chain/get_required_keys",
            "/v1/chain/get_table_by_scope",
            "/v1/chain/get_table_rows",
            "/v1/chain/get_transaction_id",
            "/v1/chain/push_transaction",
            "/v1/chain/push_transactions",
            "/v1/chain/send_read_only_transaction",
            "/v1/chain/send_transaction",
            "/v1/chain/send_transaction2",
            "/v1/node/get_supported_apis",
        ];
        assert_eq!(
            ChainRouteRegistry::spring().base_supported_apis(),
            FORMER_BASE_SUPPORTED_APIS
        );
    }

    #[test]
    fn shadowing_spellings_fold_onto_reserved_prefixes() {
        for raw in [
            "/healthz",
            "/HEALTHZ/",
            "/metrics/x",
            "/api/snapshot",
            "/v1/Producer/pause",
            "/v1/%70roducer/pause",
            "/v1/%2570roducer/pause",
            "/v1/chain/../producer/pause",
            "/v1/chain/./../ha/status",
            "//v1//node/get_supported_apis",
            "\\v1\\monitor\\x",
            "/v1/node;/get_supported_apis",
        ] {
            let folded = fold_path(raw);
            assert!(
                RESERVED_ROUTE_PREFIXES
                    .iter()
                    .any(|p| has_path_prefix(&folded, p)),
                "{raw:?} folded to {folded:?}"
            );
        }
        assert!(!has_path_prefix("/v1/nodes/x", "/v1/node"));
        assert!(!has_path_prefix("/apix", "/api"));
    }

    #[test]
    fn validate_route_rules() {
        let ok = [
            ModuleRoute::add("/v1/chain/new_thing", RouteMethods::PostOnly, noop),
            ModuleRoute::add("/v1/test_v0/status", RouteMethods::GetOnly, noop),
            ModuleRoute::override_core("/v1/chain/get_info", RouteMethods::GetOrPost, noop),
        ];
        for r in &ok {
            validate_route("test_v0", r).unwrap();
        }
        let bad = [
            (
                ModuleRoute::add("/v1/chain/get_info", RouteMethods::PostOnly, noop),
                "core",
            ),
            (
                ModuleRoute::add("/v1/chain/get_info/", RouteMethods::GetOrPost, noop),
                "canon",
            ),
            (
                ModuleRoute::add("/v1/chain/GET_INFO", RouteMethods::GetOrPost, noop),
                "canon",
            ),
            (
                ModuleRoute::add("/v1/other/x", RouteMethods::GetOrPost, noop),
                "ns",
            ),
            (
                ModuleRoute::add("/v2/chain/x", RouteMethods::GetOrPost, noop),
                "canon",
            ),
            (
                ModuleRoute::add("/v1/net/x", RouteMethods::GetOrPost, noop),
                "rns",
            ),
            (
                ModuleRoute::override_core("/v1/chain/nope", RouteMethods::GetOrPost, noop),
                "ovr",
            ),
            (
                ModuleRoute::override_core(ACCOUNT_QUERIES_PATH, RouteMethods::PostOnly, noop),
                "gated",
            ),
            (
                ModuleRoute::override_core(SUPPORTED_APIS_PATH, RouteMethods::GetOrPost, noop),
                "reserved",
            ),
        ];
        for (r, tag) in &bad {
            let err = validate_route("test_v0", r).expect_err(tag);
            let matched = matches!(
                (tag, &err),
                (&"core", RouteRegistryError::UndeclaredCoreCollision { .. })
                    | (&"canon", RouteRegistryError::NonCanonicalPath { .. })
                    | (&"ns", RouteRegistryError::DisallowedNamespace { .. })
                    | (&"rns", RouteRegistryError::ReservedNamespace { .. })
                    | (&"ovr", RouteRegistryError::OverrideTargetNotCore { .. })
                    | (&"gated", RouteRegistryError::OverrideGatedCoreRoute { .. })
                    | (&"reserved", RouteRegistryError::ReservedRoute { .. })
            );
            assert!(matched, "{tag}: {err}");
        }
    }

    #[test]
    fn error_scope_is_restored_after_each_request() {
        fn rule(raw: &str) -> Option<SpringErrorClass> {
            raw.contains("needle")
                .then_some(SpringErrorClass::UnsupportedFeature)
        }
        let registry = ChainRouteRegistry::assemble("test_v0", &[], Some(rule));
        assert!(classify_validation_with_active_profile("needle").is_none());
        {
            let _scope = registry.enter_error_scope().expect("scope");
            assert_eq!(
                classify_validation_with_active_profile("needle here"),
                Some(SpringRpcError::UnsupportedFeature("needle here".into()))
            );
            // Contract payloads keep core's anti-spoofing classification.
            assert!(
                classify_validation_with_active_profile(
                    "WASM trap on a <= b::c: HostAbort { message: \"needle\" }"
                )
                .is_none()
            );
        }
        assert!(classify_validation_with_active_profile("needle").is_none());
    }

    #[test]
    fn panicking_error_classifier_falls_back_to_core_without_crashing() {
        fn panicking_rule(_raw: &str) -> Option<SpringErrorClass> {
            panic!("classifier bug must not crash HTTP worker");
        }
        let registry = ChainRouteRegistry::assemble("test_v0", &[], Some(panicking_rule));
        let _scope = registry.enter_error_scope().expect("scope");
        assert!(classify_validation_with_active_profile("some validation error").is_none());
    }
}
