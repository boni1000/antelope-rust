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
//!   the startup banner (including profile id, module name, and module version). Protected
//!   transaction intake routes (`push_transaction`, `push_transactions`, `send_transaction`,
//!   `send_transaction2`, `compute_transaction`, `send_read_only_transaction`) and config-gated
//!   core routes can never be overridden. Any undeclared collision (with a core route or between
//!   two modules) fails startup closed.
//! - Core access checks (HTTP framing, body/header caps, smuggling guards, CORS/`OPTIONS`,
//!   concurrency semaphore, request timeout/cancel, verb validation, producer/HA loopback and
//!   Bearer checks) all run in core code **before** registry dispatch; module routes cannot opt
//!   out of any of them.
//! - **Cooperative handler time bound:** core enforces `HttpApiConfig::request_timeout` at the
//!   connection layer (answering HTTP `408`, setting the request's cancel flag, and retaining the
//!   concurrency permit until the worker returns). Because blocking handlers run synchronously on
//!   `tokio::task::spawn_blocking`, cancellation is **cooperative**: handlers must check
//!   [`ModuleRouteRequest::is_cancelled`] (and core re-checks cancellation and the outer deadline
//!   before every delegation or chain read).
//! - **Core-bounded module responses & call fan-out:** encoded module JSON responses are checked
//!   against `HttpApiConfig::max_module_response_bytes` (default
//!   [`DEFAULT_HTTP_MAX_MODULE_RESPONSE_BYTES`]) before any bytes are written; over-cap responses
//!   are discarded and replaced with HTTP `500` and a fixed safe error body. Delegation via
//!   [`ModuleRouteRequest::invoke_core_chain_route`] allows read-only core chain routes by
//!   default (capped at [`MAX_MODULE_READ_CALLS_PER_REQUEST`] total chain reads per request across
//!   both [`ModuleChainView`] and `invoke_core_chain_route`); single-transaction intake routes
//!   require explicit opt-in via [`ModuleRoute::with_intake_delegation`] (logged in the startup
//!   banner) and are capped at [`MAX_MODULE_INTAKE_CALLS_PER_REQUEST`] (`1`) call per request
//!   under the outer request's deadline, cancellation, and concurrency/accounting context.
//! - Module handlers are stateless `fn` pointers receiving only the request body, a curated
//!   read-only chain view ([`ModuleChainView`], pairing every state read with its observed
//!   `block_num` because two reads in one handler may observe different head blocks) and guarded
//!   core `/v1/chain/*` delegation; never the node configuration, request headers, Bearer tokens
//!   or another request's context. Their responses and errors are re-rendered by core into the
//!   canonical Spring error envelope.
//! - Profile-scoped error mapping ([`AssertionCodeMapper`]) applies **strictly to numeric
//!   contract `eosio_assert_code` failures** (`HostAbort { message: "assertion failure with error
//!   code: <u64>" }` or its direct unwrapped form), mapping only to the closed safe HTTP status
//!   allowlist ([`AssertionHttpStatus`]: `400`, `404`, `409`, `422`, `500`) with a message
//!   bounded to [`MAX_MODULE_ERROR_DETAIL_BYTES`]. Contract `eosio_assert` / `eosio_assert_message`
//!   aborts, non-assertion `HostAbort`s, WASM traps, and all core error classes (auth, rate limit,
//!   overload, deadlines, internal) are never offered to module mappers and cannot be altered.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use antelope_chain::{AccountQueryInfo, ChainInfoSnapshot};
use antelope_primitives::{
    Checksum256, Name, SPRING_MODULE_NAME, SPRING_MODULE_VERSION, SPRING_PROFILE_ID, SignedBlock,
    TimingSpec,
};
use serde_json::Value;
use thiserror::Error;

use crate::http_api::{
    ApiError, BlockLookup, ChainApiService, HttpApiConfig, SpringErrorResponse, SpringRpcError,
    current_request_context,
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

/// Default hard upper bound on encoded JSON response bytes produced by a module HTTP route
/// handler (`4 MiB`). Over-cap responses are discarded before any bytes are written and answered
/// with HTTP `500` and [`MODULE_RESPONSE_TOO_LARGE_MESSAGE`].
pub const DEFAULT_HTTP_MAX_MODULE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Fixed safe error message emitted when a module route handler's encoded JSON response exceeds
/// `HttpApiConfig::max_module_response_bytes`.
pub const MODULE_RESPONSE_TOO_LARGE_MESSAGE: &str =
    "profile route handler response exceeded size limit";

/// Maximum number of core transaction intake delegations one module HTTP request may perform via
/// [`ModuleRouteRequest::invoke_core_chain_route`].
pub const MAX_MODULE_INTAKE_CALLS_PER_REQUEST: usize = 1;

/// Maximum number of chain state reads one module HTTP request may perform across
/// [`ModuleChainView`] and read-only [`ModuleRouteRequest::invoke_core_chain_route`] calls.
pub const MAX_MODULE_READ_CALLS_PER_REQUEST: usize = 16;

const CHAIN_NAMESPACE: &str = "chain";
const SUPPORTED_APIS_PATH: &str = "/v1/node/get_supported_apis";
const LIGHT_STREAM_INFO_PATH: &str = "/v1/chain/get_light_stream_info";
const ACCOUNT_QUERIES_PATH: &str = "/v1/chain/get_accounts_by_authorizers";
const TRANSACTION_FINALITY_STATUS_PATH: &str = "/v1/chain/get_transaction_status";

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
    /// Served only when `transaction_finality_status_max_storage_size_gb > 0`
    /// (Spring `get_transaction_status`).
    TransactionFinalityStatus,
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
    GetTransactionStatus,
    PushTransaction,
    PushTransactions,
    SendReadOnlyTransaction,
    SendTransaction,
    SendTransaction2,
    NodeGetSupportedApis,
}

impl CoreChainRoute {
    /// Returns `true` iff this route is a protected transaction intake endpoint that profile
    /// modules may never override at startup (`push_transaction`, `push_transactions`,
    /// `send_transaction`, `send_transaction2`, `compute_transaction`,
    /// `send_read_only_transaction`).
    #[must_use]
    pub const fn is_intake_route(self) -> bool {
        matches!(
            self,
            Self::PushTransaction
                | Self::PushTransactions
                | Self::SendTransaction
                | Self::SendTransaction2
                | Self::ComputeTransaction
                | Self::SendReadOnlyTransaction
        )
    }

    /// Returns `true` iff this route is a single-transaction intake endpoint that a module route
    /// may delegate to at most once per request when it explicitly opts in via
    /// [`ModuleRoute::with_intake_delegation`].
    ///
    /// Batch `/v1/chain/push_transactions` is deliberately excluded so a single module HTTP
    /// request cannot fan out a batch of up to 1,000 transactions behind one intake call.
    #[must_use]
    pub const fn is_delegatable_intake_route(self) -> bool {
        matches!(
            self,
            Self::PushTransaction
                | Self::SendTransaction
                | Self::SendTransaction2
                | Self::ComputeTransaction
                | Self::SendReadOnlyTransaction
        )
    }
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
    use CoreRouteGate::{AccountQueries, Always, LightStream, TransactionFinalityStatus};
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
            TRANSACTION_FINALITY_STATUS_PATH,
            R::GetTransactionStatus,
            PostOnly,
            TransactionFinalityStatus,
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

/// Stateless module route handler.
///
/// Errors are re-rendered by core into the canonical Spring error envelope; success statuses
/// outside `200..=299` are refused by core; encoded JSON responses exceeding
/// `HttpApiConfig::max_module_response_bytes` are discarded before writing and answered with
/// HTTP `500` and a fixed safe error body.
///
/// **Cooperative time bound:** handlers run synchronously on the blocking worker pool under the
/// outer HTTP request's deadline. Once `request_timeout` elapses, core immediately answers the
/// client with HTTP `408` and sets [`ModuleRouteRequest::is_cancelled`], keeping the concurrency
/// permit held until the handler returns. Long-running handlers must poll `req.is_cancelled()`
/// cooperatively.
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
    /// Whether this route is explicitly declared to delegate to a single-transaction core intake
    /// route (`push_transaction`, `send_transaction`, `send_transaction2`, `compute_transaction`,
    /// `send_read_only_transaction`) via [`ModuleRouteRequest::invoke_core_chain_route`].
    /// Default is `false` (read-only core chain routes only).
    pub allow_intake_delegation: bool,
    /// Stateless handler.
    pub handler: ModuleRouteHandler,
}

impl ModuleRoute {
    /// Declares a new route (read-only core delegation only unless
    /// [`Self::with_intake_delegation`] is chained).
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
            allow_intake_delegation: false,
            handler,
        }
    }

    /// Declares an explicit override of an always-on, non-intake core `/v1/chain/*` route at
    /// `path`.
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
            allow_intake_delegation: false,
            handler,
        }
    }

    /// Explicitly declares that this module route may delegate to a single-transaction core
    /// intake route (`push_transaction`, `send_transaction`, `send_transaction2`,
    /// `compute_transaction`, or `send_read_only_transaction`) at most once per HTTP request.
    ///
    /// Logged in the startup banner alongside the profile id, module name, and module version.
    #[must_use]
    pub const fn with_intake_delegation(mut self) -> Self {
        self.allow_intake_delegation = true;
        self
    }
}

impl fmt::Debug for ModuleRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleRoute")
            .field("path", &self.path)
            .field("methods", &self.methods)
            .field("kind", &self.kind)
            .field("allow_intake_delegation", &self.allow_intake_delegation)
            .finish_non_exhaustive()
    }
}

/// Closed safe allowlist of HTTP status codes a profile module may assign to a numeric contract
/// `eosio_assert_code` failure.
///
/// Core error classes — authentication/authorization (`401`/`403`), HTTP framing/limits
/// (`405`/`413`/`431`), deadlines (`408`), rate limits (`429`), and server overload (`503`) —
/// are deliberately excluded and can never be assigned or altered by any profile module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AssertionHttpStatus {
    /// `400 Bad Request`
    BadRequest = 400,
    /// `404 Not Found`
    NotFound = 404,
    /// `409 Conflict`
    Conflict = 409,
    /// `422 Unprocessable Entity`
    UnprocessableEntity = 422,
    /// `500 Internal Service Error`
    InternalServiceError = 500,
}

impl AssertionHttpStatus {
    /// Numeric HTTP status code (`400`, `404`, `409`, `422`, or `500`).
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a raw HTTP status code, returning `Some` iff it belongs to the closed safe allowlist.
    #[must_use]
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            400 => Some(Self::BadRequest),
            404 => Some(Self::NotFound),
            409 => Some(Self::Conflict),
            422 => Some(Self::UnprocessableEntity),
            500 => Some(Self::InternalServiceError),
            _ => None,
        }
    }
}

/// Safe HTTP mapping returned by a profile module for one numeric contract `eosio_assert_code`
/// error code.
///
/// Core renders the canonical Spring `eosio_assert_code_exception` (`3050004`) envelope with
/// `status` and `message` truncated at a UTF-8 boundary to [`MAX_MODULE_ERROR_DETAIL_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionCodeMapping {
    /// HTTP status from the closed safe allowlist (`400`, `404`, `409`, `422`, `500`).
    pub status: AssertionHttpStatus,
    /// Bounded diagnostic detail message rendered inside `error.details[0].message`.
    pub message: String,
}

impl AssertionCodeMapping {
    /// Constructs a mapping for one contract assertion code.
    #[must_use]
    pub fn new(status: AssertionHttpStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

/// Stateless profile-scoped contract assertion-code mapper.
///
/// Receives **only** the numeric `u64` error code extracted from a genuine contract
/// `eosio_assert_code` failure (`HostAbort { message: "assertion failure with error code: <u64>" }`
/// or its unwrapped equivalent). Returning `None` (or panicking, which core catches) falls back to
/// core's standard Spring `eosio_assert_code_exception` (`3050004`, HTTP `500`).
///
/// # Explicit `HostAbort` & Core Error Classification Policy
/// - **Contract `eosio_assert_code` `HostAbort`**: exact `"assertion failure with error code:"`
///   prefix followed by a strict unsigned decimal `u64` — offered to this mapper.
/// - **Contract `eosio_assert` / `eosio_assert_message` `HostAbort`**: NEVER offered to this
///   mapper, even if the message text mimics `"assertion failure with error code: ..."`. Core
///   always emits `EosioAssertMessageException` (`3050003`, HTTP `500`).
/// - **Non-assertion `HostAbort`** (`missing authority of ...`, `abort() called`,
///   `transaction execution deadline exceeded`, host intrinsic/pointer/arithmetic errors,
///   inline action too big, etc.): NEVER offered to this mapper; core classifies them unchanged.
/// - **Non-`HostAbort` WASM traps and all core error classes** (auth `401`/`403`, HTTP framing
///   `400`/`405`/`413`/`431`, deadlines `408`, duplicate tx `409`, rate limit/overload `503`,
///   filter/greylist, internal `500`): NEVER offered to this mapper and cannot have their HTTP
///   status or error class changed by any module.
pub type AssertionCodeMapper = fn(u64) -> Option<AssertionCodeMapping>;

/// Chain HTTP routes and assertion-code error rules declared by a profile module
/// ([`crate::ProfileModule::http_routes`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProfileHttpRoutes {
    /// Declared routes (new routes and explicit core overrides).
    pub routes: &'static [ModuleRoute],
    /// Optional profile-scoped contract `eosio_assert_code` HTTP error mapper.
    pub assertion_code_mapper: Option<AssertionCodeMapper>,
}

impl ProfileHttpRoutes {
    /// No routes and no assertion-code error rules (core's Spring behavior).
    pub const NONE: Self = Self {
        routes: &[],
        assertion_code_mapper: None,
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

/// Result of one chain state read through [`ModuleChainView`], paired with the head block number
/// observed when the read was served.
///
/// Because [`ChainApiService`] serves each query independently (without holding a chain-writer
/// lock or long-lived MVCC read transaction across arbitrary module handler execution), two
/// reads inside the same module handler may observe different head blocks as new blocks advance.
/// Handlers that need to detect a height advance between reads can compare [`Self::block_num`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleChainRead<T> {
    /// Head (or finalized, under `read_mode = irreversible`) block height observed for this read.
    pub block_num: u32,
    /// Value returned by the read.
    pub value: T,
}

/// Request handed to a module route handler.
pub struct ModuleRouteRequest<'a> {
    profile_id: &'static str,
    route_path: &'static str,
    allow_intake_delegation: bool,
    read_calls: Cell<usize>,
    intake_calls: Cell<usize>,
    ctx: CoreDispatch<'a>,
}

impl fmt::Debug for ModuleRouteRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleRouteRequest")
            .field("profile_id", &self.profile_id)
            .field("path", &self.route_path)
            .field("method", &self.method())
            .field("body_len", &self.ctx.body.len())
            .field("allow_intake_delegation", &self.allow_intake_delegation)
            .field("read_calls", &self.read_calls.get())
            .field("intake_calls", &self.intake_calls.get())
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

    /// `true` once core has timed this request out.
    ///
    /// **Cooperative time bound:** because module handlers run synchronously on the blocking
    /// worker pool, core cannot preempt a running handler thread. Long-running handlers must poll
    /// this flag and return promptly once it becomes `true`.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.ctx.cancel.load(Ordering::Relaxed)
            || current_request_context().is_some_and(|ctx| ctx.expired())
    }

    /// Curated read-only chain view (the same budgeted service core read routes use).
    ///
    /// Shares this request's [`MAX_MODULE_READ_CALLS_PER_REQUEST`] cap and cooperative
    /// cancellation/deadline checks with [`Self::invoke_core_chain_route`]. Two consecutive reads
    /// may observe different head blocks; every state read returns [`ModuleChainRead<T>`] with
    /// the observed `block_num`.
    #[must_use]
    pub fn chain(&self) -> ModuleChainView<'_> {
        ModuleChainView {
            service: self.ctx.service,
            cancel: self.ctx.cancel,
            read_calls: &self.read_calls,
        }
    }

    fn ensure_not_cancelled(&self) -> Result<(), ApiError> {
        if self.is_cancelled() {
            return Err(ApiError::Timeout(
                "module route request exceeded its deadline".into(),
            ));
        }
        Ok(())
    }

    fn charge_read_call(&self) -> Result<(), ApiError> {
        let count = self.read_calls.get();
        if count >= MAX_MODULE_READ_CALLS_PER_REQUEST {
            return Err(ApiError::Internal(format!(
                "profile route '{}' exceeded per-request core chain read limit ({MAX_MODULE_READ_CALLS_PER_REQUEST})",
                self.route_path
            )));
        }
        self.read_calls.set(count + 1);
        Ok(())
    }

    fn charge_intake_call(&self) -> Result<(), ApiError> {
        let count = self.intake_calls.get();
        if count >= MAX_MODULE_INTAKE_CALLS_PER_REQUEST {
            return Err(ApiError::Internal(format!(
                "profile route '{}' exceeded per-request transaction intake delegation limit ({MAX_MODULE_INTAKE_CALLS_PER_REQUEST})",
                self.route_path
            )));
        }
        self.intake_calls.set(count + 1);
        Ok(())
    }

    /// Runs the **core** handler of a core `/v1/chain/*` route with `body`, under this outer
    /// request's HTTP method, cancel flag, deadline (`RequestContext`), concurrency slot, and
    /// `max_body_bytes` cap — never granting a fresh deadline or allowance.
    ///
    /// # Restrictions
    /// - Read-only core `/v1/chain/*` routes are allowed by default, capped at
    ///   [`MAX_MODULE_READ_CALLS_PER_REQUEST`] total chain reads per request (shared with
    ///   [`ModuleChainView`]).
    /// - Single-transaction intake routes (`push_transaction`, `send_transaction`,
    ///   `send_transaction2`, `compute_transaction`, `send_read_only_transaction`) are allowed
    ///   **only** if this route declared [`ModuleRoute::with_intake_delegation`] at startup, and
    ///   are capped at [`MAX_MODULE_INTAKE_CALLS_PER_REQUEST`] (`1`) call per request.
    /// - Batch `/v1/chain/push_transactions`, `/v1/node/*`, `/v1/producer/*`, `/v1/ha/*`, and
    ///   module routes are never reachable through this call.
    pub fn invoke_core_chain_route(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Value), ApiError> {
        self.ensure_not_cancelled()?;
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

        if spec.route.is_intake_route() {
            if !spec.route.is_delegatable_intake_route() {
                return Err(ApiError::Forbidden(format!(
                    "core route '{}' may not be delegated from a profile route",
                    spec.path
                )));
            }
            if !self.allow_intake_delegation {
                return Err(ApiError::Forbidden(format!(
                    "profile route '{}' is not declared for transaction intake delegation ('{}')",
                    self.route_path, spec.path
                )));
            }
            self.charge_intake_call()?;
        } else {
            self.charge_read_call()?;
        }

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
///
/// Each query runs independently against the node's [`ChainApiService`] (without pinning a
/// chain-writer lock or long-lived MVCC read transaction across arbitrary handler code), so two
/// reads in one handler may observe different head blocks. Every state read therefore returns
/// [`ModuleChainRead<T>`] containing the `block_num` from which that read was served, and counts
/// toward the request's [`MAX_MODULE_READ_CALLS_PER_REQUEST`] cap.
#[derive(Clone, Copy)]
pub struct ModuleChainView<'a> {
    service: &'a dyn ChainApiService,
    cancel: &'a AtomicBool,
    read_calls: &'a Cell<usize>,
}

impl fmt::Debug for ModuleChainView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModuleChainView")
            .field("read_calls", &self.read_calls.get())
            .finish_non_exhaustive()
    }
}

impl ModuleChainView<'_> {
    fn check_read_budget(&self) -> Result<(), ApiError> {
        if self.cancel.load(Ordering::Relaxed)
            || current_request_context().is_some_and(|ctx| ctx.expired())
        {
            return Err(ApiError::Timeout(
                "module route request exceeded its deadline".into(),
            ));
        }
        let count = self.read_calls.get();
        if count >= MAX_MODULE_READ_CALLS_PER_REQUEST {
            return Err(ApiError::Internal(format!(
                "profile route exceeded per-request core chain read limit ({MAX_MODULE_READ_CALLS_PER_REQUEST})"
            )));
        }
        self.read_calls.set(count + 1);
        Ok(())
    }

    /// Chain timing specification (static chain metadata; does not consume a state read).
    #[must_use]
    pub fn timing_spec(&self) -> TimingSpec {
        self.service.timing_spec()
    }

    /// Head, LIB and resource limits (as `/v1/chain/get_info`), paired with `head_block_num`.
    pub fn get_info(&self) -> Result<ModuleChainRead<ChainInfoSnapshot>, ApiError> {
        self.check_read_budget()?;
        let info = self.service.get_info()?;
        Ok(ModuleChainRead {
            block_num: info.head_block_num,
            value: info,
        })
    }

    /// Signed block by height or id, paired with the block's height.
    pub fn get_signed_block(
        &self,
        lookup: BlockLookup,
    ) -> Result<ModuleChainRead<SignedBlock>, ApiError> {
        self.check_read_budget()?;
        let block = self.service.get_signed_block(lookup)?;
        Ok(ModuleChainRead {
            block_num: block.block_num(),
            value: block,
        })
    }

    /// Account metadata, resources and permissions, paired with the observed block height.
    pub fn get_account(
        &self,
        account: Name,
    ) -> Result<ModuleChainRead<AccountQueryInfo>, ApiError> {
        self.check_read_budget()?;
        let (block_num, value) = self.service.get_account_at_block(account)?;
        Ok(ModuleChainRead { block_num, value })
    }

    /// Raw binary ABI of `account`, paired with the observed block height.
    pub fn get_abi_bytes(&self, account: Name) -> Result<ModuleChainRead<Vec<u8>>, ApiError> {
        self.check_read_budget()?;
        let (block_num, value) = self.service.get_abi_bytes_at_block(account)?;
        Ok(ModuleChainRead { block_num, value })
    }

    /// Deployed code hash of `account`, paired with the observed block height.
    pub fn get_code_hash(&self, account: Name) -> Result<ModuleChainRead<Checksum256>, ApiError> {
        self.check_read_budget()?;
        let (block_num, value) = self.service.get_code_hash_at_block(account)?;
        Ok(ModuleChainRead { block_num, value })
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
    /// Declaring module name.
    pub module_name: &'static str,
    /// Declaring module version.
    pub module_version: &'static str,
    /// Overridden core path.
    pub path: &'static str,
    /// Methods accepted by the override.
    pub methods: RouteMethods,
    /// Whether this route also declared transaction intake delegation.
    pub allow_intake_delegation: bool,
}

/// A module route explicitly declared for single-transaction intake delegation (logged in the
/// startup banner).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclaredIntakeDelegation {
    /// Declaring profile id.
    pub profile_id: &'static str,
    /// Declaring module name.
    pub module_name: &'static str,
    /// Declaring module version.
    pub module_version: &'static str,
    /// Canonical module route path.
    pub path: &'static str,
    /// Accepted HTTP methods.
    pub methods: RouteMethods,
    /// New route or declared core override.
    pub kind: ModuleRouteKind,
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
    /// Declared override targets a protected transaction intake route.
    #[error("profile '{profile_id}' may not override protected transaction intake route {path:?}")]
    OverrideProtectedIntakeRoute {
        /// Declaring profile.
        profile_id: &'static str,
        /// Protected intake route path.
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

/// Immutable startup chain HTTP route and assertion-code error-mapping registry.
pub struct ChainRouteRegistry {
    profile_id: &'static str,
    module_name: &'static str,
    module_version: &'static str,
    entries: Vec<RouteEntry>,
    base_supported_apis: Vec<&'static str>,
    overrides: Vec<DeclaredRouteOverride>,
    intake_delegations: Vec<DeclaredIntakeDelegation>,
    assertion_code_mapper: Option<AssertionCodeMapper>,
}

impl fmt::Debug for ChainRouteRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainRouteRegistry")
            .field("profile_id", &self.profile_id)
            .field("module_name", &self.module_name)
            .field("module_version", &self.module_version)
            .field("routes", &self.entries.len())
            .field("overrides", &self.overrides)
            .field("intake_delegations", &self.intake_delegations)
            .field(
                "assertion_code_mapper",
                &self.assertion_code_mapper.is_some(),
            )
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
                SPRING_PROFILE_ID,
                SPRING_MODULE_NAME,
                SPRING_MODULE_VERSION,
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
        let descriptor = active.descriptor();
        Ok(Self::assemble(
            descriptor.profile_id,
            descriptor.module_name,
            descriptor.module_version,
            routes.routes,
            routes.assertion_code_mapper,
        ))
    }

    fn assemble(
        profile_id: &'static str,
        module_name: &'static str,
        module_version: &'static str,
        module_routes: &'static [ModuleRoute],
        assertion_code_mapper: Option<AssertionCodeMapper>,
    ) -> Self {
        let mut entries: Vec<RouteEntry> = CORE_CHAIN_ROUTES
            .iter()
            .map(|spec| RouteEntry {
                path: spec.path,
                target: RouteTarget::Core(spec),
            })
            .collect();
        let mut overrides = Vec::new();
        let mut intake_delegations = Vec::new();
        for route in module_routes {
            let target = RouteTarget::Module(ModuleRouteEntry {
                profile_id,
                route: *route,
            });
            if route.allow_intake_delegation {
                intake_delegations.push(DeclaredIntakeDelegation {
                    profile_id,
                    module_name,
                    module_version,
                    path: route.path,
                    methods: route.methods,
                    kind: route.kind,
                });
            }
            match entries.binary_search_by(|e| e.path.cmp(route.path)) {
                Ok(idx) => {
                    entries[idx].target = target;
                    overrides.push(DeclaredRouteOverride {
                        profile_id,
                        module_name,
                        module_version,
                        path: route.path,
                        methods: route.methods,
                        allow_intake_delegation: route.allow_intake_delegation,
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
        // profile's new routes. Config-gated account queries and transaction finality status are
        // inserted per request.
        let mut base_supported_apis: Vec<&'static str> = CORE_CHAIN_ROUTES
            .iter()
            .filter(|spec| {
                !matches!(
                    spec.gate,
                    CoreRouteGate::AccountQueries | CoreRouteGate::TransactionFinalityStatus
                )
            })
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
            module_name,
            module_version,
            entries,
            base_supported_apis,
            overrides,
            intake_delegations,
            assertion_code_mapper,
        }
    }

    /// Active profile id this registry was built for.
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.profile_id
    }

    /// Active profile module name this registry was built for.
    #[must_use]
    pub const fn module_name(&self) -> &'static str {
        self.module_name
    }

    /// Active profile module version this registry was built for.
    #[must_use]
    pub const fn module_version(&self) -> &'static str {
        self.module_version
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

    /// Module routes explicitly declared for single-transaction intake delegation under the
    /// selected profile.
    #[must_use]
    pub fn declared_intake_delegations(&self) -> &[DeclaredIntakeDelegation] {
        &self.intake_delegations
    }

    /// Sorted base `/v1/node/get_supported_apis` listing before per-request config gates.
    #[must_use]
    pub fn base_supported_apis(&self) -> &[&'static str] {
        &self.base_supported_apis
    }

    /// Returns `true` iff the active profile registered a contract assertion-code error mapper.
    #[must_use]
    pub const fn has_assertion_code_mapper(&self) -> bool {
        self.assertion_code_mapper.is_some()
    }

    /// Emits one `tracing::info!` line per active module override, intake delegation, added route,
    /// and assertion-code mapper, naming the profile id, module name, module version, and path.
    /// Spring emits nothing.
    pub fn log_startup_banner(&self) {
        for ov in &self.overrides {
            tracing::info!(
                target: "node",
                profile = ov.profile_id,
                module = ov.module_name,
                version = ov.module_version,
                path = ov.path,
                methods = ov.methods.as_str(),
                intake_delegation = ov.allow_intake_delegation,
                "HTTP ROUTE OVERRIDE profile={} module={} version={} path={} methods={} intake_delegation={}",
                ov.profile_id,
                ov.module_name,
                ov.module_version,
                ov.path,
                ov.methods.as_str(),
                ov.allow_intake_delegation,
            );
        }
        for del in &self.intake_delegations {
            tracing::info!(
                target: "node",
                profile = del.profile_id,
                module = del.module_name,
                version = del.module_version,
                path = del.path,
                methods = del.methods.as_str(),
                kind = del.kind.as_str(),
                "HTTP ROUTE INTAKE DELEGATION profile={} module={} version={} path={} methods={} kind={}",
                del.profile_id,
                del.module_name,
                del.module_version,
                del.path,
                del.methods.as_str(),
                del.kind.as_str(),
            );
        }
        for entry in &self.entries {
            if let RouteTarget::Module(m) = entry.target
                && m.route.kind == ModuleRouteKind::Add
            {
                tracing::info!(
                    target: "node",
                    profile = m.profile_id,
                    module = self.module_name,
                    version = self.module_version,
                    path = entry.path,
                    methods = m.route.methods.as_str(),
                    intake_delegation = m.route.allow_intake_delegation,
                    "HTTP ROUTE ADD profile={} module={} version={} path={} methods={} intake_delegation={}",
                    m.profile_id,
                    self.module_name,
                    self.module_version,
                    entry.path,
                    m.route.methods.as_str(),
                    m.route.allow_intake_delegation,
                );
            }
        }
        if self.assertion_code_mapper.is_some() {
            tracing::info!(
                target: "node",
                profile = self.profile_id,
                module = self.module_name,
                version = self.module_version,
                "HTTP ASSERTION ERROR RULES profile={} module={} version={} (contract assertion codes only)",
                self.profile_id,
                self.module_name,
                self.module_version,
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

    /// Activates this registry's contract assertion-code mapper on the current worker thread for
    /// one request. Returns `None` (and touches nothing) when the profile has no mapper, as on
    /// Spring.
    ///
    /// **Threading invariant:** HTTP request dispatch is strictly synchronous inside
    /// `tokio::task::spawn_blocking` (there is never an `.await` between entering and dropping
    /// this guard), so the thread-local mapper is always scoped to a single request on the
    /// executing blocking thread and restored on drop.
    #[inline]
    pub(crate) fn enter_error_scope(&self) -> Option<ErrorRuleScope> {
        let mapper = self.assertion_code_mapper?;
        let prev = ACTIVE_ASSERTION_CODE_MAPPER.with(|c| c.replace(Some(mapper)));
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
    //    always-on, non-intake core `/v1/chain/*` routes may be overridden.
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
            if spec.route.is_intake_route() {
                return Err(RouteRegistryError::OverrideProtectedIntakeRoute { profile_id, path });
            }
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
    static ACTIVE_ASSERTION_CODE_MAPPER: Cell<Option<AssertionCodeMapper>> = const { Cell::new(None) };
}

/// Restores the previous per-thread assertion-code mapper when one request finishes.
pub(crate) struct ErrorRuleScope {
    prev: Option<AssertionCodeMapper>,
}

impl Drop for ErrorRuleScope {
    fn drop(&mut self) {
        ACTIVE_ASSERTION_CODE_MAPPER.with(|c| c.set(self.prev));
    }
}

/// Extracts the numeric `u64` error code **only** from a genuine contract `eosio_assert_code`
/// failure.
///
/// # Explicit `HostAbort` & Anti-Spoofing Rules
/// - `HostAbort { message: "assertion failure with error code: <u64>" }` where `<u64>` trims to
///   strictly unsigned ASCII digits parsing as `u64`: returns `Some(code)`.
/// - `HostAbort { message: "assertion failure with message: ..." }` (`eosio_assert` /
///   `eosio_assert_message`): returns `None`, even if the message body mimics an error-code
///   string.
/// - Non-assertion `HostAbort` (`missing authority of ...`, `abort() called`,
///   `transaction execution deadline exceeded`, host intrinsic/pointer/arithmetic errors, inline
///   action too big, etc.): returns `None`.
/// - Non-`HostAbort` WASM traps (`WASM trap on ...: Unreachable` / `DeadlineExceeded`): returns
///   `None`.
/// - Direct unwrapped `"assertion failure with error code: <u64>"` (with optional
///   `"block validation failed at height N: "` prefix): returns `Some(code)` iff the remainder
///   parses strictly as unsigned ASCII digits `u64`.
/// - Every other core validation/auth/rate-limit/overload/internal error: returns `None`.
pub(crate) fn extract_contract_assertion_code(raw: &str) -> Option<u64> {
    const PREFIX: &str = "assertion failure with error code:";
    let trimmed = crate::http_api::strip_validation_failed_prefix(raw);
    if let Some(host_msg) = crate::http_api::extract_host_abort_message(trimmed) {
        return parse_strict_assertion_code(host_msg, PREFIX);
    }
    if trimmed.starts_with("WASM trap on ") {
        return None;
    }
    parse_strict_assertion_code(trimmed, PREFIX)
}

fn parse_strict_assertion_code(s: &str, prefix: &str) -> Option<u64> {
    let head = s.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = s[prefix.len()..].trim();
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
}

fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut cut = max_bytes;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

/// Applies the active profile's contract assertion-code mapper, if any.
///
/// Only genuine numeric `eosio_assert_code` failures (see [`extract_contract_assertion_code`])
/// are offered to the mapper. Core error classes (auth, deadlines, duplicate tx, overload,
/// internal, non-assertion `HostAbort`s, `eosio_assert_message`, and non-`HostAbort` WASM traps)
/// always return `None` here so core's classification and HTTP status cannot be altered.
pub(crate) fn classify_assertion_code_with_active_profile(raw: &str) -> Option<SpringRpcError> {
    let mapper = ACTIVE_ASSERTION_CODE_MAPPER.with(Cell::get)?;
    let code = extract_contract_assertion_code(raw)?;
    let mut mapping = catch_unwind(AssertUnwindSafe(|| mapper(code)))
        .ok()
        .flatten()?;
    truncate_utf8_bytes(&mut mapping.message, MAX_MODULE_ERROR_DETAIL_BYTES);
    if mapping.message.is_empty() {
        mapping.message = format!("assertion failure with error code: {code}");
    }
    Some(SpringRpcError::MappedAssertionCode {
        http_code: mapping.status.as_u16(),
        detail: mapping.message,
    })
}

/// Runs a module route handler behind core's method check, cooperative cancel check, panic
/// isolation and response validation.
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
        allow_intake_delegation: entry.route.allow_intake_delegation,
        read_calls: Cell::new(0),
        intake_calls: Cell::new(0),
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

struct BoundedJsonWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    overflowed: bool,
}

impl BoundedJsonWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            overflowed: false,
        }
    }
}

impl io::Write for BoundedJsonWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_bytes {
            self.overflowed = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "module response exceeded max_module_response_bytes",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encodes a module route handler's JSON response while enforcing `max_bytes` **before** any
/// bytes are written to the socket.
///
/// If the encoded JSON exceeds `max_bytes` (or serialization fails), the partial buffer is
/// discarded (no truncation, no payload/detail leak) and core answers HTTP `500` with the fixed
/// safe Spring error body ([`MODULE_RESPONSE_TOO_LARGE_MESSAGE`]).
pub(crate) fn encode_bounded_module_response(
    status: u16,
    val: &Value,
    max_bytes: usize,
    method_tag: &str,
) -> (u16, Vec<u8>) {
    let mut writer = BoundedJsonWriter::new(max_bytes);
    match serde_json::to_writer(&mut writer, val) {
        Ok(()) if !writer.overflowed => (status, writer.buf),
        _ => {
            let detail = if writer.overflowed {
                MODULE_RESPONSE_TOO_LARGE_MESSAGE
            } else {
                "profile route handler failed"
            };
            let (err_status, spring_err) =
                SpringRpcError::ChainException(detail.to_owned()).to_spring_response(method_tag);
            let bytes = serde_json::to_vec(&spring_err).unwrap_or_else(|_| b"{}".to_vec());
            (err_status, bytes)
        }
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
        truncate_utf8_bytes(&mut detail.message, MAX_MODULE_ERROR_DETAIL_BYTES);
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
        assert!(spring.declared_intake_delegations().is_empty());
        assert!(!spring.has_assertion_code_mapper());
        assert!(spring.enter_error_scope().is_none());
        assert_eq!(spring.module_name(), SPRING_MODULE_NAME);
        assert_eq!(spring.module_version(), SPRING_MODULE_VERSION);
        assert_eq!(spring.base_supported_apis().len(), 35);
        assert!(!spring.base_supported_apis().contains(&ACCOUNT_QUERIES_PATH));
        assert!(
            !spring
                .base_supported_apis()
                .contains(&TRANSACTION_FINALITY_STATUS_PATH)
        );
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
                ModuleRoute::override_core(
                    TRANSACTION_FINALITY_STATUS_PATH,
                    RouteMethods::PostOnly,
                    noop,
                ),
                "gated",
            ),
            (
                ModuleRoute::override_core(SUPPORTED_APIS_PATH, RouteMethods::GetOrPost, noop),
                "reserved",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/push_transaction",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/push_transactions",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/send_transaction",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/send_transaction2",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/compute_transaction",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
            ),
            (
                ModuleRoute::override_core(
                    "/v1/chain/send_read_only_transaction",
                    RouteMethods::PostOnly,
                    noop,
                ),
                "intake",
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
                    | (
                        &"intake",
                        RouteRegistryError::OverrideProtectedIntakeRoute { .. }
                    )
                    | (&"reserved", RouteRegistryError::ReservedRoute { .. })
            );
            assert!(matched, "{tag}: {err}");
        }
    }

    #[test]
    fn assertion_code_scope_maps_only_contract_assertion_codes_and_restores_on_drop() {
        fn mapper(code: u64) -> Option<AssertionCodeMapping> {
            match code {
                42 => Some(AssertionCodeMapping::new(
                    AssertionHttpStatus::Conflict,
                    "custom conflict",
                )),
                99 => Some(AssertionCodeMapping::new(
                    AssertionHttpStatus::UnprocessableEntity,
                    "x".repeat(MAX_MODULE_ERROR_DETAIL_BYTES * 3),
                )),
                _ => None,
            }
        }
        let registry =
            ChainRouteRegistry::assemble("test_v0", "test-mod", "0.1.0", &[], Some(mapper));
        let host_abort_code = "WASM trap on acct <= acct::act: HostAbort { message: \"assertion failure with error code: 42\" }";
        assert!(classify_assertion_code_with_active_profile(host_abort_code).is_none());
        {
            let _scope = registry.enter_error_scope().expect("scope");
            // 1. Contract eosio_assert_code HostAbort maps to allowed status + bounded message.
            assert_eq!(
                classify_assertion_code_with_active_profile(host_abort_code),
                Some(SpringRpcError::MappedAssertionCode {
                    http_code: 409,
                    detail: "custom conflict".into(),
                })
            );
            // 2. Unwrapped assertion code also maps; oversized message is truncated safely.
            let mapped = classify_assertion_code_with_active_profile(
                "block validation failed at height 7: assertion failure with error code: 99",
            )
            .expect("mapped 99");
            match mapped {
                SpringRpcError::MappedAssertionCode { http_code, detail } => {
                    assert_eq!(http_code, 422);
                    assert_eq!(detail.len(), MAX_MODULE_ERROR_DETAIL_BYTES);
                }
                other => panic!("unexpected variant: {other:?}"),
            }
            // 3. Unmapped code returns None (falls back to Spring 500 EosioAssertCodeException).
            assert!(
                classify_assertion_code_with_active_profile(
                    "WASM trap on acct <= acct::act: HostAbort { message: \"assertion failure with error code: 777\" }"
                )
                .is_none()
            );
            // 4. eosio_assert_message spoofing an error code string is NEVER offered to mapper.
            assert!(
                classify_assertion_code_with_active_profile(
                    "WASM trap on acct <= acct::act: HostAbort { message: \"assertion failure with message: assertion failure with error code: 42\" }"
                )
                .is_none()
            );
            // 5. Non-assertion HostAborts, non-HostAbort WASM traps, and core errors are NEVER offered.
            for non_assert_code in [
                "WASM trap on acct <= acct::act: HostAbort { message: \"missing authority of alice\" }",
                "WASM trap on acct <= acct::act: HostAbort { message: \"abort() called\" }",
                "WASM trap on acct <= acct::act: HostAbort { message: \"transaction execution deadline exceeded\" }",
                "WASM trap on acct <= acct::act: HostAbort { message: \"assertion failure with error code: 42 extra\" }",
                "WASM trap on acct <= acct::act: DeadlineExceeded",
                "WASM trap on acct <= acct::act: Unreachable",
                "missing authority of alice",
                "duplicate transaction 0000",
                "deadline exceeded",
            ] {
                assert!(
                    classify_assertion_code_with_active_profile(non_assert_code).is_none(),
                    "must not map {non_assert_code:?}"
                );
            }
        }
        assert!(classify_assertion_code_with_active_profile(host_abort_code).is_none());
    }

    #[test]
    fn panicking_assertion_code_mapper_falls_back_to_core_without_crashing() {
        fn panicking_mapper(_code: u64) -> Option<AssertionCodeMapping> {
            panic!("mapper bug must not crash HTTP worker");
        }
        let registry = ChainRouteRegistry::assemble(
            "test_v0",
            "test-mod",
            "0.1.0",
            &[],
            Some(panicking_mapper),
        );
        let _scope = registry.enter_error_scope().expect("scope");
        assert!(
            classify_assertion_code_with_active_profile(
                "WASM trap on acct <= acct::act: HostAbort { message: \"assertion failure with error code: 42\" }"
            )
            .is_none()
        );
    }

    #[test]
    fn assertion_http_status_allowlist_excludes_core_error_statuses() {
        for allowed in [400, 404, 409, 422, 500] {
            assert_eq!(
                AssertionHttpStatus::from_u16(allowed).map(AssertionHttpStatus::as_u16),
                Some(allowed)
            );
        }
        for forbidden in [
            200, 202, 302, 401, 403, 405, 408, 413, 429, 431, 502, 503, 504,
        ] {
            assert!(
                AssertionHttpStatus::from_u16(forbidden).is_none(),
                "status {forbidden} must not be allowed for module assertion mapping"
            );
        }
    }

    #[test]
    fn bounded_module_response_rejects_oversized_payload_with_fixed_500() {
        let big = serde_json::json!({ "secret_payload": "X".repeat(2048) });
        let (status, bytes) =
            encode_bounded_module_response(200, &big, 256, "/v1/test_v0/oversized");
        assert_eq!(status, 500);
        let err: SpringErrorResponse = serde_json::from_slice(&bytes).expect("valid error JSON");
        assert_eq!(err.code, 500);
        assert_eq!(err.error.name, "chain_exception");
        assert_eq!(
            err.error.details[0].message,
            MODULE_RESPONSE_TOO_LARGE_MESSAGE
        );
        assert_eq!(err.error.details[0].file, "antelope_node");
        assert_eq!(err.error.details[0].line_number, 0);
        assert_eq!(err.error.details[0].method, "/v1/test_v0/oversized");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(!text.contains("secret_payload"));
        assert!(!text.contains("XXXX"));
    }
}
