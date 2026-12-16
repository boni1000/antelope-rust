//! `test_v0` chain HTTP routes and contract assertion-code error mapper.
//!
//! Exercises the immutable startup chain route registry
//! ([`antelope_node::http_routes::ChainRouteRegistry`]) with:
//! - one new read-only route under the module's own `/v1/test_v0/*` prefix;
//! - one new read-only route under `/v1/chain/*`;
//! - one explicitly declared override of a non-intake core `/v1/chain/*` route (`/v1/chain/get_info`);
//! - one explicitly declared intake-delegating route (`/v1/test_v0/submit_tx`); and
//! - one profile-scoped contract assertion-code mapper (`eosio_assert_code` codes only).
//!
//! None of these is reachable or active unless `test_v0` is the selected profile.

use antelope_node::http_api::ApiError;
use antelope_node::http_routes::{
    AssertionCodeMapping, AssertionHttpStatus, ModuleRoute, ModuleRouteRequest,
    ModuleRouteResponse, ProfileHttpRoutes, RouteMethods,
};
use serde_json::json;

/// New route under the module's own prefix (`GET` or `POST`).
pub const TEST_V0_PROFILE_INFO_ROUTE: &str = "/v1/test_v0/get_profile_info";

/// New route under `/v1/chain/*` (`POST` only).
pub const TEST_V0_CHAIN_PING_ROUTE: &str = "/v1/chain/test_v0_ping";

/// Core route explicitly overridden by `test_v0` (`GET` or `POST`, like core).
pub const TEST_V0_OVERRIDDEN_CORE_ROUTE: &str = "/v1/chain/get_info";

/// New route explicitly declared for single-transaction intake delegation (`POST` only).
pub const TEST_V0_SUBMIT_TX_ROUTE: &str = "/v1/test_v0/submit_tx";

/// Field the `get_info` override adds to the core response.
pub const TEST_V0_GET_INFO_PROFILE_FIELD: &str = "profile";

/// Contract `eosio_assert_code` error code mapped to `409 Conflict` under `test_v0`.
pub const TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE: u64 = 4_242_001;

/// Bounded message emitted for [`TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE`].
pub const TEST_V0_FROZEN_ACCOUNT_MESSAGE: &str = "test_v0: account is frozen by contract policy";

/// Contract `eosio_assert_code` error code mapped to `404 Not Found` under `test_v0`.
pub const TEST_V0_NOT_FOUND_ASSERT_CODE: u64 = 4_242_002;

/// Contract `eosio_assert_code` error code mapped to `422 Unprocessable Entity` under `test_v0`.
pub const TEST_V0_UNPROCESSABLE_ASSERT_CODE: u64 = 4_242_003;

fn profile_info(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    let info = req.chain().get_info()?;
    Ok(ModuleRouteResponse::ok(json!({
        "profile": req.profile_id(),
        "route": req.path(),
        "method": req.method(),
        "head_block_num": info.value.head_block_num,
        "read_block_num": info.block_num,
        "body_bytes": req.body().len(),
    })))
}

fn chain_ping(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    Ok(ModuleRouteResponse::ok(json!({
        "pong": true,
        "profile": req.profile_id(),
    })))
}

fn get_info_override(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    let (status, mut info) =
        req.invoke_core_chain_route(TEST_V0_OVERRIDDEN_CORE_ROUTE, req.body())?;
    if let Some(obj) = info.as_object_mut() {
        obj.insert(
            TEST_V0_GET_INFO_PROFILE_FIELD.to_owned(),
            json!(req.profile_id()),
        );
    }
    Ok(ModuleRouteResponse::with_status(status, info))
}

fn submit_tx(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    let (status, val) = req.invoke_core_chain_route("/v1/chain/push_transaction", req.body())?;
    Ok(ModuleRouteResponse::with_status(status, val))
}

fn map_assertion_code(code: u64) -> Option<AssertionCodeMapping> {
    match code {
        TEST_V0_FROZEN_ACCOUNT_ASSERT_CODE => Some(AssertionCodeMapping::new(
            AssertionHttpStatus::Conflict,
            TEST_V0_FROZEN_ACCOUNT_MESSAGE,
        )),
        TEST_V0_NOT_FOUND_ASSERT_CODE => Some(AssertionCodeMapping::new(
            AssertionHttpStatus::NotFound,
            "test_v0: requested record not found",
        )),
        TEST_V0_UNPROCESSABLE_ASSERT_CODE => Some(AssertionCodeMapping::new(
            AssertionHttpStatus::UnprocessableEntity,
            "test_v0: invalid contract input",
        )),
        _ => None,
    }
}

/// Routes and assertion-code error mapper registered by `test_v0`.
pub const TEST_V0_HTTP_ROUTES: ProfileHttpRoutes = ProfileHttpRoutes {
    routes: &[
        ModuleRoute::add(
            TEST_V0_PROFILE_INFO_ROUTE,
            RouteMethods::GetOrPost,
            profile_info,
        ),
        ModuleRoute::add(TEST_V0_CHAIN_PING_ROUTE, RouteMethods::PostOnly, chain_ping),
        ModuleRoute::override_core(
            TEST_V0_OVERRIDDEN_CORE_ROUTE,
            RouteMethods::GetOrPost,
            get_info_override,
        ),
        ModuleRoute::add(TEST_V0_SUBMIT_TX_ROUTE, RouteMethods::PostOnly, submit_tx)
            .with_intake_delegation(),
    ],
    assertion_code_mapper: Some(map_assertion_code),
};
