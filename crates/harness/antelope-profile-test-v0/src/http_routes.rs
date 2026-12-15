//! `test_v0` chain HTTP routes and chain validation error rule.
//!
//! Exercises the immutable startup chain route registry
//! ([`antelope_node::http_routes::ChainRouteRegistry`]) with one new route under the module's own
//! `/v1/test_v0/*` prefix, one new route under `/v1/chain/*`, one explicitly declared override of
//! a core `/v1/chain/*` route, and one profile-scoped chain validation error rule. None of them
//! is reachable or active unless `test_v0` is the selected profile.

use antelope_node::http_api::ApiError;
use antelope_node::http_routes::{
    ModuleRoute, ModuleRouteRequest, ModuleRouteResponse, ProfileHttpRoutes, RouteMethods,
    SpringErrorClass,
};
use serde_json::json;

/// New route under the module's own prefix (`GET` or `POST`).
pub const TEST_V0_PROFILE_INFO_ROUTE: &str = "/v1/test_v0/get_profile_info";

/// New route under `/v1/chain/*` (`POST` only).
pub const TEST_V0_CHAIN_PING_ROUTE: &str = "/v1/chain/test_v0_ping";

/// Core route explicitly overridden by `test_v0` (`GET` or `POST`, like core).
pub const TEST_V0_OVERRIDDEN_CORE_ROUTE: &str = "/v1/chain/get_info";

/// Field the `get_info` override adds to the core response.
pub const TEST_V0_GET_INFO_PROFILE_FIELD: &str = "profile";

/// Chain validation reasons containing this marker are classified by the `test_v0` error rule.
pub const TEST_V0_FROZEN_ACCOUNT_MARKER: &str = "test_v0 frozen account";

/// Canonical Spring class selected by the `test_v0` error rule.
pub const TEST_V0_FROZEN_ACCOUNT_CLASS: SpringErrorClass =
    SpringErrorClass::UnsatisfiedAuthorization;

fn profile_info(req: &ModuleRouteRequest<'_>) -> Result<ModuleRouteResponse, ApiError> {
    let info = req.chain().get_info()?;
    Ok(ModuleRouteResponse::ok(json!({
        "profile": req.profile_id(),
        "route": req.path(),
        "method": req.method(),
        "head_block_num": info.head_block_num,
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

fn classify_chain_validation(reason: &str) -> Option<SpringErrorClass> {
    reason
        .contains(TEST_V0_FROZEN_ACCOUNT_MARKER)
        .then_some(TEST_V0_FROZEN_ACCOUNT_CLASS)
}

/// Routes and error rule registered by `test_v0`.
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
    ],
    chain_error_classifier: Some(classify_chain_validation),
};
