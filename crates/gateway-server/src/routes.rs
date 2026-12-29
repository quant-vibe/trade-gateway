//! Pure-Rust Axum HTTP Protobuf (`application/x-protobuf`) & JSON trade API gateway router
//! with non-bypassable two-layer validation enforcement, User Trading Preferences, Stage B
//! Approval Queue, secret-redacted Trade Alerts, k3s `/healthz` + `/readyz` probes, CSRF write
//! fence, and active DLP error scrubbing.

use crate::exit_arming::{arm_exit_on_fill_event, GatewayExitPlanStatus, GatewayPendingExitPlan};
use crate::fill_watcher::{
    build_callback_event_from_instant_order, dispatch_deduplicated_fill_event_async,
    find_order_recursive,
};
use crate::state::GatewayState;
use crate::ui::{APP_CSS, APP_JS, INDEX_HTML};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use gateway_core::proto::{
    decode_proto, encode_proto, PluginRpcRequest, PluginRpcRequestPayload, PluginRpcResponse,
    PluginRpcResponsePayload, ProtoAccount, ProtoAsset, ProtoCancelOrderResponse, ProtoFill,
    ProtoGatewayRpcError, ProtoKillSwitchRequest, ProtoKillSwitchState, ProtoListApprovalsResponse,
    ProtoListCredentialsStatusResponse, ProtoListFillsResponse, ProtoListOrdersResponse,
    ProtoListPluginsResponse, ProtoListPositionsResponse, ProtoListTradeAlertsResponse,
    ProtoMarketClock, ProtoOrder, ProtoPendingApprovalOrder, ProtoPluginMetadata, ProtoQuote,
    ProtoQuotesResponse, ProtoReplaceOrderRequest, ProtoSubmitOrderRequest, ProtoTradeAlert,
    ProtoUserTradingPreferences, CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    build_effective_replaced_order_request_with_open_orders, evaluate_pre_trade_policy,
    is_occ_option_symbol, ApprovalStatus, Asset, AssetClass, FillFilter, GatewayError,
    HealthStatus, MarketClock, Order, OrderClass, OrderFillCallbackEvent, OrderFilter,
    OrderRequest, OrderStatus,
    PendingApprovalOrder, PolicyContext, PolicyDecision, ReplaceOrderRequest,
    SaveAlertDestinationRequest, SaveCredentialsRequest, TradeAlertKind, UserTradingPreferences,
};
use gateway_plugin_sdk::{
    dispatch_proto_request, enforce_no_policy_weakening, gateway_error_to_proto,
    pipeline::execute_with_reservation, BrokerPlugin, PipelineOutcome,
    PLUGIN_PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const MAX_REQUEST_BODY_BYTES: usize = 256 * 1024;
const FORBIDDEN_INGRESS_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
];
const STRICT_UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn apply_security_headers(resp: &mut Response, is_html: bool) {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if is_html {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(STRICT_UI_CSP),
        );
    }
}

fn wants_protobuf(headers: &HeaderMap) -> bool {
    let accept_proto = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains(CONTENT_TYPE_PROTOBUF));
    let ct_proto = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains(CONTENT_TYPE_PROTOBUF));
    accept_proto || ct_proto
}

fn is_protobuf_request(headers: &HeaderMap) -> bool {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains(CONTENT_TYPE_PROTOBUF))
}

fn proto_bytes_response(status: StatusCode, bytes: Vec<u8>) -> Response {
    let mut resp = (
        status,
        [(axum::http::header::CONTENT_TYPE, CONTENT_TYPE_PROTOBUF)],
        bytes,
    )
        .into_response();
    apply_security_headers(&mut resp, false);
    resp
}

fn negotiated_ok<P: prost::Message, J: Serialize>(
    headers: &HeaderMap,
    status: StatusCode,
    proto_msg: &P,
    json_val: &J,
) -> Response {
    if wants_protobuf(headers) {
        proto_bytes_response(status, encode_proto(proto_msg))
    } else {
        let mut resp = (status, Json(json_val)).into_response();
        apply_security_headers(&mut resp, false);
        resp
    }
}

fn error_response(state: &GatewayState, headers: &HeaderMap, err: GatewayError) -> Response {
    let status =
        StatusCode::from_u16(err.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let safe_detail = state.scrub_error_text(&err.to_string());
    if wants_protobuf(headers) {
        let proto_err = ProtoGatewayRpcError {
            error_code: err.error_code().to_string(),
            http_status: status.as_u16() as u32,
            message: safe_detail,
        };
        return proto_bytes_response(status, encode_proto(&proto_err));
    }
    let mut resp = (
        status,
        Json(json!({
            "error_code": err.error_code(),
            "detail": safe_detail,
        })),
    )
        .into_response();
    apply_security_headers(&mut resp, false);
    resp
}

fn simple_error_response(status: StatusCode, code: &str, detail: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error_code": code,
            "detail": detail,
        })),
    )
        .into_response();
    apply_security_headers(&mut resp, false);
    resp
}

fn check_same_origin_write_fence(headers: &HeaderMap) -> Result<(), Response> {
    if let Some(sfs) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
            return Err(simple_error_response(
                StatusCode::FORBIDDEN,
                "csrf_blocked",
                "cross-site write request rejected (Sec-Fetch-Site)",
            ));
        }
    }
    if let Some(origin) = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        let host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let allowed_http = format!("http://{host}");
        let allowed_https = format!("https://{host}");
        if host.is_empty() || (origin != allowed_http && origin != allowed_https) {
            return Err(simple_error_response(
                StatusCode::FORBIDDEN,
                "csrf_blocked",
                "cross-origin write request rejected",
            ));
        }
    }
    Ok(())
}

fn check_auth_token(state: &GatewayState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(ref expected_secret) = state.config.auth_token else {
        return Ok(());
    };
    let expected = expected_secret.expose_secret().trim();
    if expected.is_empty() {
        return Err(simple_error_response(
            StatusCode::UNAUTHORIZED,
            "auth_error",
            "gateway auth token is misconfigured (empty)",
        ));
    }

    let mut candidate: Option<&str> = None;
    if let Some(v) = headers
        .get("x-quant-gateway-token")
        .and_then(|h| h.to_str().ok())
    {
        candidate = Some(v.trim());
    } else if let Some(auth) = headers.get("authorization").and_then(|h| h.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            candidate = Some(rest.trim());
        }
    }

    let Some(cand) = candidate else {
        return Err(simple_error_response(
            StatusCode::UNAUTHORIZED,
            "auth_error",
            "missing gateway auth token",
        ));
    };

    let cb = cand.as_bytes();
    let eb = expected.as_bytes();
    if cb.len() != eb.len() || !bool::from(cb.ct_eq(eb)) {
        return Err(simple_error_response(
            StatusCode::UNAUTHORIZED,
            "auth_error",
            "invalid gateway auth token",
        ));
    }
    Ok(())
}

fn check_loopback_host_header(headers: &HeaderMap) -> Result<(), Response> {
    let Some(raw_host) = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return Ok(());
    };
    if raw_host.is_empty() {
        return Ok(());
    }
    let host_only = if let Some(rest) = raw_host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        raw_host.split(':').next().unwrap_or("")
    };
    if host_only.eq_ignore_ascii_case("localhost") || host_only == "127.0.0.1" || host_only == "::1"
    {
        return Ok(());
    }
    Err(simple_error_response(
        StatusCode::FORBIDDEN,
        "host_forbidden",
        "non-loopback Host header rejected (DNS rebinding protection)",
    ))
}

async fn security_middleware(
    State(state): State<Arc<GatewayState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers();

    if state.config.reject_forwarded_headers {
        for &hdr in FORBIDDEN_INGRESS_HEADERS {
            if headers.contains_key(hdr) {
                return simple_error_response(
                    StatusCode::FORBIDDEN,
                    "proxy_ingress_forbidden",
                    "proxied external requests are forbidden on local trade gateway",
                );
            }
        }
        if state.config.auth_token.is_none() {
            if let Err(resp) = check_loopback_host_header(headers) {
                return resp;
            }
        }
    }

    if path.starts_with("/v1/") || path == "/rpc" {
        if let Err(resp) = check_auth_token(&state, headers) {
            return resp;
        }
    }

    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        if let Err(resp) = check_same_origin_write_fence(headers) {
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(&mut resp, path == "/");
    resp
}

/// Shared non-bypassable two-layer order submission engine used by `POST /v1/orders`,
/// binary Protobuf `POST /rpc` (`SubmitOrder`), and `POST /v1/approvals/{id}/approve`.
enum CheckedOrderSubmission {
    IdempotentReplay(Order),
    PendingApproval(Box<PendingApprovalOrder>),
    Submitted(Order),
    PolicyRejected(PolicyDecision),
}

/// Fail-closed resolution of the active US market clock and broker asset metadata for Layer 1 policy.
///
/// - When `enforce_market_hours` is enabled or the plugin has an explicit test clock override,
///   a failed `plugin.get_clock()` call fails closed instead of silently falling back to wall time.
/// - During `overnight` sessions, a failed `plugin.get_asset()` call on a US equity fails closed
///   instead of allowing an unverified symbol to bypass `overnight_not_tradable`.
async fn resolve_policy_clock_and_asset(
    state: &GatewayState,
    plugin: &dyn BrokerPlugin,
    plugin_id: &str,
    symbol: &str,
    asset_class: Option<&AssetClass>,
    client_order_id: &str,
    broker_order_id: Option<String>,
) -> Result<(Option<MarketClock>, Option<Asset>), GatewayError> {
    let market_clock = if state.config.enforce_market_hours || plugin.has_explicit_clock_override()
    {
        match plugin.get_clock().await {
            Ok(clock) => Some(clock),
            Err(e) => {
                if matches!(e, GatewayError::Unavailable(_)) {
                    state.emit_alert(
                        TradeAlertKind::BrokerUnavailable,
                        plugin_id,
                        Some(symbol.to_string()),
                        Some(client_order_id.to_string()),
                        broker_order_id,
                        None,
                        e.to_string(),
                    );
                }
                return Err(e);
            }
        }
    } else {
        None
    };

    let is_overnight = market_clock
        .as_ref()
        .is_some_and(|c| c.session_phase.trim().eq_ignore_ascii_case("overnight"));
    let is_option =
        matches!(asset_class, Some(AssetClass::UsOption)) || is_occ_option_symbol(symbol);

    let asset = match plugin.get_asset(symbol).await {
        Ok(a) => Some(a),
        Err(e) if is_overnight && !is_option => {
            if matches!(e, GatewayError::Unavailable(_)) {
                state.emit_alert(
                    TradeAlertKind::BrokerUnavailable,
                    plugin_id,
                    Some(symbol.to_string()),
                    Some(client_order_id.to_string()),
                    broker_order_id,
                    None,
                    e.to_string(),
                );
                return Err(e);
            }
            if matches!(
                e,
                GatewayError::Auth(_) | GatewayError::LiveExecutionLocked(_)
            ) {
                return Err(e);
            }
            let detail = format!(
                "[overnight_not_tradable] unable to verify overnight_tradable status for {symbol}: {e}"
            );
            state.emit_alert(
                TradeAlertKind::OrderRejectedByPolicy,
                plugin_id,
                Some(symbol.to_string()),
                Some(client_order_id.to_string()),
                broker_order_id,
                None,
                detail.clone(),
            );
            return Err(GatewayError::PolicyRejected(detail));
        }
        Err(_) => None,
    };

    Ok((market_clock, asset))
}

async fn submit_order_checked(
    state: &Arc<GatewayState>,
    requested_plugin: Option<&str>,
    req: &OrderRequest,
    operator_approved: bool,
) -> Result<CheckedOrderSubmission, GatewayError> {
    let (submission, pending_fill) = {
        let _gate = state.order_gate_lock.lock().await;
        submit_order_checked_locked(state, requested_plugin, req, operator_approved).await?
    };
    // Dispatch instant-fill callback strictly AFTER dropping `order_gate_lock` so downstream
    // callback handlers can call back into `trade-gateway` without distributed deadlock.
    if let Some(event) = pending_fill {
        dispatch_deduplicated_fill_event_async(state, event).await;
    }
    Ok(submission)
}

/// Caller MUST hold `state.order_gate_lock`.
/// Returns any instant-fill callback event to be dispatched strictly AFTER `order_gate_lock` drops.
async fn submit_order_checked_locked(
    state: &GatewayState,
    requested_plugin: Option<&str>,
    req: &OrderRequest,
    operator_approved: bool,
) -> Result<(CheckedOrderSubmission, Option<OrderFillCallbackEvent>), GatewayError> {
    let target_plugin = req.plugin_id.as_deref().or(requested_plugin);
    let plugin = state.registry.resolve(target_plugin)?;
    let plugin_meta = plugin.metadata();

    // 1. Idempotent client_order_id replay check (only after syntax validation so malformed or
    //    injection IDs never reach broker lookup, and whitespace-padded IDs normalize canonically).
    let mut submission = crate::submission::Submission::new(
        &state.config.vault_dir, &plugin_meta.id, &req.client_order_id,
    );
    let validated_cid = gateway_core::validate_client_order_id(&req.client_order_id).ok();
    if let Some(ref clean_cid) = validated_cid {
        if let Some(existing) = state
            .idempotency
            .lock()
            .await
            .get(&plugin_meta.id, clean_cid)
            .cloned()
        {
            return Ok((CheckedOrderSubmission::IdempotentReplay(existing), None));
        }
        if !operator_approved {
            if let Some(existing_pending) =
                state.find_pending_approval_by_client_id(&plugin_meta.id, clean_cid)
            {
                return Ok((
                    CheckedOrderSubmission::PendingApproval(Box::new(existing_pending)),
                    None,
                ));
            }
        }
        match plugin.get_order_by_client_id(clean_cid).await {
            Ok(Some(existing)) => {
                state
                    .idempotency
                    .lock()
                    .await
                    .record(&plugin_meta.id, clean_cid, existing.clone());
                return Ok((CheckedOrderSubmission::IdempotentReplay(existing), None));
            }
            Ok(None) | Err(GatewayError::NotFound(_)) => submission.check_absent()?,
            Err(e) => return Err(e),
        }
    }

    // 2. Gather live broker context for Layer 1 Common Policy + Layer 2 Broker Validation.
    let account = match plugin.get_account().await {
        Ok(a) => a,
        Err(e) => {
            if matches!(e, GatewayError::Unavailable(_)) {
                state.emit_alert(
                    TradeAlertKind::BrokerUnavailable,
                    &plugin_meta.id,
                    Some(req.symbol.clone()),
                    Some(req.client_order_id.clone()),
                    None,
                    None,
                    e.to_string(),
                );
            }
            return Err(e);
        }
    };
    let positions = plugin.list_positions().await?;
    let open_orders = plugin
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: Some(500),
            symbols: Vec::new(),
        })
        .await?;
    let (market_clock, asset) = resolve_policy_clock_and_asset(
        state,
        plugin.as_ref(),
        &plugin_meta.id,
        &req.symbol,
        req.asset_class.as_ref(),
        &req.client_order_id,
        None,
    )
    .await?;
    let orders_today = state.current_orders_today().await;
    let daily_pnl = state.effective_daily_pnl(&account);

    let mut effective_policy = state.current_risk_policy();
    let wash_sale_cooldowns = if effective_policy.wash_sale_policy.surfaces_to_decision() {
        let fills = match plugin
            .list_fills(&FillFilter {
                symbol: None,
                limit: Some(500),
            })
            .await
        {
            Ok(fills) => fills,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load fills for advisory wash-sale guideline; proceeding with submit");
                Vec::new()
            }
        };
        state.active_wash_sale_cooldowns(&fills).await
    } else {
        Vec::new()
    };
    // Determine whether this is a simple opening order (long Buy or short Sell) carrying a
    // gateway-managed exit plan (options, non-bracket brokers, or simple entries with exit targets).
    let existing_pos_qty = positions
        .iter()
        .filter(|p| gateway_core::canonical_symbol_eq(&p.symbol, &req.symbol))
        .fold(gateway_core::FixedDecimal::ZERO, |acc, p| {
            acc.saturating_add(p.qty)
        });
    let is_opening_side = match req.position_intent {
        Some(
            gateway_core::PositionIntent::BuyToClose | gateway_core::PositionIntent::SellToClose,
        ) => false,
        Some(gateway_core::PositionIntent::BuyToOpen | gateway_core::PositionIntent::SellToOpen) => {
            true
        }
        None => match req.side {
            gateway_core::OrderSide::Buy => !existing_pos_qty.is_negative(),
            gateway_core::OrderSide::Sell => !existing_pos_qty.is_positive(),
        },
    };
    let needs_gateway_exit_plan = req.order_class == gateway_core::OrderClass::Simple
        && is_opening_side
        && (req.take_profit.is_some() || req.stop_loss.is_some());

    // On broker plugins that do not support native atomic brackets (e.g. Robinhood), permit
    // opening simple orders ONLY when gateway write-ahead exit arming applies (opening Buy or Sell
    // with explicit take_profit or stop_loss). Bare `Simple` entries without exit legs fail closed
    // when `require_bracket_on_entry` is enabled.
    if effective_policy.require_bracket_on_entry
        && !plugin_meta.capabilities.supports_bracket_orders
        && needs_gateway_exit_plan
    {
        effective_policy.require_bracket_on_entry = false;
    }

    let policy_ctx = PolicyContext {
        config: effective_policy,
        live_locks: state.config.live_locks,
        plugin_environment: plugin_meta.environment,
        kill_switch: state.current_kill_switch(),
        account,
        positions,
        asset,
        daily_pnl,
        orders_submitted_today: orders_today,
        reference_price: req.reference_price,
        market_clock,
        open_orders,
        exclude_order_id: None,
        wash_sale_cooldowns,
    };

    let mut write_ahead_plan: Option<GatewayPendingExitPlan> = None;
    let mut reserve = async || {
        if let Err(err) = state.increment_orders_today().await {
            if !policy_ctx.strictly_reduces_risk(req) {
                return Err(err);
            }
            tracing::error!("daily order count unavailable during verified close");
        }
        submission.reserve()
    };

    let outcome = if needs_gateway_exit_plan {
        // LAYER 1: Validate full request INCLUDING exit target/stop geometry BEFORE stripping legs.
        let decision = evaluate_pre_trade_policy(req, &policy_ctx);
        if !decision.allowed {
            Ok(PipelineOutcome::RejectedByCommonPolicy(decision))
        } else {
            // Strip broker-unsupported bracket fields on the simple wire request so Alpaca options,
            // Robinhood, and non-bracket brokers accept `order_class=simple` cleanly.
            let mut wire_req = req.clone();
            wire_req.take_profit = None;
            wire_req.stop_loss = None;

            let broker_validated = plugin.validate_broker_order(
                &wire_req,
                &policy_ctx.account,
                policy_ctx.asset.as_ref(),
            )?;
            enforce_no_policy_weakening(&wire_req, &broker_validated)?;

            if decision.requires_approval && !operator_approved {
                Ok(PipelineOutcome::PendingApproval(decision))
            } else {
                let customized = plugin.customize_wire_order(&broker_validated)?;
                enforce_no_policy_weakening(&wire_req, &customized)?;

                reserve().await?;
                // WRITE-AHEAD PERSISTENCE: durably persist the exit plan BEFORE submitting the
                // entry order to the broker so container crashes mid-flight still recover & arm!
                if let Some(plan) = GatewayPendingExitPlan::new_write_ahead(&plugin_meta.id, req) {
                    let _arm = state.exit_arming_lock.lock().await;
                    state.exit_plans.lock().await.upsert(plan.clone())?;
                    write_ahead_plan = Some(plan);
                }

                match plugin.submit_order(&customized).await {
                    Ok(order) => Ok(PipelineOutcome::Submitted {
                        decision,
                        customized_request: Box::new(customized),
                        order: Box::new(order),
                    }),
                    Err(e) => {
                        // On definitive non-retryable broker rejection, cancel write-ahead plan
                        // (re-reading under `exit_arming_lock` so we never clobber a concurrent fill).
                        // On ambiguous timeout/5xx (`Unavailable`), keep plan in `Submitting` so
                        // background reconciliation checks `get_order_by_client_id`!
                        if matches!(
                            e,
                            GatewayError::PolicyRejected(_)
                                | GatewayError::Validation(_)
                                | GatewayError::Auth(_)
                                | GatewayError::LiveExecutionLocked(_)
                                | GatewayError::OrderRejected { .. }
                        ) {
                            if let Some(mut plan) = write_ahead_plan.take() {
                                let _arm = state.exit_arming_lock.lock().await;
                                let mut store = state.exit_plans.lock().await;
                                if let Some(mut existing) = store.get(&plan.plan_id) {
                                    if existing.filled_qty.is_zero() && !existing.status.is_terminal()
                                    {
                                        existing.status = GatewayExitPlanStatus::Canceled;
                                        existing.last_error =
                                            Some(state.scrub_error_text(&e.to_string()));
                                        if let Err(err) = store.upsert(existing) {
                                            tracing::warn!(
                                                error = %err,
                                                "failed persisting canceled write-ahead exit plan"
                                            );
                                        }
                                    }
                                } else {
                                    plan.status = GatewayExitPlanStatus::Canceled;
                                    plan.last_error = Some(state.scrub_error_text(&e.to_string()));
                                    if let Err(err) = store.upsert(plan) {
                                        tracing::warn!(
                                            error = %err,
                                            "failed persisting canceled write-ahead exit plan"
                                        );
                                    }
                                }
                            }
                        }
                        Err(e)
                    }
                }
            }
        }
    } else {
        execute_with_reservation(plugin.as_ref(), req, &policy_ctx, operator_approved, reserve()).await
    };

    match outcome {
        Ok(PipelineOutcome::RejectedByCommonPolicy(decision)) => {
            let daily_loss_hit = decision
                .verdicts
                .iter()
                .any(|v| v.rule_id == "daily_loss_limit" && !v.passed);
            if daily_loss_hit {
                state.emit_alert(
                    TradeAlertKind::DailyLossLimitHit,
                    &plugin_meta.id,
                    Some(decision.canonical_symbol.clone()),
                    Some(req.client_order_id.clone()),
                    None,
                    decision.estimated_notional,
                    decision.rejection_reasons.join("; "),
                );
            }
            state.emit_alert(
                TradeAlertKind::OrderRejectedByPolicy,
                &plugin_meta.id,
                Some(decision.canonical_symbol.clone()),
                Some(req.client_order_id.clone()),
                None,
                decision.estimated_notional,
                decision.rejection_reasons.join("; "),
            );
            Ok((CheckedOrderSubmission::PolicyRejected(decision), None))
        }
        Ok(PipelineOutcome::PendingApproval(decision)) => {
            let reason = decision
                .approval_reason
                .unwrap_or_else(|| "Stage B operator approval required".to_string());
            let pending = state.enqueue_pending_approval(
                &plugin_meta.id,
                decision.canonical_symbol,
                decision.estimated_notional,
                reason,
                req.clone(),
            )?;
            Ok((
                CheckedOrderSubmission::PendingApproval(Box::new(pending)),
                None,
            ))
        }
        Ok(PipelineOutcome::Submitted {
            decision, order, ..
        }) => {
            let order = *order;
            let cid_key = validated_cid.as_deref().unwrap_or(&req.client_order_id);
            state
                .idempotency
                .lock()
                .await
                .record(&plugin_meta.id, cid_key, order.clone());
            // Keep the durable key if the reply is lost before the broker indexes this order.
            {
                let mut seen = state.seen_fills.lock().await;
                seen.track_order_id(&order.id);
            }
            if let Some(mut plan) = write_ahead_plan.take() {
                // Merge under `exit_arming_lock` (lock order: `order_gate_lock` -> `exit_arming_lock`
                // -> `exit_plans`) so a concurrent WS fill that already armed/completed the plan is
                // never clobbered back to `AwaitingFill`.
                let _arm = state.exit_arming_lock.lock().await;
                let mut store = state.exit_plans.lock().await;
                if let Some(mut existing) = store.get(&plan.plan_id) {
                    if existing
                        .entry_order_id
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                    {
                        existing.entry_order_id = Some(order.id.clone());
                    }
                    if order.filled_qty > existing.filled_qty {
                        existing.filled_qty = order.filled_qty;
                    }
                    if existing.status == GatewayExitPlanStatus::Submitting {
                        existing.status = GatewayExitPlanStatus::AwaitingFill;
                    }
                    plan = existing;
                } else {
                    plan.entry_order_id = Some(order.id.clone());
                    if order.filled_qty.is_positive() {
                        plan.filled_qty = order.filled_qty;
                    }
                    plan.status = GatewayExitPlanStatus::AwaitingFill;
                }
                if let Err(err) = store.upsert(plan) {
                    tracing::warn!(error = %err, "failed persisting updated write-ahead exit plan");
                }
            }
            let mut pending_fill = None;
            if order.status == OrderStatus::Filled || order.filled_qty.is_positive() {
                let recent_fills = plugin
                    .list_fills(&FillFilter {
                        symbol: Some(order.symbol.clone()),
                        limit: Some(100),
                    })
                    .await
                    .unwrap_or_default();
                let mut event =
                    build_callback_event_from_instant_order(&plugin_meta.id, &order, &recent_fills);
                // Primary gateway-owned exit arming runs immediately upon instant fill!
                arm_exit_on_fill_event(state, &plugin, &mut event).await;
                pending_fill = Some(event);
            } else {
                state.emit_alert(
                    TradeAlertKind::OrderSubmitted,
                    &plugin_meta.id,
                    Some(order.symbol.clone()),
                    Some(order.client_order_id.clone()),
                    Some(order.id.clone()),
                    decision.estimated_notional,
                    format!(
                        "{} {} {} status={}",
                        order.side.as_str(),
                        order.symbol,
                        order.qty.map(|q| q.to_string()).unwrap_or_default(),
                        order.raw_status
                    ),
                );
            }
            Ok((CheckedOrderSubmission::Submitted(order), pending_fill))
        }
        Err(e) => {
            if matches!(e, GatewayError::RateLimited { .. } | GatewayError::PolicyRejected(_)
                | GatewayError::Validation(_) | GatewayError::Auth(_) | GatewayError::LiveExecutionLocked(_))
                || matches!(e, GatewayError::OrderRejected { status: 400..=499, .. } if e.http_status_code() != 408)
            {
                submission.resolve();
            }
            if matches!(e, GatewayError::Unavailable(_)) {
                state.emit_alert(
                    TradeAlertKind::BrokerUnavailable,
                    &plugin_meta.id,
                    Some(req.symbol.clone()),
                    Some(req.client_order_id.clone()),
                    None,
                    None,
                    e.to_string(),
                );
            } else if matches!(
                e,
                GatewayError::PolicyRejected(_) | GatewayError::Validation(_)
            ) {
                state.emit_alert(
                    TradeAlertKind::OrderRejectedByPolicy,
                    &plugin_meta.id,
                    Some(req.symbol.clone()),
                    Some(req.client_order_id.clone()),
                    None,
                    None,
                    e.to_string(),
                );
            }
            Err(e)
        }
    }
}

/// Non-bypassable two-layer validation & enforcement for order replacement (`PATCH /v1/orders/{id}`
/// AND binary Protobuf `POST /rpc` `ReplaceOrder`).
///
/// Guarantees a caller can NEVER escalate an existing order past notional caps, position concentration,
/// daily loss limits, closing over-sell, extended-hours rules, Stage B approval thresholds, or
/// Layer 2 broker constraints via order replacement!
enum CheckedOrderReplace {
    Replaced(Box<Order>),
    PolicyRejected(PolicyDecision),
}

async fn replace_order_checked(
    state: &GatewayState,
    requested_plugin: Option<&str>,
    order_id: &str,
    req: &ReplaceOrderRequest,
) -> Result<CheckedOrderReplace, GatewayError> {
    let _gate = state.order_gate_lock.lock().await;
    let clean_id = order_id.trim();
    if clean_id.is_empty() {
        return Err(GatewayError::Validation(
            "order_id must not be empty".to_string(),
        ));
    }

    let target_plugin = req.plugin_id.as_deref().or(requested_plugin);
    let plugin = state.registry.resolve(target_plugin)?;
    let plugin_meta = plugin.metadata();

    state
        .config
        .live_locks
        .validate(state.config.environment, plugin_meta.environment)?;

    // Fetch open orders fail-closed (status="open" so >500 historical terminal orders cannot
    // truncate older GTC open orders), resolving nested legs first and falling back to get_order.
    let open_orders_raw = plugin
        .list_orders(&OrderFilter {
            status: Some("open".to_string()),
            limit: Some(500),
            symbols: Vec::new(),
        })
        .await?;
    let existing = match find_order_recursive(&open_orders_raw, clean_id).cloned() {
        Some(found) => found,
        None => match plugin.get_order(clean_id).await {
            Ok(Some(found)) => found,
            Ok(None) | Err(GatewayError::NotFound(_)) => {
                return Err(GatewayError::NotFound(format!(
                    "order {clean_id:?} not found on plugin {:?}",
                    plugin_meta.id
                )));
            }
            Err(e) => return Err(e),
        },
    };
    let mut open_orders_for_guard: Vec<Order> = open_orders_raw
        .into_iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    if !existing.status.is_terminal()
        && find_order_recursive(&open_orders_for_guard, clean_id).is_none()
    {
        open_orders_for_guard.push(existing.clone());
    }

    let effective_req = build_effective_replaced_order_request_with_open_orders(
        &existing,
        req,
        &open_orders_for_guard,
    )?;

    // Gather live broker context for Layer 1 Common Policy + Layer 2 Broker Validation.
    let account = match plugin.get_account().await {
        Ok(a) => a,
        Err(e) => {
            if matches!(e, GatewayError::Unavailable(_)) {
                state.emit_alert(
                    TradeAlertKind::BrokerUnavailable,
                    &plugin_meta.id,
                    Some(effective_req.symbol.clone()),
                    Some(effective_req.client_order_id.clone()),
                    Some(clean_id.to_string()),
                    None,
                    e.to_string(),
                );
            }
            return Err(e);
        }
    };
    let positions = plugin.list_positions().await?;
    let (market_clock, asset) = resolve_policy_clock_and_asset(
        state,
        plugin.as_ref(),
        &plugin_meta.id,
        &effective_req.symbol,
        effective_req.asset_class.as_ref(),
        &effective_req.client_order_id,
        Some(clean_id.to_string()),
    )
    .await?;
    let orders_today = state.current_orders_today().await;
    let daily_pnl = state.effective_daily_pnl(&account);

    let active_policy = state.current_risk_policy();
    let mut replace_policy = active_policy.clone();
    if existing.order_class == OrderClass::Bracket {
        // Parent broker orders must keep GTC persistence when mandatory brackets are enabled.
        // If child TP/SL legs were not yet hydrated (unfilled entry without nested/sibling legs),
        // fall back cleanly to Simple checks while preserving bracket TIF enforcement.
        if active_policy.require_bracket_on_entry
            && effective_req.time_in_force != gateway_core::TimeInForce::Gtc
        {
            return Err(GatewayError::PolicyRejected(format!(
                "[bracket_tif_gtc] cannot replace mandatory bracket order to time_in_force={}",
                effective_req.time_in_force.as_str()
            )));
        }
        if effective_req.order_class != OrderClass::Bracket {
            replace_policy.require_bracket_on_entry = false;
        }
    }

    let wash_sale_cooldowns = if replace_policy.wash_sale_policy.surfaces_to_decision() {
        let fills = match plugin
            .list_fills(&FillFilter {
                symbol: None,
                limit: Some(500),
            })
            .await
        {
            Ok(fills) => fills,
            Err(e) => {
                tracing::warn!(error = %e, "failed to load fills for advisory wash-sale guideline; proceeding with replace");
                Vec::new()
            }
        };
        state.active_wash_sale_cooldowns(&fills).await
    } else {
        Vec::new()
    };

    let policy_ctx = PolicyContext {
        config: replace_policy,
        live_locks: state.config.live_locks,
        plugin_environment: plugin_meta.environment,
        kill_switch: state.current_kill_switch(),
        account,
        positions,
        asset,
        daily_pnl,
        orders_submitted_today: orders_today,
        reference_price: effective_req.reference_price,
        market_clock,
        open_orders: open_orders_for_guard,
        exclude_order_id: Some(clean_id.to_string()),
        wash_sale_cooldowns,
    };

    // LAYER 1: Non-bypassable Common Policy Enforcement on the effective post-replace order!
    let mut decision = evaluate_pre_trade_policy(&effective_req, &policy_ctx);
    if !decision.allowed {
        let daily_loss_hit = decision
            .verdicts
            .iter()
            .any(|v| v.rule_id == "daily_loss_limit" && !v.passed);
        if daily_loss_hit {
            state.emit_alert(
                TradeAlertKind::DailyLossLimitHit,
                &plugin_meta.id,
                Some(decision.canonical_symbol.clone()),
                Some(effective_req.client_order_id.clone()),
                Some(clean_id.to_string()),
                decision.estimated_notional,
                decision.rejection_reasons.join("; "),
            );
        }
        state.emit_alert(
            TradeAlertKind::OrderRejectedByPolicy,
            &plugin_meta.id,
            Some(decision.canonical_symbol.clone()),
            Some(effective_req.client_order_id.clone()),
            Some(clean_id.to_string()),
            decision.estimated_notional,
            decision.rejection_reasons.join("; "),
        );
        return Ok(CheckedOrderReplace::PolicyRejected(decision));
    }

    // Never permit replace to escalate an opening order past Stage B approval threshold!
    if decision.requires_approval {
        let reason = format!(
            "[replace_requires_approval] order replacement requires Stage B approval ({}); cancel and submit a new order instead",
            decision
                .approval_reason
                .as_deref()
                .unwrap_or("approval threshold exceeded")
        );
        decision.allowed = false;
        decision.rejection_reasons.push(reason.clone());
        state.emit_alert(
            TradeAlertKind::OrderRejectedByPolicy,
            &plugin_meta.id,
            Some(decision.canonical_symbol.clone()),
            Some(effective_req.client_order_id.clone()),
            Some(clean_id.to_string()),
            decision.estimated_notional,
            reason,
        );
        return Ok(CheckedOrderReplace::PolicyRejected(decision));
    }

    // LAYER 2: Additive Broker Validation + Anti-Weakening Guard!
    let broker_validated = match plugin.validate_broker_order(
        &effective_req,
        &policy_ctx.account,
        policy_ctx.asset.as_ref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            state.emit_alert(
                TradeAlertKind::OrderRejectedByPolicy,
                &plugin_meta.id,
                Some(decision.canonical_symbol.clone()),
                Some(effective_req.client_order_id.clone()),
                Some(clean_id.to_string()),
                decision.estimated_notional,
                e.to_string(),
            );
            return Err(e);
        }
    };
    enforce_no_policy_weakening(&effective_req, &broker_validated)?;

    // LAYER 3: Broker replacement execution (lock order: `order_gate_lock` -> `exit_arming_lock`).
    let replace_res = {
        let _arm = state.exit_arming_lock.lock().await;
        let res = plugin.replace_order(clean_id, req).await;
        if let Ok(ref order) = res {
            if let Err(err) = state
                .exit_plans
                .lock()
                .await
                .on_exit_order_replaced(clean_id, order)
            {
                tracing::warn!(order_id = %clean_id, error = %err, "failed persisting exit plan replacement");
            }
        }
        res
    };
    match replace_res {
        Ok(order) => {
            state.emit_alert(
                TradeAlertKind::OrderSubmitted,
                &plugin_meta.id,
                Some(order.symbol.clone()),
                Some(order.client_order_id.clone()),
                Some(order.id.clone()),
                decision.estimated_notional,
                format!(
                    "replaced order {clean_id} -> {} {} {} status={}",
                    order.side.as_str(),
                    order.symbol,
                    order.qty.map(|q| q.to_string()).unwrap_or_default(),
                    order.raw_status
                ),
            );
            Ok(CheckedOrderReplace::Replaced(Box::new(order)))
        }
        Err(e) => {
            if matches!(e, GatewayError::Unavailable(_)) {
                state.emit_alert(
                    TradeAlertKind::BrokerUnavailable,
                    &plugin_meta.id,
                    Some(effective_req.symbol.clone()),
                    Some(effective_req.client_order_id.clone()),
                    Some(clean_id.to_string()),
                    None,
                    e.to_string(),
                );
            }
            Err(e)
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct PluginQuery {
    plugin: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OrdersQuery {
    plugin: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
    symbols: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FillsQuery {
    plugin: Option<String>,
    symbol: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct AlertsQuery {
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct CredentialStatusQuery {
    profile_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KillSwitchRequest {
    #[serde(alias = "active")]
    enabled: bool,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    allow_risk_reducing_closes: bool,
}

#[derive(Debug, Default, Deserialize)]
struct ApprovalResolutionRequest {
    #[serde(default)]
    note: Option<String>,
}

async fn ui_index() -> impl IntoResponse {
    Html(INDEX_HTML)
}

async fn ui_css() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        APP_CSS,
    )
}

async fn ui_js() -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

/// Primary binary **Protobuf RPC** endpoint (`POST /rpc`, `Content-Type: application/x-protobuf`)
/// for `quant-agent` <-> gateway, plugin <-> gateway, and edge invocations.
async fn protobuf_rpc_endpoint(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_protobuf_request(&headers) {
        return simple_error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "POST /rpc requires Content-Type: application/x-protobuf",
        );
    }
    let rpc_req: PluginRpcRequest = match decode_proto(&body) {
        Ok(r) => r,
        Err(e) => {
            let mut proto_err = gateway_error_to_proto(&e);
            proto_err.message = state.scrub_error_text(&proto_err.message);
            let resp = PluginRpcResponse {
                protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                request_id: 0,
                payload: Some(PluginRpcResponsePayload::Error(proto_err)),
            };
            return proto_bytes_response(StatusCode::BAD_REQUEST, encode_proto(&resp));
        }
    };

    let req_id = rpc_req.request_id;
    let requested_plugin =
        (!rpc_req.plugin_id.trim().is_empty()).then_some(rpc_req.plugin_id.as_str());

    match rpc_req.payload {
        Some(PluginRpcRequestPayload::SubmitOrder(proto_ord)) => {
            let order_req = match OrderRequest::try_from(proto_ord) {
                Ok(r) => r,
                Err(e) => return proto_rpc_error_response(&state, req_id, e),
            };
            match submit_order_checked(&state, requested_plugin, &order_req, false).await {
                Ok(CheckedOrderSubmission::IdempotentReplay(ord))
                | Ok(CheckedOrderSubmission::Submitted(ord)) => {
                    let resp = PluginRpcResponse {
                        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                        request_id: req_id,
                        payload: Some(PluginRpcResponsePayload::Order(ProtoOrder::from(ord))),
                    };
                    proto_bytes_response(StatusCode::OK, encode_proto(&resp))
                }
                Ok(CheckedOrderSubmission::PendingApproval(pending)) => {
                    let resp = PluginRpcResponse {
                        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                        request_id: req_id,
                        payload: Some(PluginRpcResponsePayload::Error(ProtoGatewayRpcError {
                            error_code: "pending_approval".to_string(),
                            http_status: 202,
                            message: format!(
                                "order queued for Stage B operator approval (approval_id={}): {}",
                                pending.approval_id, pending.reason
                            ),
                        })),
                    };
                    proto_bytes_response(StatusCode::ACCEPTED, encode_proto(&resp))
                }
                Ok(CheckedOrderSubmission::PolicyRejected(decision)) => proto_rpc_error_response(
                    &state,
                    req_id,
                    GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                ),
                Err(e) => proto_rpc_error_response(&state, req_id, e),
            }
        }
        Some(PluginRpcRequestPayload::ReplaceOrder(proto_rep)) => {
            let (order_id, rep_req) =
                match gateway_core::proto::proto_replace_order_request_into_domain(proto_rep) {
                    Ok(v) => v,
                    Err(e) => return proto_rpc_error_response(&state, req_id, e),
                };
            match replace_order_checked(&state, requested_plugin, &order_id, &rep_req).await {
                Ok(CheckedOrderReplace::Replaced(ord)) => {
                    let resp = PluginRpcResponse {
                        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                        request_id: req_id,
                        payload: Some(PluginRpcResponsePayload::Order(ProtoOrder::from(*ord))),
                    };
                    proto_bytes_response(StatusCode::OK, encode_proto(&resp))
                }
                Ok(CheckedOrderReplace::PolicyRejected(decision)) => proto_rpc_error_response(
                    &state,
                    req_id,
                    GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                ),
                Err(e) => proto_rpc_error_response(&state, req_id, e),
            }
        }
        Some(PluginRpcRequestPayload::CancelOrder(cancel_req)) => {
            let plugin = match state.registry.resolve(requested_plugin) {
                Ok(p) => p,
                Err(e) => return proto_rpc_error_response(&state, req_id, e),
            };
            let order_id = cancel_req.order_id.clone();
            let meta = plugin.metadata();
            if let Err(e) = authorize_cancel_order(&state, &meta, &order_id) {
                return proto_rpc_error_response(&state, req_id, e);
            }
            let cancel_res = {
                let _arm = state.exit_arming_lock.lock().await;
                let res = plugin.cancel_order(&order_id).await;
                if res.is_ok() {
                    if let Err(err) = state
                        .exit_plans
                        .lock()
                        .await
                        .on_exit_order_explicitly_canceled(&order_id)
                    {
                        tracing::warn!(order_id = %order_id, error = %err, "failed persisting exit plan cancel");
                    }
                }
                res
            };
            match cancel_res {
                Ok(()) => {
                    let resp = PluginRpcResponse {
                        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                        request_id: req_id,
                        payload: Some(PluginRpcResponsePayload::CancelOrder(
                            ProtoCancelOrderResponse {
                                canceled: true,
                                order_id,
                            },
                        )),
                    };
                    proto_bytes_response(StatusCode::OK, encode_proto(&resp))
                }
                Err(e) => proto_rpc_error_response(&state, req_id, e),
            }
        }
        Some(PluginRpcRequestPayload::SetKillSwitch(ks_req)) => {
            match state.update_kill_switch(
                ks_req.enabled,
                ks_req.reason,
                ks_req.allow_risk_reducing_closes,
            ).await {
                Ok(updated) => {
                    let resp = PluginRpcResponse {
                        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                        request_id: req_id,
                        payload: Some(PluginRpcResponsePayload::KillSwitch(
                            ProtoKillSwitchState::from(updated),
                        )),
                    };
                    proto_bytes_response(StatusCode::OK, encode_proto(&resp))
                }
                Err(e) => proto_rpc_error_response(&state, req_id, e),
            }
        }
        Some(PluginRpcRequestPayload::GetCredentialsStatus(_)) => {
            let profiles = state.list_broker_credential_statuses();
            let resp = PluginRpcResponse {
                protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                request_id: req_id,
                payload: Some(PluginRpcResponsePayload::CredentialsStatus(
                    ProtoListCredentialsStatusResponse {
                        write_only: true,
                        revealable: false,
                        profiles: profiles.into_iter().map(Into::into).collect(),
                    },
                )),
            };
            proto_bytes_response(StatusCode::OK, encode_proto(&resp))
        }
        other_payload => {
            let plugin = match state.registry.resolve(requested_plugin) {
                Ok(p) => p,
                Err(e) => return proto_rpc_error_response(&state, req_id, e),
            };
            let reconstructed = PluginRpcRequest {
                protocol_version: rpc_req.protocol_version,
                request_id: req_id,
                plugin_id: rpc_req.plugin_id,
                payload: other_payload,
            };
            let mut resp = dispatch_proto_request(plugin.as_ref(), reconstructed).await;
            if let Some(PluginRpcResponsePayload::Error(ref mut err)) = resp.payload {
                err.message = state.scrub_error_text(&err.message);
            }
            proto_bytes_response(StatusCode::OK, encode_proto(&resp))
        }
    }
}

fn proto_rpc_error_response(state: &GatewayState, req_id: u64, err: GatewayError) -> Response {
    let mut rpc_err = gateway_error_to_proto(&err);
    rpc_err.message = state.scrub_error_text(&rpc_err.message);
    let resp = PluginRpcResponse {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: req_id,
        payload: Some(PluginRpcResponsePayload::Error(rpc_err)),
    };
    proto_bytes_response(StatusCode::OK, encode_proto(&resp))
}

/// Fast non-blocking k3s liveness probe (`GET /healthz`).
///
/// Must NEVER await external broker HTTP calls, so upstream broker outages/timeouts cannot
/// stall kubelet liveness checks and crash-loop healthy gateway pods. Reports the most recent
/// `/readyz` plugin snapshot when available, or local plugin-registration readiness before the
/// first `/readyz` poll completes.
async fn healthz(State(state): State<Arc<GatewayState>>) -> Response {
    let default_id = state.registry.default_plugin_id();
    let ks = state.current_kill_switch();
    let plugin_health = match state.registry.resolve(None) {
        Ok(plugin) => {
            if let Some(cached) = state.cached_plugin_health(&default_id) {
                json!(cached)
            } else {
                let meta = plugin.metadata();
                json!(HealthStatus {
                    ok: true,
                    plugin_id: meta.id,
                    environment: meta.environment,
                    message: "gateway alive (readiness check pending)".to_string(),
                    latency_ms: None,
                })
            }
        }
        Err(e) => json!({
            "ok": false,
            "plugin_id": default_id,
            "environment": state.config.environment,
            "message": state.scrub_error_text(&e.to_string()),
        }),
    };
    let ok = plugin_health
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Json(json!({
        "ok": ok,
        "service": "quantvibe-trade-gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": "protobuf-v1",
        "environment": state.config.environment,
        "default_plugin": default_id,
        "live_unlocked": state.config.live_locks.is_live_unlocked(),
        "kill_switch_enabled": ks.enabled,
        "plugin_health": plugin_health,
    }))
    .into_response()
}

/// Strict bounded k3s readiness probe (`GET /readyz`) — returns `200 OK` iff the active broker
/// plugin is registered and passes its live health check within `readyz_probe_timeout`;
/// otherwise `503 Service Unavailable`.
async fn readyz(State(state): State<Arc<GatewayState>>) -> Response {
    let default_id = state.registry.default_plugin_id();
    let timeout_dur = state
        .config
        .readyz_probe_timeout
        .max(Duration::from_millis(1));
    let started = Instant::now();
    match state.registry.resolve(None) {
        Ok(plugin) => match tokio::time::timeout(timeout_dur, plugin.health()).await {
            Ok(Ok(h)) if h.ok => {
                state.record_plugin_health(&default_id, h.clone());
                (
                    StatusCode::OK,
                    Json(json!({
                        "ready": true,
                        "plugin_id": default_id,
                        "environment": state.config.environment,
                        "health": h,
                    })),
                )
                    .into_response()
            }
            Ok(Ok(h)) => {
                state.record_plugin_health(&default_id, h.clone());
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ready": false,
                        "plugin_id": default_id,
                        "environment": state.config.environment,
                        "health": h,
                    })),
                )
                    .into_response()
            }
            Ok(Err(e)) => {
                let detail = state.scrub_error_text(&e.to_string());
                let status = HealthStatus {
                    ok: false,
                    plugin_id: default_id.clone(),
                    environment: state.config.environment,
                    message: detail.clone(),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                };
                state.record_plugin_health(&default_id, status.clone());
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ready": false,
                        "plugin_id": default_id,
                        "environment": state.config.environment,
                        "detail": detail,
                        "health": status,
                    })),
                )
                    .into_response()
            }
            Err(_) => {
                let detail = format!(
                    "broker readiness check timed out after {}ms",
                    timeout_dur.as_millis()
                );
                let status = HealthStatus {
                    ok: false,
                    plugin_id: default_id.clone(),
                    environment: state.config.environment,
                    message: detail.clone(),
                    latency_ms: Some(timeout_dur.as_millis() as u64),
                };
                state.record_plugin_health(&default_id, status.clone());
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ready": false,
                        "plugin_id": default_id,
                        "environment": state.config.environment,
                        "detail": detail,
                        "health": status,
                    })),
                )
                    .into_response()
            }
        },
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "plugin_id": default_id,
                "environment": state.config.environment,
                "detail": state.scrub_error_text(&e.to_string()),
            })),
        )
            .into_response(),
    }
}

async fn list_plugins(State(state): State<Arc<GatewayState>>, headers: HeaderMap) -> Response {
    let default_plugin = state.registry.default_plugin_id();
    let plugins = state.registry.list_metadata();
    let proto_msg = ProtoListPluginsResponse {
        default_plugin: default_plugin.clone(),
        plugins: plugins
            .iter()
            .cloned()
            .map(ProtoPluginMetadata::from)
            .collect(),
    };
    negotiated_ok(
        &headers,
        StatusCode::OK,
        &proto_msg,
        &json!({
            "default_plugin": default_plugin,
            "plugins": plugins,
        }),
    )
}

async fn get_account(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.get_account().await {
        Ok(acct) => {
            let proto = ProtoAccount::from(acct.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &acct)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn list_positions(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.list_positions().await {
        Ok(positions) => {
            let proto = ProtoListPositionsResponse {
                positions: positions.iter().cloned().map(Into::into).collect(),
            };
            negotiated_ok(
                &headers,
                StatusCode::OK,
                &proto,
                &json!({ "positions": positions }),
            )
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn list_orders(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<OrdersQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    let symbols = q
        .symbols
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let filter = OrderFilter {
        status: q.status,
        limit: q.limit,
        symbols,
    };
    match plugin.list_orders(&filter).await {
        Ok(orders) => {
            let proto = ProtoListOrdersResponse {
                orders: orders.iter().cloned().map(ProtoOrder::from).collect(),
            };
            negotiated_ok(
                &headers,
                StatusCode::OK,
                &proto,
                &json!({ "orders": orders }),
            )
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn get_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.get_order(&id).await {
        Ok(Some(order)) => {
            let proto = ProtoOrder::from(order.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &order)
        }
        Ok(None) => error_response(
            &state,
            &headers,
            GatewayError::NotFound(format!("order {id:?} not found")),
        ),
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn get_order_by_client_id(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(cid): Path<String>,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.get_order_by_client_id(&cid).await {
        Ok(Some(order)) => {
            let proto = ProtoOrder::from(order.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &order)
        }
        Ok(None) | Err(GatewayError::NotFound(_)) => {
            let pending = crate::submission::Submission::new(
                &state.config.vault_dir, &plugin.metadata().id, &cid,
            );
            let error = pending.check_absent().err().unwrap_or_else(|| {
                GatewayError::NotFound(format!("order with client_order_id {cid:?} not found"))
            });
            error_response(&state, &headers, error)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// Enrich fills missing `client_order_id` (e.g., Alpaca `/v2/account/activities/FILL`) from
/// the gateway's in-memory idempotency ledger, persisted exit-plan store, and broker order history.
pub(crate) async fn enrich_fill_client_order_ids(
    state: &GatewayState,
    plugin: &dyn gateway_plugin_sdk::BrokerPlugin,
    fills: &mut [gateway_core::Fill],
) {
    let missing_any = fills
        .iter()
        .any(|f| f.client_order_id.as_deref().is_none_or(|s| s.trim().is_empty()));
    if !missing_any {
        return;
    }
    let plugin_id = plugin.metadata().id.clone();
    {
        let ledger = state.idempotency.lock().await;
        let plans = state.exit_plans.lock().await;
        for f in fills.iter_mut() {
            if f.client_order_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                continue;
            }
            let oid = f.order_id.trim();
            if oid.is_empty() {
                continue;
            }
            if let Some(cid) = ledger
                .find_client_order_id(&plugin_id, oid)
                .or_else(|| plans.client_order_id_for_order(&plugin_id, oid))
            {
                f.client_order_id = Some(cid);
            }
        }
    }
    let still_missing = fills
        .iter()
        .any(|f| f.client_order_id.as_deref().is_none_or(|s| s.trim().is_empty()) && !f.order_id.trim().is_empty());
    if !still_missing {
        return;
    }
    if let Ok(orders) = plugin
        .list_orders(&OrderFilter {
            status: Some("all".to_string()),
            limit: Some(200),
            symbols: Vec::new(),
        })
        .await
    {
        let by_id: std::collections::HashMap<String, String> = orders
            .into_iter()
            .filter_map(|o| {
                let id = o.id.trim().to_string();
                let cid = o.client_order_id.trim().to_string();
                (!id.is_empty() && !cid.is_empty()).then_some((id, cid))
            })
            .collect();
        for f in fills.iter_mut() {
            if f.client_order_id.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                continue;
            }
            if let Some(cid) = by_id.get(f.order_id.trim()) {
                f.client_order_id = Some(cid.clone());
            }
        }
    }
}

async fn list_fills(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<FillsQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    let filter = FillFilter {
        symbol: q.symbol,
        limit: q.limit,
    };
    match plugin.list_fills(&filter).await {
        Ok(mut fills) => {
            enrich_fill_client_order_ids(&state, plugin.as_ref(), &mut fills).await;
            state.observe_polled_fills(&plugin.metadata().id, &fills);
            let proto = ProtoListFillsResponse {
                fills: fills.iter().cloned().map(ProtoFill::from).collect(),
            };
            negotiated_ok(&headers, StatusCode::OK, &proto, &json!({ "fills": fills }))
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn get_asset(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(symbol): Path<String>,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.get_asset(&symbol).await {
        Ok(asset) => {
            let proto = ProtoAsset::from(asset.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &asset)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn get_clock(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    match plugin.get_clock().await {
        Ok(clock) => {
            let proto = ProtoMarketClock::from(clock.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &clock)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

#[derive(Debug, Deserialize)]
struct QuotesQuery {
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    symbols: Option<String>,
}

async fn get_latest_quotes(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<QuotesQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    let mut syms: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    if let Some(raw) = q.symbols.as_deref() {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let up = trimmed.to_ascii_uppercase();
            if seen.insert(up.clone()) {
                syms.push(up);
                if syms.len() >= 50 {
                    break;
                }
            }
        }
    }
    match plugin.get_latest_quotes(&syms).await {
        Ok(quotes) => {
            let proto = ProtoQuotesResponse {
                quotes: quotes.iter().cloned().map(ProtoQuote::from).collect(),
            };
            let mut by_sym = std::collections::BTreeMap::new();
            for item in quotes {
                by_sym.insert(item.symbol.clone(), item);
            }
            let json_body = json!({ "quotes": by_sym });
            negotiated_ok(&headers, StatusCode::OK, &proto, &json_body)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn submit_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<PluginQuery>,
    body: Bytes,
) -> Response {
    let req: OrderRequest = if is_protobuf_request(&headers) {
        match decode_proto::<ProtoSubmitOrderRequest>(&body).and_then(OrderRequest::try_from) {
            Ok(r) => r,
            Err(e) => return error_response(&state, &headers, e),
        }
    } else {
        match serde_json::from_slice::<OrderRequest>(&body) {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::Validation(format!("invalid order JSON payload: {e}")),
                );
            }
        }
    };

    match submit_order_checked(&state, q.plugin.as_deref(), &req, false).await {
        Ok(CheckedOrderSubmission::IdempotentReplay(order)) => {
            let proto = ProtoOrder::from(order.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &order)
        }
        Ok(CheckedOrderSubmission::PendingApproval(pending)) => {
            let proto = ProtoPendingApprovalOrder::from(pending.as_ref());
            negotiated_ok(
                &headers,
                StatusCode::ACCEPTED,
                &proto,
                &json!({
                    "status": "pending_approval",
                    "approval": pending,
                }),
            )
        }
        Ok(CheckedOrderSubmission::Submitted(order)) => {
            let proto = ProtoOrder::from(order.clone());
            negotiated_ok(&headers, StatusCode::CREATED, &proto, &order)
        }
        Ok(CheckedOrderSubmission::PolicyRejected(decision)) => {
            if wants_protobuf(&headers) {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                );
            }
            let mut resp = (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error_code": "policy_rejected",
                    "detail": decision.rejection_reasons.join("; "),
                    "canonical_symbol": decision.canonical_symbol,
                    "verdicts": decision.verdicts,
                })),
            )
                .into_response();
            apply_security_headers(&mut resp, false);
            resp
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

fn authorize_cancel_order(
    state: &GatewayState,
    meta: &gateway_plugin_sdk::PluginMetadata,
    order_id: &str,
) -> Result<(), GatewayError> {
    state
        .config
        .live_locks
        .validate(state.config.environment, meta.environment)?;
    let is_live = meta.environment.is_live() || state.config.environment.is_live();
    let live_enabled = is_live && state.config.live_locks.is_live_unlocked();
    gateway_core::authorize_cedar_cancel_order(
        &meta.id,
        &meta.id,
        &meta.id,
        order_id,
        is_live,
        live_enabled,
    )?;
    Ok(())
}

async fn cancel_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    let meta = plugin.metadata();
    if let Err(e) = authorize_cancel_order(&state, &meta, &id) {
        return error_response(&state, &headers, e);
    }
    let cancel_res = {
        let _arm = state.exit_arming_lock.lock().await;
        let res = plugin.cancel_order(&id).await;
        if res.is_ok() {
            if let Err(err) = state
                .exit_plans
                .lock()
                .await
                .on_exit_order_explicitly_canceled(&id)
            {
                tracing::warn!(order_id = %id, error = %err, "failed persisting exit plan cancel");
            }
        }
        res
    };
    match cancel_res {
        Ok(()) => {
            let proto = ProtoCancelOrderResponse {
                canceled: true,
                order_id: id.clone(),
            };
            negotiated_ok(
                &headers,
                StatusCode::OK,
                &proto,
                &json!({ "canceled": true, "order_id": id }),
            )
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn replace_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<PluginQuery>,
    body: Bytes,
) -> Response {
    let req: ReplaceOrderRequest = if is_protobuf_request(&headers) {
        match decode_proto::<ProtoReplaceOrderRequest>(&body)
            .and_then(gateway_core::proto::proto_replace_order_request_into_domain)
        {
            Ok((_, r)) => r,
            Err(e) => return error_response(&state, &headers, e),
        }
    } else {
        match serde_json::from_slice::<ReplaceOrderRequest>(&body) {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::Validation(format!("invalid replace order JSON: {e}")),
                );
            }
        }
    };

    match replace_order_checked(&state, q.plugin.as_deref(), &id, &req).await {
        Ok(CheckedOrderReplace::Replaced(order)) => {
            let order = *order;
            let proto = ProtoOrder::from(order.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &order)
        }
        Ok(CheckedOrderReplace::PolicyRejected(decision)) => {
            if wants_protobuf(&headers) {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                );
            }
            let mut resp = (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({
                    "error_code": "policy_rejected",
                    "detail": decision.rejection_reasons.join("; "),
                    "canonical_symbol": decision.canonical_symbol,
                    "verdicts": decision.verdicts,
                })),
            )
                .into_response();
            apply_security_headers(&mut resp, false);
            resp
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

async fn set_kill_switch(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: KillSwitchRequest = if is_protobuf_request(&headers) {
        match decode_proto::<ProtoKillSwitchRequest>(&body) {
            Ok(p) => KillSwitchRequest {
                enabled: p.enabled,
                reason: p.reason,
                allow_risk_reducing_closes: p.allow_risk_reducing_closes,
            },
            Err(e) => return error_response(&state, &headers, e),
        }
    } else {
        match serde_json::from_slice::<KillSwitchRequest>(&body) {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::Validation(format!("invalid kill-switch JSON: {e}")),
                );
            }
        }
    };
    match state.update_kill_switch(req.enabled, req.reason, req.allow_risk_reducing_closes).await {
        Ok(updated) => {
            let proto = ProtoKillSwitchState::from(updated.clone());
            negotiated_ok(&headers, StatusCode::OK, &proto, &updated)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// Read current persistent User Trading Preferences (`GET /v1/preferences`, Protobuf or JSON).
async fn get_preferences(State(state): State<Arc<GatewayState>>, headers: HeaderMap) -> Response {
    let prefs = state.current_preferences();
    let proto = ProtoUserTradingPreferences::from(&prefs);
    negotiated_ok(&headers, StatusCode::OK, &proto, &prefs)
}

/// Update and persist User Trading Preferences (`PUT /v1/preferences`, Protobuf or JSON).
async fn put_preferences(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let incoming: UserTradingPreferences = if is_protobuf_request(&headers) {
        match decode_proto::<ProtoUserTradingPreferences>(&body)
            .and_then(UserTradingPreferences::try_from)
        {
            Ok(p) => p,
            Err(e) => return error_response(&state, &headers, e),
        }
    } else {
        match serde_json::from_slice::<UserTradingPreferences>(&body) {
            Ok(p) => p,
            Err(e) => {
                return error_response(
                    &state,
                    &headers,
                    GatewayError::Validation(format!("invalid preferences JSON: {e}")),
                );
            }
        }
    };

    match state.update_preferences(incoming) {
        Ok(saved) => {
            let proto = ProtoUserTradingPreferences::from(&saved);
            negotiated_ok(&headers, StatusCode::OK, &proto, &saved)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// List Stage B pending/resolved operator approval queue (`GET /v1/approvals`).
async fn list_approvals(State(state): State<Arc<GatewayState>>, headers: HeaderMap) -> Response {
    let approvals = state.list_approvals();
    let proto = ProtoListApprovalsResponse {
        approvals: approvals
            .iter()
            .map(ProtoPendingApprovalOrder::from)
            .collect(),
    };
    negotiated_ok(
        &headers,
        StatusCode::OK,
        &proto,
        &json!({ "approvals": approvals }),
    )
}

/// Approve a Stage B pending order (`POST /v1/approvals/{id}/approve`) — serialized under
/// `order_gate_lock` so concurrent approve/reject calls can NEVER race or double-execute, and
/// re-verifies ALL hard Layer 1 + Layer 2 rules against live broker state before submitting!
async fn approve_pending_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    body: Bytes,
) -> Response {
    let note = if body.is_empty() {
        None
    } else {
        serde_json::from_slice::<ApprovalResolutionRequest>(&body)
            .ok()
            .and_then(|r| r.note)
    };

    let (response, pending_fill) = {
        let _gate = state.order_gate_lock.lock().await;
        let Some(pending) = state.get_approval(&approval_id) else {
            return error_response(
                &state,
                &headers,
                GatewayError::NotFound(format!("approval {approval_id:?} not found")),
            );
        };
        if pending.status != ApprovalStatus::Pending {
            return error_response(
                &state,
                &headers,
                GatewayError::Conflict(format!(
                    "approval {approval_id:?} is already resolved ({:?})",
                    pending.status
                )),
            );
        }

        match submit_order_checked_locked(&state, Some(&pending.plugin_id), &pending.request, true)
            .await
        {
            Ok((CheckedOrderSubmission::Submitted(order), pending_fill))
            | Ok((CheckedOrderSubmission::IdempotentReplay(order), pending_fill)) => {
                let resolved = match state.resolve_approval(
                    &approval_id,
                    ApprovalStatus::Approved,
                    note,
                    Some(order.id.clone()),
                ) {
                    Ok(r) => Some(r),
                    Err(e) => return error_response(&state, &headers, e),
                };
                let proto = ProtoOrder::from(order.clone());
                let resp = negotiated_ok(
                    &headers,
                    StatusCode::OK,
                    &proto,
                    &json!({
                        "approved": true,
                        "approval": resolved,
                        "order": order,
                    }),
                );
                (resp, pending_fill)
            }
            Ok((CheckedOrderSubmission::PolicyRejected(decision), _)) => (
                error_response(
                    &state,
                    &headers,
                    GatewayError::PolicyRejected(decision.rejection_reasons.join("; ")),
                ),
                None,
            ),
            Ok((CheckedOrderSubmission::PendingApproval(_), _)) => (
                error_response(
                    &state,
                    &headers,
                    GatewayError::Conflict("unexpected recursive pending approval".into()),
                ),
                None,
            ),
            Err(e) => (error_response(&state, &headers, e), None),
        }
    };
    if let Some(event) = pending_fill {
        dispatch_deduplicated_fill_event_async(&state, event).await;
    }
    response
}

/// Reject a Stage B pending order (`POST /v1/approvals/{id}/reject`) — serialized under
/// `order_gate_lock` and never calls the broker!
async fn reject_pending_order(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    body: Bytes,
) -> Response {
    let note = if body.is_empty() {
        Some("rejected by operator".to_string())
    } else {
        serde_json::from_slice::<ApprovalResolutionRequest>(&body)
            .ok()
            .and_then(|r| r.note)
            .or_else(|| Some("rejected by operator".to_string()))
    };
    let _gate = state.order_gate_lock.lock().await;
    let Some(pending) = state.get_approval(&approval_id) else {
        return error_response(
            &state,
            &headers,
            GatewayError::NotFound(format!("approval {approval_id:?} not found")),
        );
    };
    if pending.status != ApprovalStatus::Pending {
        return error_response(
            &state,
            &headers,
            GatewayError::Conflict(format!("approval {approval_id:?} already resolved")),
        );
    }
    let submission = crate::submission::Submission::new(
        &state.config.vault_dir, &pending.plugin_id, &pending.request.client_order_id,
    );
    if let Err(err) = submission.check_absent() {
        return error_response(&state, &headers, err);
    }
    match state.resolve_approval(&approval_id, ApprovalStatus::Rejected, note, None) {
        Ok(resolved) => {
            let proto = ProtoPendingApprovalOrder::from(&resolved);
            negotiated_ok(&headers, StatusCode::OK, &proto, &resolved)
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// List recent secret-redacted Trade Alerts (`GET /v1/alerts`, Protobuf or JSON).
async fn list_alerts(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<AlertsQuery>,
) -> Response {
    let alerts = state.list_alerts(q.limit.unwrap_or(50));
    let proto = ProtoListTradeAlertsResponse {
        alerts: alerts.iter().map(ProtoTradeAlert::from).collect(),
    };
    negotiated_ok(
        &headers,
        StatusCode::OK,
        &proto,
        &json!({ "alerts": alerts }),
    )
}

/// Write-only alert destination registration (`POST /v1/alerts/destinations`) — NEVER echoes URL/token!
async fn save_alert_destination(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(req): Json<SaveAlertDestinationRequest>,
) -> Response {
    match state.save_alert_destination(req) {
        Ok(status) => Json(json!({
            "saved": true,
            "write_only": true,
            "revealable": false,
            "destination": status,
        }))
        .into_response(),
        Err(e) => error_response(&state, &headers, e),
    }
}

/// Metadata-only alert destination status (`GET /v1/alerts/destinations/status`) — ZERO secret URL/token!
async fn alert_destinations_status(State(state): State<Arc<GatewayState>>) -> Response {
    let destinations = state.list_alert_destination_statuses();
    Json(json!({
        "write_only": true,
        "revealable": false,
        "notify_hub_configured": state.config.notify_hub.is_some(),
        "notify_hub_transport": state.config.notify_hub.as_ref().map(|c| c.transport.as_str()),
        "bark_configured": state.config.bark.is_some(),
        "bark_preview": state.config.bark.as_ref().map(|c| c.preview.as_str()),
        "destinations": destinations,
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct TestAlertRequest {
    #[serde(default)]
    message: Option<String>,
}

/// Synchronously dispatch a redacted test alert via NotifyHub and/or Bark (`POST /v1/alerts/test`).
async fn send_test_alert(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    payload: Option<Json<TestAlertRequest>>,
) -> Response {
    let msg = payload.and_then(|Json(p)| p.message);
    match state.send_test_push_alerts(msg.as_deref()).await {
        Ok(receipts) => {
            let sent = receipts.iter().any(|r| r.ok);
            let primary = receipts.first().cloned();
            Json(json!({
                "sent": sent,
                "receipt": primary,
                "receipts": receipts,
            }))
            .into_response()
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// Write-only credential save (`POST /v1/credentials`).
async fn save_credentials(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(req): Json<SaveCredentialsRequest>,
) -> Response {
    if let Err(e) = state.validate_broker_credentials_request(&req) {
        return error_response(&state, &headers, e);
    }
    let status = match state.vault.save_credentials(req) {
        Ok(st) => st,
        Err(e) => return error_response(&state, &headers, e),
    };

    let activated = match state.try_activate_builtin_from_vault(
        &status.profile_id,
        &status.plugin_id,
        status.environment,
    ) {
        Ok(v) => v,
        Err(e) => return error_response(&state, &headers, e),
    };

    Json(json!({
        "saved": true,
        "write_only": true,
        "revealable": false,
        "plugin_activated": activated,
        "status": status,
    }))
    .into_response()
}

/// Metadata-only credential status (`GET /v1/credentials/status`).
async fn credentials_status(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<CredentialStatusQuery>,
) -> Response {
    if let Some(ref pid) = q.profile_id {
        match state.get_broker_credential_status(pid) {
            Some(status) => {
                let proto = ProtoListCredentialsStatusResponse {
                    write_only: true,
                    revealable: false,
                    profiles: vec![status.clone().into()],
                };
                negotiated_ok(
                    &headers,
                    StatusCode::OK,
                    &proto,
                    &json!({
                        "write_only": true,
                        "revealable": false,
                        "profile": status,
                    }),
                )
            }
            None => error_response(
                &state,
                &headers,
                GatewayError::NotFound(format!("credential profile {pid:?} not configured")),
            ),
        }
    } else {
        let profiles = state.list_broker_credential_statuses();
        let proto = ProtoListCredentialsStatusResponse {
            write_only: true,
            revealable: false,
            profiles: profiles.iter().cloned().map(Into::into).collect(),
        };
        negotiated_ok(
            &headers,
            StatusCode::OK,
            &proto,
            &json!({
                "write_only": true,
                "revealable": false,
                "profiles": profiles,
            }),
        )
    }
}

#[derive(Debug, Deserialize)]
struct RegisterFillCallbackRequest {
    callback_url: String,
}

/// Register a signed programmatic fill callback URL (`POST /v1/callbacks/register`).
///
/// Requires `TRADE_GATEWAY_AUTH_TOKEN` to be configured and authenticated via bearer middleware.
async fn register_fill_callback(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterFillCallbackRequest>,
) -> Response {
    let has_token = state
        .config
        .auth_token
        .as_ref()
        .is_some_and(|t| !t.expose_secret().trim().is_empty());
    if !has_token {
        return error_response(
            &state,
            &headers,
            GatewayError::Auth(
                "callback registration requires TRADE_GATEWAY_AUTH_TOKEN to be configured for HMAC signing"
                    .to_string(),
            ),
        );
    }
    match state.fill_callbacks.register(&req.callback_url) {
        Ok(validated_url) => {
            let mut resp = (
                StatusCode::OK,
                Json(json!({
                    "registered": true,
                    "callback_url": validated_url,
                })),
            )
                .into_response();
            apply_security_headers(&mut resp, false);
            resp
        }
        Err(e) => error_response(&state, &headers, e),
    }
}

/// Metadata-only fill callback registration & dispatch status (`GET /v1/callbacks/status`).
async fn fill_callbacks_status(State(state): State<Arc<GatewayState>>) -> Response {
    let mut resp = (StatusCode::OK, Json(state.fill_callbacks.status())).into_response();
    apply_security_headers(&mut resp, false);
    resp
}

/// Read-only inspection of gateway-owned write-ahead exit arming plans (`GET /v1/exit-plans`).
async fn list_exit_plans(State(state): State<Arc<GatewayState>>) -> Response {
    let plans = state.exit_plans.lock().await.list_all();
    let mut resp = (StatusCode::OK, Json(json!({ "plans": plans }))).into_response();
    apply_security_headers(&mut resp, false);
    resp
}

/// Read-only inspection of active IRS 30-day wash-sale cooldowns (`GET /v1/wash-sales`).
async fn list_wash_sales(
    State(state): State<Arc<GatewayState>>,
    headers: HeaderMap,
    Query(q): Query<PluginQuery>,
) -> Response {
    let plugin = match state.registry.resolve(q.plugin.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(&state, &headers, e),
    };
    let policy = state.current_risk_policy().wash_sale_policy;
    let (cooldowns, impact) = if policy.tracks_in_ui() {
        let fills = plugin
            .list_fills(&FillFilter {
                symbol: None,
                limit: Some(500),
            })
            .await
            .unwrap_or_default();
        let cooldowns = state.active_wash_sale_cooldowns(&fills).await;
        let impact = gateway_core::compute_wash_sale_impact(&fills, &cooldowns);
        (cooldowns, Some(impact))
    } else {
        (Vec::new(), None)
    };
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "wash_sale_policy": policy.as_str(),
            "cooldowns": cooldowns,
            "impact": impact,
        })),
    )
        .into_response();
    apply_security_headers(&mut resp, false);
    resp
}

/// Build the complete Axum router with binary Protobuf `/rpc`, negotiated `/v1/*` endpoints,
/// User Trading Preferences, Stage B Approval Queue, Trade Alerts, k3s `/healthz` + `/readyz`,
/// write-only credential vault, embedded zero-leak UI, and security middleware.
pub fn build_router(state: Arc<GatewayState>) -> Router {
    Router::new()
        // Lightweight embedded local control/config UI (write-only credentials, zero reveal)
        .route("/", get(ui_index))
        .route("/assets/app.css", get(ui_css))
        .route("/assets/app.js", get(ui_js))
        // Kubernetes / k3s liveness & readiness probes
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        // Binary Protobuf RPC endpoint (`quant-agent` <-> gateway, plugins, edge)
        .route("/rpc", post(protobuf_rpc_endpoint))
        // Core Trade API Gateway contract (Protobuf via Accept/Content-Type + JSON for local UI)
        .route("/v1/plugins", get(list_plugins))
        .route("/v1/account", get(get_account))
        .route("/v1/positions", get(list_positions))
        .route("/v1/orders", get(list_orders).post(submit_order))
        .route("/v1/orders/by-client-id/{cid}", get(get_order_by_client_id))
        .route(
            "/v1/orders/{id}",
            get(get_order).delete(cancel_order).patch(replace_order),
        )
        .route("/v1/fills", get(list_fills))
        .route("/v1/assets/{symbol}", get(get_asset))
        .route("/v1/clock", get(get_clock))
        .route("/v1/quotes/latest", get(get_latest_quotes))
        .route("/v1/kill-switch", post(set_kill_switch))
        // Gateway-enforced User Trading Preferences & Stage B Approval Queue
        .route("/v1/preferences", get(get_preferences).put(put_preferences))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}/approve", post(approve_pending_order))
        .route("/v1/approvals/{id}/reject", post(reject_pending_order))
        // Secret-redacted Trade Alerts & strictly write-only alert destinations
        .route("/v1/alerts", get(list_alerts))
        .route("/v1/alerts/test", post(send_test_alert))
        .route("/v1/alerts/destinations", post(save_alert_destination))
        .route(
            "/v1/alerts/destinations/status",
            get(alert_destinations_status),
        )
        // Programmatic HMAC-signed order-fill callback registration & status
        .route("/v1/callbacks/register", post(register_fill_callback))
        .route("/v1/callbacks/status", get(fill_callbacks_status))
        .route("/v1/exit-plans", get(list_exit_plans))
        .route("/v1/wash-sales", get(list_wash_sales))
        // STRICT write-only broker credential vault API (ZERO GET secret!)
        .route("/v1/credentials", post(save_credentials))
        .route("/v1/credentials/status", get(credentials_status))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

#[cfg(test)]
mod fill_enrichment_tests {
    use super::*;
    use gateway_core::{Fill, FixedDecimal, OrderSide, OrderStatus, OrderType, SecretString, TimeInForce};
    use gateway_plugin_sdk::PluginRegistry;
    use plugin_papersim::PaperSimPlugin;

    #[tokio::test]
    async fn enrich_fill_client_order_ids_recovers_missing_cid_from_ledger_and_broker_orders() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
        let reg = PluginRegistry::new("papersim");
        reg.register(sim.clone()).expect("register");
        let mut cfg = crate::state::GatewayServerConfig::test_paper(dir.path().to_path_buf());
        cfg.auth_token = Some(SecretString::new("test-gateway-auth-token-ok"));
        let state = GatewayState::new(cfg, reg).expect("state");

        let ord = Order {
            id: "ord-ledger-1".to_string(),
            client_order_id: "qv-ag_val-abc".to_string(),
            plugin_id: "papersim".to_string(),
            symbol: "LYB".to_string(),
            broker_symbol: "LYB".to_string(),
            asset_class: AssetClass::UsEquity,
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(gateway_core::FixedDecimal::from_i64(5).unwrap()),
            notional: None,
            filled_qty: gateway_core::FixedDecimal::from_i64(5).unwrap(),
            limit_price: Some(gateway_core::FixedDecimal::from_i64(80).unwrap()),
            stop_price: None,
            filled_avg_price: Some(gateway_core::FixedDecimal::from_i64(80).unwrap()),
            status: OrderStatus::Filled,
            raw_status: "filled".to_string(),
            position_intent: None,
            parent_order_id: None,
            legs: Vec::new(),
            submitted_at_utc: Some("2026-12-29T15:02:01Z".to_string()),
            filled_at_utc: Some("2026-12-29T15:02:10Z".to_string()),
            extended_hours: false,
        };
        state
            .idempotency
            .lock()
            .await
            .record("papersim", "qv-ag_val-abc", ord);

        let mut fills = vec![Fill {
            id: "fill-1".to_string(),
            order_id: "ord-ledger-1".to_string(),
            client_order_id: None,
            plugin_id: "papersim".to_string(),
            symbol: "LYB".to_string(),
            broker_symbol: "LYB".to_string(),
            side: OrderSide::Buy,
            qty: gateway_core::FixedDecimal::from_i64(5).unwrap(),
            price: gateway_core::FixedDecimal::from_i64(80).unwrap(),
            executed_at_utc: "2026-12-29T15:02:10Z".to_string(),
        }];

        enrich_fill_client_order_ids(&state, sim.as_ref(), &mut fills).await;
        assert_eq!(fills[0].client_order_id.as_deref(), Some("qv-ag_val-abc"));
    }
}
