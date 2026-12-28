//! Zero-mock regression tests covering all gateway audit fixes across:
//! - `routes.rs`: instant-fill callback release of `order_gate_lock`, write-ahead plan merge,
//!   serialized cancel/replace under `exit_arming_lock`, `list_fills` limit 100, opening short plans.
//! - `exit_arming.rs`: `wait_for_order_terminal` fill abort, filled-qty subtraction, cross-owner
//!   coverage via `sibling_deduped_open_closing_qty`, stable `idempotency_key`, partial entry guard,
//!   terminal adoption guard, fail-closed CID lookup errors, `replace_order` total qty, externally
//!   replaced exit (`raw_status == "replaced"`), equity clock fail-closed, eventual-consistency grace
//!   polls, and full short-side awareness.
//! - `state.rs`: corrupt `kill_switch.json` fail-closed, persist-before-mutate under write locks,
//!   and bounded alert dispatch semaphore (64).
//! - `main.rs`: fail-closed startup on invalid numeric/boolean risk policy env vars.
//! - `fill_watcher.rs`: trimmed HMAC token, `parent_order_id` enforcement, mark-seen-after-dispatch
//!   with bounded retry rounds, unknown side rejection, capped `tracked_order_ids`, credential
//!   fingerprinting for WS rotation, and non-blocking WS read loop.
//! - `gateway-core`: OCO `stop_loss.limit_price` validation and `FixedDecimal` -> `DecimalValue`
//!   saturation on overflow.
//! - `plugin-alpaca`: unknown side rejection, `list_orders` default 500, and bounded paginated
//!   `list_fills` filtering by symbol.

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoCancelOrderRequest, ProtoKillSwitchRequest,
    ProtoKillSwitchState, ProtoOrder, ProtoReplaceOrderRequest, ProtoSubmitOrderRequest,
    CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{
    canonical_symbol_eq, canonicalize_symbol, evaluate_pre_trade_policy, is_occ_option_symbol,
    Account, AlertDestinationKind, ApprovalStatus, Asset, AssetClass, ExecutionEnvironment, Fill,
    FillFilter, FixedDecimal, GatewayError, HealthStatus, KillSwitchState, LiveSafetyLocks,
    MarketClock, Order, OrderClass, OrderFillCallbackEvent, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, PluginCapabilities, PolicyContext, Position, PositionIntent,
    ReplaceOrderRequest, RiskPolicyConfig, SaveAlertDestinationRequest, SecretString, StopLossSpec,
    TakeProfitSpec, TimeInForce, TradeAlertKind,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, TradeUpdatesStreamSpec,
    PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::exit_arming::{
    arm_exit_on_fill_event, arm_or_upsize_exit_for_plan, deterministic_gateway_exit_client_order_id,
    reconcile_exit_plans_for_plugin, GatewayExitPlanStatus, GatewayPendingExitPlan,
    ZERO_POSITION_COMPLETE_GRACE_POLLS,
};
use gateway_server::fill_watcher::{
    detect_active_child_legs, handle_realtime_fill_event, parse_alpaca_trade_update_event,
    poll_plugin_once, sign_fill_callback_payload, spawn_fill_watcher,
    trade_updates_stream_fingerprint, verify_fill_callback_signature, SeenFillStore,
    HEADER_GATEWAY_SIGNATURE, HEADER_GATEWAY_TIMESTAMP, MAX_CALLBACK_FILL_DELIVERY_ROUNDS,
    MAX_TRACKED_ORDER_IDS,
};
use gateway_server::state::MAX_CONCURRENT_ALERT_DISPATCHES;
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{
    parse_alpaca_fills_json, parse_alpaca_order_json, AlpacaCredentials, AlpacaPlugin,
    AlpacaPluginConfig,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex};
use tokio_tungstenite::tungstenite::Message;

struct Latch {
    tx: watch::Sender<bool>,
    _rx: watch::Receiver<bool>,
}

impl Latch {
    fn new() -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        Arc::new(Self { tx, _rx: rx })
    }

    fn open(&self) {
        let _ = self.tx.send_replace(true);
    }

    async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }
}

fn fd(s: &str) -> FixedDecimal {
    FixedDecimal::from_str_rounded(s).unwrap()
}

fn sample_order(
    id: &str,
    cid: &str,
    symbol: &str,
    side: OrderSide,
    order_type: OrderType,
    order_class: OrderClass,
    qty: &str,
) -> Order {
    Order {
        id: id.to_string(),
        client_order_id: cid.to_string(),
        plugin_id: "localex".to_string(),
        symbol: symbol.to_string(),
        broker_symbol: symbol.to_string(),
        asset_class: if is_occ_option_symbol(symbol) {
            AssetClass::UsOption
        } else {
            AssetClass::UsEquity
        },
        side,
        order_type,
        order_class,
        time_in_force: TimeInForce::Day,
        qty: Some(fd(qty)),
        notional: None,
        filled_qty: FixedDecimal::ZERO,
        filled_avg_price: None,
        limit_price: None,
        stop_price: None,
        extended_hours: false,
        status: OrderStatus::Submitted,
        raw_status: "accepted".to_string(),
        position_intent: None,
        submitted_at_utc: Some(Utc::now().to_rfc3339()),
        filled_at_utc: None,
        parent_order_id: None,
        legs: Vec::new(),
    }
}

fn sample_position(symbol: &str, qty: &str, current_price: &str) -> Position {
    let q = fd(qty);
    let px = fd(current_price);
    Position {
        symbol: symbol.to_string(),
        broker_symbol: symbol.to_string(),
        asset_class: if is_occ_option_symbol(symbol) {
            AssetClass::UsOption
        } else {
            AssetClass::UsEquity
        },
        qty: q,
        avg_entry_price: px,
        current_price: px,
        market_value: q.checked_mul(px).unwrap_or(FixedDecimal::ZERO),
        unrealized_pl: FixedDecimal::ZERO,
        cost_basis: q.abs().ok().and_then(|a| a.checked_mul(px).ok()),
    }
}

#[derive(Default)]
struct ExchangeLedger {
    seq: u64,
    orders: Vec<Order>,
    positions: BTreeMap<String, Position>,
    fills: Vec<Fill>,
    submitted_requests: Vec<OrderRequest>,
    replaced_requests: Vec<(String, ReplaceOrderRequest)>,
    canceled_ids: Vec<String>,
    last_fill_filter_limit: Option<usize>,
    instant_fill_price: Option<FixedDecimal>,
    instant_fill_once: Option<FixedDecimal>,
    clock_override: Option<Result<MarketClock, String>>,
    has_explicit_clock: bool,
    cancel_fills_order_qty: Option<(OrderStatus, FixedDecimal)>,
    cancel_updates_position: Option<(String, Position)>,
    cancel_adds_order: Option<Order>,
    fail_open_orders_count: usize,
    fail_list_positions_after_cancel_count: usize,
    fail_cid_lookup_count: usize,
    fail_submit_with_terminal: Option<OrderStatus>,
    fail_replace_non_transient: bool,
    submit_entered: Option<Arc<Latch>>,
    submit_release: Option<Arc<Latch>>,
    ws_spec: Option<TradeUpdatesStreamSpec>,
}

struct LocalExchangePlugin {
    plugin_id: String,
    caps: PluginCapabilities,
    ledger: Arc<Mutex<ExchangeLedger>>,
}

impl LocalExchangePlugin {
    fn new(
        plugin_id: &str,
        supports_bracket: bool,
        supports_oco: bool,
        supports_replace: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            plugin_id: plugin_id.to_string(),
            caps: PluginCapabilities {
                supports_paper: true,
                supports_live: false,
                supports_equities: true,
                supports_options: true,
                supports_fractional: true,
                supports_extended_hours: true,
                supports_bracket_orders: supports_bracket,
                supports_oco_orders: supports_oco,
                supports_order_replace: supports_replace,
            },
            ledger: Arc::new(Mutex::new(ExchangeLedger::default())),
        })
    }
}

#[async_trait]
impl BrokerPlugin for LocalExchangePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.plugin_id.clone(),
            name: "LocalExchange".to_string(),
            version: "1.0.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Deterministic in-process exchange for audit regression tests".to_string(),
            capabilities: self.caps.clone(),
            credential_fields: Vec::new(),
        }
    }

    fn has_explicit_clock_override(&self) -> bool {
        self.ledger
            .try_lock()
            .map(|g| g.has_explicit_clock)
            .unwrap_or(false)
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        let g = self.ledger.lock().await;
        if let Some(ref res) = g.clock_override {
            return res.clone().map_err(GatewayError::Unavailable);
        }
        Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: true,
            next_open_utc: "2026-12-25T14:30:00Z".to_string(),
            next_close_utc: "2026-12-24T21:00:00Z".to_string(),
            session_phase: "regular".to_string(),
            can_trade_equities: true,
            can_trade_options: true,
            is_extended_hours: false,
            schedule_mode: "23_5".to_string(),
        })
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.plugin_id.clone(),
            environment: ExecutionEnvironment::Paper,
            message: "ok".to_string(),
            latency_ms: Some(1),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: self.plugin_id.clone(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA-AUDIT".to_string(),
            account_label: "***AUDIT".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: fd("100000"),
            buying_power: fd("200000"),
            equity: fd("100000"),
            non_marginable_buying_power: Some(fd("100000")),
            last_equity: Some(fd("100000")),
            options_trading_level: 2,
            shorting_enabled: true,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let mut g = self.ledger.lock().await;
        if g.fail_list_positions_after_cancel_count > 0 && !g.canceled_ids.is_empty() {
            g.fail_list_positions_after_cancel_count -= 1;
            return Err(GatewayError::Unavailable(
                "transient list_positions 503 after cancel".to_string(),
            ));
        }
        Ok(g.positions.values().cloned().collect())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let mut g = self.ledger.lock().await;
        let status = filter.status.as_deref().unwrap_or("all");
        if status == "open" && g.fail_open_orders_count > 0 {
            g.fail_open_orders_count -= 1;
            return Err(GatewayError::Unavailable(
                "transient open list_orders 503 after cancel".to_string(),
            ));
        }
        Ok(g.orders
            .iter()
            .filter(|o| match status {
                "open" => !o.status.is_terminal(),
                "closed" => o.status.is_terminal(),
                _ => true,
            })
            .filter(|o| {
                filter.symbols.is_empty()
                    || filter
                        .symbols
                        .iter()
                        .any(|s| canonical_symbol_eq(&o.symbol, s))
            })
            .cloned()
            .collect())
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let mut g = self.ledger.lock().await;
        g.last_fill_filter_limit = filter.limit;
        Ok(g.fills
            .iter()
            .filter(|f| {
                filter
                    .symbol
                    .as_deref()
                    .is_none_or(|s| canonical_symbol_eq(&f.symbol, s))
            })
            .cloned()
            .collect())
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let canon = canonicalize_symbol(symbol);
        let is_opt = is_occ_option_symbol(&canon);
        Ok(Asset {
            symbol: canon.clone(),
            broker_symbol: canon,
            asset_class: if is_opt {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            },
            name: "Audit Asset".to_string(),
            exchange: "XNYS".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: true,
            shortable: !is_opt,
            easy_to_borrow: !is_opt,
            fractionable: !is_opt,
            overnight_tradable: !is_opt,
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        let (entered, release) = {
            let mut g = self.ledger.lock().await;
            (g.submit_entered.take(), g.submit_release.take())
        };
        if let Some(n) = entered {
            n.open();
        }
        if let Some(n) = release {
            n.wait().await;
        }

        let mut g = self.ledger.lock().await;
        g.submitted_requests.push(request.clone());
        g.seq += 1;
        let id = format!("loc-ord-{}", g.seq);
        let canon = canonicalize_symbol(&request.symbol);

        if let Some(term_status) = g.fail_submit_with_terminal.take() {
            let mut ord = sample_order(
                &id,
                &request.client_order_id,
                &canon,
                request.side,
                request.order_type,
                request.order_class,
                &request.qty.unwrap_or(FixedDecimal::ONE).to_string(),
            );
            ord.plugin_id = self.plugin_id.clone();
            ord.status = term_status;
            ord.raw_status = format!("{term_status:?}").to_ascii_lowercase();
            g.orders.push(ord);
            return Err(GatewayError::Unavailable("submit timed out".to_string()));
        }

        let mut ord = sample_order(
            &id,
            &request.client_order_id,
            &canon,
            request.side,
            request.order_type,
            request.order_class,
            &request.qty.unwrap_or(FixedDecimal::ONE).to_string(),
        );
        ord.plugin_id = self.plugin_id.clone();
        ord.limit_price = request.limit_price;
        ord.stop_price = request.stop_price;
        ord.time_in_force = request.time_in_force;
        ord.extended_hours = request.extended_hours;
        ord.position_intent = request.position_intent;

        if let Some(px) = g.instant_fill_once.take().or(g.instant_fill_price) {
            let qty = request.qty.unwrap_or(FixedDecimal::ONE);
            ord.status = OrderStatus::Filled;
            ord.raw_status = "filled".to_string();
            ord.filled_qty = qty;
            ord.filled_avg_price = Some(px);
            ord.filled_at_utc = Some(Utc::now().to_rfc3339());
            let signed = match request.side {
                OrderSide::Buy => qty,
                OrderSide::Sell => qty.checked_neg().unwrap(),
            };
            let prev = g
                .positions
                .get(&canon)
                .map(|p| p.qty)
                .unwrap_or(FixedDecimal::ZERO);
            let next_qty = prev.saturating_add(signed);
            if next_qty.is_zero() {
                g.positions.remove(&canon);
            } else {
                g.positions
                    .insert(canon.clone(), sample_position(&canon, &next_qty.to_string(), &px.to_string()));
            }
            let fid = format!("fill-{}", g.seq);
            g.fills.insert(
                0,
                Fill {
                    id: fid,
                    order_id: id.clone(),
                    client_order_id: Some(request.client_order_id.clone()),
                    plugin_id: self.plugin_id.clone(),
                    symbol: canon,
                    broker_symbol: request.symbol.clone(),
                    side: request.side,
                    qty,
                    price: px,
                    executed_at_utc: Utc::now().to_rfc3339(),
                },
            );
        }

        g.orders.push(ord.clone());
        Ok(ord)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let mut g = self.ledger.lock().await;
        g.canceled_ids.push(order_id.to_string());
        let override_fill = g.cancel_fills_order_qty.take();
        if let Some(ord) = g.orders.iter_mut().find(|o| o.id == order_id) {
            if let Some((status, filled_qty)) = override_fill {
                ord.status = status;
                ord.raw_status = format!("{status:?}").to_ascii_lowercase();
                ord.filled_qty = filled_qty;
            } else {
                ord.status = OrderStatus::Canceled;
                ord.raw_status = "canceled".to_string();
            }
        }
        if let Some((sym, pos)) = g.cancel_updates_position.take() {
            g.positions.insert(sym, pos);
        }
        if let Some(new_ord) = g.cancel_adds_order.take() {
            g.orders.push(new_ord);
        }
        Ok(())
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        let mut g = self.ledger.lock().await;
        g.replaced_requests
            .push((order_id.to_string(), request.clone()));
        if g.fail_replace_non_transient {
            g.fail_replace_non_transient = false;
            return Err(GatewayError::OrderRejected {
                status: 422,
                message: "replace rejected".to_string(),
            });
        }
        g.seq += 1;
        let new_id = format!("loc-ord-{}", g.seq);
        let mut next = {
            let old = g
                .orders
                .iter_mut()
                .find(|o| o.id == order_id)
                .ok_or_else(|| GatewayError::NotFound(order_id.to_string()))?;
            old.status = OrderStatus::Canceled;
            old.raw_status = "replaced".to_string();
            old.clone()
        };
        next.id = new_id;
        next.status = OrderStatus::Submitted;
        next.raw_status = "accepted".to_string();
        if let Some(q) = request.qty {
            next.qty = Some(q);
        }
        if let Some(lp) = request.limit_price {
            next.limit_price = Some(lp);
        }
        if let Some(sp) = request.stop_price {
            next.stop_price = Some(sp);
        }
        if let Some(ref cid) = request.client_order_id {
            next.client_order_id = cid.clone();
        }
        g.orders.push(next.clone());
        Ok(next)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let mut g = self.ledger.lock().await;
        if g.fail_cid_lookup_count > 0 {
            g.fail_cid_lookup_count -= 1;
            return Err(GatewayError::Unavailable("cid lookup 503".to_string()));
        }
        Ok(g.orders
            .iter()
            .rev()
            .find(|o| o.client_order_id == client_order_id)
            .cloned())
    }

    fn trade_updates_stream(&self) -> Option<TradeUpdatesStreamSpec> {
        self.ledger.try_lock().ok().and_then(|g| g.ws_spec.clone())
    }
}

async fn start_server(
    vault_dir: PathBuf,
    broker: Arc<LocalExchangePlugin>,
    customize: impl FnOnce(&mut GatewayServerConfig),
) -> (String, Arc<GatewayState>, tokio::task::JoinHandle<()>) {
    let mut cfg = GatewayServerConfig::test_paper(vault_dir);
    cfg.exit_retry_base_delay = Duration::from_millis(10);
    cfg.callback_retry_base_delay = Duration::from_millis(10);
    cfg.callback_retry_attempts = 2;
    customize(&mut cfg);
    let registry = PluginRegistry::new(&broker.plugin_id);
    registry.register(broker).unwrap();
    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let st_clone = Arc::clone(&state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(st_clone)).await;
    });
    (base, state, handle)
}

#[tokio::test]
async fn instant_fill_callback_releases_order_gate_lock_trims_token_and_fetches_100_fills() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", true, true, true);
    broker.ledger.lock().await.instant_fill_price = Some(fd("100.00"));

    let raw_token_padded = "  audit-shared-secret-token-98765  \n";
    let clean_token = "audit-shared-secret-token-98765";

    let cb_done = Latch::new();
    let cb_verified = Arc::new(AtomicBool::new(false));
    let nested_status = Arc::new(AtomicUsize::new(0));
    let gw_base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_url = format!("http://{}/cb", cb_listener.local_addr().unwrap());
    let cb_done_s = Arc::clone(&cb_done);
    let cb_verified_s = Arc::clone(&cb_verified);
    let nested_status_s = Arc::clone(&nested_status);
    let gw_base_s = Arc::clone(&gw_base_slot);

    let cb_app = Router::new().route(
        "/cb",
        post(move |headers: HeaderMap, body: Bytes| {
            let cb_done_s = Arc::clone(&cb_done_s);
            let cb_verified_s = Arc::clone(&cb_verified_s);
            let nested_status_s = Arc::clone(&nested_status_s);
            let gw_base_s = Arc::clone(&gw_base_s);
            async move {
                let ts: i64 = headers
                    .get(HEADER_GATEWAY_TIMESTAMP)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let sig = headers
                    .get(HEADER_GATEWAY_SIGNATURE)
                    .unwrap()
                    .to_str()
                    .unwrap();
                if verify_fill_callback_signature(clean_token, ts, &body, sig) {
                    cb_verified_s.store(true, Ordering::SeqCst);
                }
                let ev: OrderFillCallbackEvent = serde_json::from_slice(&body).unwrap();
                if ev.client_order_id == "cid-instant-parent" {
                    // Re-enter gateway POST /v1/orders while inside the callback handler;
                    // this would deadlock if `order_gate_lock` were held across dispatch.
                    let gw_base = gw_base_s.lock().await.clone();
                    let resp = reqwest::Client::new()
                        .post(format!("{gw_base}/v1/orders"))
                        .header("Authorization", format!("Bearer {clean_token}"))
                        .json(&json!({
                            "symbol": "MSFT",
                            "side": "buy",
                            "order_type": "market",
                            "order_class": "simple",
                            "time_in_force": "day",
                            "qty": "1",
                            "reference_price": "100.00",
                            "client_order_id": "cid-nested-reentry"
                        }))
                        .send()
                        .await
                        .unwrap();
                    nested_status_s.store(resp.status().as_u16() as usize, Ordering::SeqCst);
                    cb_done_s.open();
                }
                StatusCode::OK
            }
        }),
    );
    let cb_handle = tokio::spawn(async move {
        let _ = axum::serve(cb_listener, cb_app).await;
    });

    let (base, state, gw_handle) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.auth_token = Some(SecretString::new(raw_token_padded));
        c.fill_callback_urls = vec![cb_url];
        c.risk_policy.require_bracket_on_entry = false;
    })
    .await;
    *gw_base_slot.lock().await = base.clone();

    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        reqwest::Client::new()
            .post(format!("{base}/v1/orders"))
            .header("Authorization", format!("Bearer {clean_token}"))
            .json(&json!({
                "symbol": "AAPL",
                "side": "buy",
                "order_type": "market",
                "order_class": "simple",
                "time_in_force": "day",
                "qty": "1",
                "reference_price": "100.00",
                "client_order_id": "cid-instant-parent"
            }))
            .send(),
    )
    .await
    .expect("instant fill submit must not deadlock")
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // OrderFilled alert must be synchronously visible even when callback runs asynchronously.
    assert!(state
        .list_alerts(20)
        .iter()
        .any(|a| a.kind == TradeAlertKind::OrderFilled));
    assert_eq!(broker.ledger.lock().await.last_fill_filter_limit, Some(100));

    tokio::time::timeout(Duration::from_secs(5), cb_done.wait())
        .await
        .expect("callback must finish nested order submission without deadlock");
    assert!(
        cb_verified.load(Ordering::SeqCst),
        "signature must match trimmed auth token"
    );
    assert_eq!(nested_status.load(Ordering::SeqCst), 201);

    gw_handle.abort();
    cb_handle.abort();
}

#[tokio::test]
async fn write_ahead_plan_merge_preserves_concurrent_ws_armed_state_and_cancel_replace_serialize() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", false, false, true);
    let entered = Latch::new();
    let release = Latch::new();
    {
        let mut g = broker.ledger.lock().await;
        g.submit_entered = Some(Arc::clone(&entered));
        g.submit_release = Some(Arc::clone(&release));
    }

    let (base, state, gw_handle) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.risk_policy.require_bracket_on_entry = false;
    })
    .await;

    let base_submit = base.clone();
    let submit_task = tokio::spawn(async move {
        reqwest::Client::new()
            .post(format!("{base_submit}/v1/orders"))
            .json(&json!({
                "symbol": "AAPL",
                "side": "buy",
                "order_type": "limit",
                "order_class": "simple",
                "time_in_force": "day",
                "qty": "5",
                "limit_price": "100.00",
                "reference_price": "100.00",
                "take_profit": { "limit_price": "120.00" },
                "client_order_id": "cid-merge-race-1"
            }))
            .send()
            .await
            .unwrap()
    });

    tokio::time::timeout(Duration::from_secs(3), entered.wait())
        .await
        .unwrap();

    // Drive a concurrent WS fill arming the write-ahead plan while submit_order is in flight.
    {
        let _arm = state.exit_arming_lock.lock().await;
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().pop().unwrap();
        assert_eq!(plan.status, GatewayExitPlanStatus::Submitting);
        plan.status = GatewayExitPlanStatus::Armed;
        plan.exit_revision = 2;
        plan.filled_qty = fd("5");
        plan.primary_exit_order_id = Some("ws-armed-exit-1".to_string());
        plan.armed_exit_order_ids = vec!["ws-armed-exit-1".to_string()];
        plan.exit_covered_qty = fd("5");
        store.upsert(plan).unwrap();
    }
    release.open();

    let resp = submit_task.await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: Order = resp.json().await.unwrap();

    let merged = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(merged.status, GatewayExitPlanStatus::Armed);
    assert_eq!(merged.exit_revision, 2);
    assert_eq!(merged.filled_qty, fd("5"));
    assert_eq!(merged.entry_order_id.as_deref(), Some(created.id.as_str()));
    assert_eq!(merged.armed_exit_order_ids, vec!["ws-armed-exit-1"]);

    // Insert resting exit order and verify HTTP PATCH and DELETE wait on exit_arming_lock.
    {
        let mut g = broker.ledger.lock().await;
        g.positions
            .insert("AAPL".to_string(), sample_position("AAPL", "5", "105.00"));
        let mut exit_ord = sample_order(
            "ws-armed-exit-1",
            "exit_tp_merge_v2",
            "AAPL",
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        exit_ord.limit_price = Some(fd("120.00"));
        g.orders.push(exit_ord);
    }

    let arm_guard = state.exit_arming_lock.lock().await;
    let base_patch = base.clone();
    let patch_task = tokio::spawn(async move {
        reqwest::Client::new()
            .patch(format!("{base_patch}/v1/orders/ws-armed-exit-1"))
            .json(&json!({ "limit_price": "125.00" }))
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !patch_task.is_finished(),
        "replace_order must wait for exit_arming_lock"
    );
    drop(arm_guard);
    let patch_resp = patch_task.await.unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let replaced_exit: Order = patch_resp.json().await.unwrap();
    let after_patch = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(after_patch.take_profit_price, Some(fd("125.00")));
    assert_eq!(
        after_patch.primary_exit_order_id.as_deref(),
        Some(replaced_exit.id.as_str())
    );

    let arm_guard = state.exit_arming_lock.lock().await;
    let cancel_id = replaced_exit.id.clone();
    let base_del = base.clone();
    let del_task = tokio::spawn(async move {
        reqwest::Client::new()
            .delete(format!("{base_del}/v1/orders/{cancel_id}"))
            .send()
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !del_task.is_finished(),
        "cancel_order must wait for exit_arming_lock"
    );
    drop(arm_guard);
    assert_eq!(del_task.await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        state.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::Canceled
    );

    gw_handle.abort();
}

#[tokio::test]
async fn short_side_plan_arms_buy_exit_triggers_stop_at_ge_sl_and_reprices_upward() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", false, false, true);
    let (base, state, gw_handle) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.risk_policy.allow_short_equity = true;
        c.risk_policy.allow_extended_hours = true;
        c.risk_policy.require_bracket_on_entry = true;
    })
    .await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let http = reqwest::Client::new();

    // Bare short without exit legs still fails closed under require_bracket_on_entry.
    let bare = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "TSLA",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "100.00",
            "reference_price": "100.00",
            "position_intent": "sell_to_open",
            "client_order_id": "cid-short-bare"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bare.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bare.text().await.unwrap().contains("require_bracket_on_entry"));

    // Opening short WITH take_profit + stop_loss creates a write-ahead plan.
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "TSLA",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "100.00",
            "reference_price": "100.00",
            "position_intent": "sell_to_open",
            "take_profit": { "limit_price": "90.00" },
            "stop_loss": { "stop_price": "105.00" },
            "client_order_id": "cid-short-entry-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry: Order = resp.json().await.unwrap();
    let plan = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan.entry_side, OrderSide::Sell);

    // Fill the short entry (negative live position -5) -> arm_exit_on_fill_event must arm BuyToClose!
    {
        let mut g = broker.ledger.lock().await;
        let e = g.orders.iter_mut().find(|o| o.id == entry.id).unwrap();
        e.status = OrderStatus::Filled;
        e.raw_status = "filled".to_string();
        e.filled_qty = fd("5");
        g.positions
            .insert("TSLA".to_string(), sample_position("TSLA", "-5", "100.00"));
    }
    let mut ev = OrderFillCallbackEvent {
        fill_id: "f-short-1".into(),
        order_id: entry.id.clone(),
        client_order_id: "cid-short-entry-1".into(),
        parent_order_id: None,
        plugin_id: "localex".into(),
        symbol: "TSLA".into(),
        asset_type: "equity".into(),
        side: "sell".into(),
        filled_qty: "5".into(),
        filled_avg_price: "100".into(),
        order_status: "filled".into(),
        order_class: "simple".into(),
        has_active_child_legs: false,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    arm_exit_on_fill_event(&state, &plugin, &mut ev).await;
    assert_eq!(ev.armed_exit_order_ids.len(), 1);
    let tp_order = broker
        .ledger
        .lock()
        .await
        .orders
        .iter()
        .find(|o| o.id == ev.armed_exit_order_ids[0])
        .unwrap()
        .clone();
    assert_eq!(tp_order.side, OrderSide::Buy);
    assert_eq!(tp_order.position_intent, Some(PositionIntent::BuyToClose));
    assert_eq!(tp_order.qty, Some(fd("5")));
    assert_eq!(tp_order.limit_price, Some(fd("90.00")));

    // Switch to extended hours so software stop uses auto-limit (not market) and can reprice.
    {
        let mut g = broker.ledger.lock().await;
        g.clock_override = Some(Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: false,
            next_open_utc: "2026-12-25T14:30:00Z".to_string(),
            next_close_utc: "2026-12-24T21:00:00Z".to_string(),
            session_phase: "after_hours".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        }));
        // Mark 104 < 105 -> must NOT trigger stop.
        g.positions
            .insert("TSLA".to_string(), sample_position("TSLA", "-5", "104.00"));
    }
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(!state.exit_plans.lock().await.list_all()[0].software_stop_triggered);

    // Mark 106 >= 105 -> triggers short software stop Buy/BuyToClose limit at 106!
    broker
        .ledger
        .lock()
        .await
        .positions
        .insert("TSLA".to_string(), sample_position("TSLA", "-5", "106.00"));
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let sl_id = {
        let p = state.exit_plans.lock().await.list_all().pop().unwrap();
        assert!(p.software_stop_triggered);
        p.primary_exit_order_id.unwrap()
    };
    let sl_order = broker
        .ledger
        .lock()
        .await
        .orders
        .iter()
        .find(|o| o.id == sl_id)
        .unwrap()
        .clone();
    assert_eq!(sl_order.side, OrderSide::Buy);
    assert_eq!(sl_order.position_intent, Some(PositionIntent::BuyToClose));
    assert_eq!(sl_order.limit_price, Some(fd("106.00")));
    assert!(sl_order.client_order_id.starts_with("exit_sl_"));

    // Cooldown elapsed; mark drops to 105 (< 106) -> must NOT reprice downward for short!
    {
        let mut store = state.exit_plans.lock().await;
        let mut p = store.list_all().pop().unwrap();
        p.last_stop_reprice_at_utc = Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(p).unwrap();
    }
    broker
        .ledger
        .lock()
        .await
        .positions
        .insert("TSLA".to_string(), sample_position("TSLA", "-5", "105.00"));
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(broker.ledger.lock().await.replaced_requests.is_empty());

    // Mark rises to 108 (> 106) -> reprices short stop limit upward to 108!
    broker
        .ledger
        .lock()
        .await
        .positions
        .insert("TSLA".to_string(), sample_position("TSLA", "-5", "108.00"));
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.ledger.lock().await.replaced_requests.len(), 1);
    assert_eq!(
        broker.ledger.lock().await.replaced_requests[0].1.limit_price,
        Some(fd("108.00"))
    );

    gw_handle.abort();
}

#[tokio::test]
async fn exit_arming_cancel_fill_abort_filled_subtraction_and_cross_owner_coverage() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", false, false, false);
    let (_base, state, gw_handle) =
        start_server(dir.path().to_path_buf(), broker.clone(), |_| {}).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let make_plan = |cid: &str, qty: &str| {
        let req = OrderRequest {
            plugin_id: Some("localex".into()),
            symbol: "NVDA".into(),
            asset_class: Some(AssetClass::UsEquity),
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(fd(qty)),
            notional: None,
            limit_price: Some(fd("100")),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: cid.into(),
            position_intent: None,
            take_profit: Some(TakeProfitSpec {
                limit_price: fd("120"),
            }),
            stop_loss: Some(StopLossSpec {
                stop_price: fd("90"),
                limit_price: None,
            }),
            reference_price: Some(fd("100")),
            extra: BTreeMap::new(),
        };
        GatewayPendingExitPlan::new_write_ahead("localex", &req).unwrap()
    };

    // 1. Stable idempotency_key when entry_order_id populates (both non-empty and empty CID).
    let mut p_key = make_plan("entry-cid-stable", "5");
    let before_key = p_key.idempotency_key().to_string();
    p_key.entry_order_id = Some("broker-oid-1".into());
    assert_eq!(p_key.idempotency_key(), before_key);
    let mut p_empty = make_plan("", "5");
    let before_empty = p_empty.idempotency_key().to_string();
    assert!(!before_empty.is_empty());
    p_empty.entry_order_id = Some("broker-oid-2".into());
    assert_eq!(p_empty.idempotency_key(), before_empty);

    let mut legacy = serde_json::to_value(&p_key).unwrap();
    legacy.as_object_mut().unwrap().remove("idempotency_key");
    let old: GatewayPendingExitPlan = serde_json::from_value(legacy).unwrap();
    assert_eq!(
        deterministic_gateway_exit_client_order_id(old.idempotency_key(), "tp", 1),
        deterministic_gateway_exit_client_order_id("broker-oid-1", "tp", 1)
    );

    // 2. wait_for_order_terminal finds Filled during software-stop cancel -> aborts without bump!
    let mut plan = make_plan("entry-cancel-fill", "5");
    plan.entry_order_id = Some("e-cf".into());
    plan.filled_qty = fd("5");
    plan.status = GatewayExitPlanStatus::Armed;
    let tp_cid = deterministic_gateway_exit_client_order_id(plan.idempotency_key(), "tp", 1);
    plan.primary_exit_order_id = Some("tp-cf".into());
    plan.armed_exit_order_ids = vec!["tp-cf".into()];
    let plan_id = plan.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan).unwrap();
    {
        let mut g = broker.ledger.lock().await;
        let mut entry = sample_order("e-cf", "entry-cancel-fill", "NVDA", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let tp = sample_order("tp-cf", &tp_cid, "NVDA", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        g.orders.push(entry);
        g.orders.push(tp);
        g.positions.insert("NVDA".into(), sample_position("NVDA", "5", "88.00"));
        g.cancel_fills_order_qty = Some((OrderStatus::Filled, fd("5")));
    }
    state.set_kill_switch(true, "full halt".into(), false).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_id, None).await;
    assert_eq!(state.exit_plans.lock().await.get(&plan_id).unwrap().status, GatewayExitPlanStatus::Armed);
    assert!(broker.ledger.lock().await.cancel_fills_order_qty.is_some());
    state.set_kill_switch(true, "exits only".into(), true).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_id, None).await;
    let p_after = state.exit_plans.lock().await.get(&plan_id).unwrap();
    assert_eq!(p_after.exit_revision, 1, "must NOT bump revision when cancel sees fill");
    assert_eq!(p_after.status, GatewayExitPlanStatus::RetryPending);
    assert!(broker.ledger.lock().await.submitted_requests.is_empty(), "must NOT submit duplicate sell");

    // 3. Even if live_qty stays stale at 5 on the next poll, prev_order Filled (5) is subtracted -> 0 remaining -> Completed!
    tokio::time::sleep(Duration::from_millis(25)).await;
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_id, None).await;
    let p_done = state.exit_plans.lock().await.get(&plan_id).unwrap();
    assert_eq!(p_done.status, GatewayExitPlanStatus::Completed);
    assert!(broker.ledger.lock().await.submitted_requests.is_empty());

    // 4. prev_order Filled with 2 of 5 while live_qty is stale at 5 -> arms ONLY 3!
    let mut plan2 = make_plan("entry-partial-prev", "5");
    plan2.entry_order_id = Some("e-pp".into());
    plan2.filled_qty = fd("5");
    plan2.status = GatewayExitPlanStatus::Armed;
    plan2.primary_exit_order_id = Some("tp-pp".into());
    let plan2_id = plan2.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan2).unwrap();
    {
        let mut g = broker.ledger.lock().await;
        let mut entry = sample_order("e-pp", "entry-partial-prev", "NVDA", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let mut tp = sample_order("tp-pp", "exit_tp_pp_v1", "NVDA", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "2");
        tp.status = OrderStatus::Filled;
        tp.filled_qty = fd("2");
        g.orders.push(entry);
        g.orders.push(tp);
        g.positions.insert("NVDA".into(), sample_position("NVDA", "5", "105.00"));
    }
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan2_id, None).await;
    let submitted = broker.ledger.lock().await.submitted_requests.clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].qty, Some(fd("3")), "must subtract filled 2 from 5");

    // 4b. probe_canceled_pending_replace with rep Filled (2) and stale live_qty (5) -> arms ONLY 3!
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.submitted_requests.clear();
        let mut entry = sample_order("e-pr", "entry-pr", "NVDA", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let mut old_tp = sample_order("tp-pr-old", "exit_tp_pr_old", "NVDA", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        old_tp.status = OrderStatus::Canceled;
        old_tp.raw_status = "canceled".to_string();
        let mut rep = sample_order("tp-pr-rep", "exit_sl_pr_v2", "NVDA", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "2");
        rep.status = OrderStatus::Filled;
        rep.filled_qty = fd("2");
        g.orders.extend([entry, old_tp, rep]);
        g.positions.insert("NVDA".into(), sample_position("NVDA", "5", "105.00"));
    }
    let mut plan_pr = make_plan("entry-pr", "5");
    plan_pr.entry_order_id = Some("e-pr".into());
    plan_pr.filled_qty = fd("5");
    plan_pr.status = GatewayExitPlanStatus::RetryPending;
    plan_pr.primary_exit_order_id = Some("tp-pr-old".into());
    plan_pr.pending_stop_replace_cid = Some("exit_sl_pr_v2".into());
    let plan_pr_id = plan_pr.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan_pr).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_pr_id, None).await;
    let sub_pr = broker.ledger.lock().await.submitted_requests.clone();
    assert_eq!(sub_pr.len(), 1);
    assert_eq!(sub_pr[0].qty, Some(fd("3")), "pending replace filled 2 must subtract from 5");

    // 4c. by_cid Filled (2) with stale live_qty (5) -> arms ONLY 3!
    let mut plan_bc = make_plan("entry-bc", "5");
    plan_bc.entry_order_id = Some("e-bc".into());
    plan_bc.filled_qty = fd("5");
    plan_bc.status = GatewayExitPlanStatus::AwaitingFill;
    let bc_cid = deterministic_gateway_exit_client_order_id(plan_bc.idempotency_key(), "tp", 1);
    let plan_bc_id = plan_bc.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan_bc).unwrap();
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.submitted_requests.clear();
        let mut entry = sample_order("e-bc", "entry-bc", "NVDA", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let mut by_cid = sample_order("tp-bc", &bc_cid, "NVDA", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "2");
        by_cid.status = OrderStatus::Filled;
        by_cid.filled_qty = fd("2");
        g.orders.extend([entry, by_cid]);
        g.positions.insert("NVDA".into(), sample_position("NVDA", "5", "105.00"));
    }
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_bc_id, None).await;
    let sub_bc = broker.ledger.lock().await.submitted_requests.clone();
    assert_eq!(sub_bc.len(), 1);
    assert_eq!(sub_bc[0].qty, Some(fd("3")), "by_cid filled 2 must subtract from 5");

    // 5. Cross-owner coverage: live_qty = 10, unrelated OCO sibling pair covers 6 -> arms only 4!
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.submitted_requests.clear();
        g.positions.clear();
        let mut entry = sample_order("e-co", "entry-co", "AMD", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "10");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("10");
        let mut ag_tp = sample_order("ag-tp", "exit_ag_tp_1", "AMD", OrderSide::Sell, OrderType::Limit, OrderClass::Oco, "6");
        ag_tp.parent_order_id = Some("ag-parent".into());
        let mut ag_sl = sample_order("ag-sl", "exit_ag_sl_1", "AMD", OrderSide::Sell, OrderType::Stop, OrderClass::Oco, "6");
        ag_sl.parent_order_id = Some("ag-parent".into());
        g.orders.extend([entry, ag_tp, ag_sl]);
        g.positions.insert("AMD".into(), sample_position("AMD", "10", "100.00"));
    }
    let mut plan_co = make_plan("entry-co", "10");
    plan_co.symbol = "AMD".into();
    plan_co.entry_order_id = Some("e-co".into());
    plan_co.filled_qty = fd("10");
    plan_co.status = GatewayExitPlanStatus::AwaitingFill;
    let plan_co_id = plan_co.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan_co).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_co_id, None).await;
    let sub_co = broker.ledger.lock().await.submitted_requests.clone();
    assert_eq!(sub_co.len(), 1);
    assert_eq!(sub_co[0].qty, Some(fd("4")), "sibling-deduped OCO qty 6 must leave 4 uncovered");

    // 6. Partial entry instant-fill of exit order must NOT mark Completed when filled_qty < entry_qty!
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.submitted_requests.clear();
        g.positions.clear();
        g.instant_fill_price = Some(fd("120.00"));
        let mut entry = sample_order("e-pe", "entry-pe", "META", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "10");
        entry.status = OrderStatus::PartiallyFilled;
        entry.filled_qty = fd("4");
        g.orders.push(entry);
        g.positions.insert("META".into(), sample_position("META", "4", "100.00"));
    }
    let mut plan_pe = make_plan("entry-pe", "10");
    plan_pe.symbol = "META".into();
    plan_pe.entry_order_id = Some("e-pe".into());
    plan_pe.filled_qty = fd("4");
    plan_pe.status = GatewayExitPlanStatus::AwaitingFill;
    let plan_pe_id = plan_pe.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan_pe).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &plan_pe_id, None).await;
    let pe_after = state.exit_plans.lock().await.get(&plan_pe_id).unwrap();
    assert_ne!(pe_after.status, GatewayExitPlanStatus::Completed);
    assert_eq!(pe_after.status, GatewayExitPlanStatus::AwaitingFill);

    gw_handle.abort();
}

#[tokio::test]
async fn exit_arming_terminal_adoption_lookup_err_replace_qty_replaced_status_clock_and_grace() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", false, false, true);
    let (_base, state, gw_handle) =
        start_server(dir.path().to_path_buf(), broker.clone(), |c| {
            c.enforce_market_hours = true;
        })
        .await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let make_plan = |sym: &str, cid: &str, qty: &str| {
        let req = OrderRequest {
            plugin_id: Some("localex".into()),
            symbol: sym.into(),
            asset_class: Some(AssetClass::UsEquity),
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(fd(qty)),
            notional: None,
            limit_price: Some(fd("100")),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: cid.into(),
            position_intent: None,
            take_profit: Some(TakeProfitSpec {
                limit_price: fd("120"),
            }),
            stop_loss: Some(StopLossSpec {
                stop_price: fd("90"),
                limit_price: None,
            }),
            reference_price: Some(fd("100")),
            extra: BTreeMap::new(),
        };
        GatewayPendingExitPlan::new_write_ahead("localex", &req).unwrap()
    };

    // 1. Lookup error fails closed without submitting exit order.
    {
        let mut g = broker.ledger.lock().await;
        let mut entry = sample_order("e-lu", "entry-lu", "IBM", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        g.orders.push(entry);
        g.positions.insert("IBM".into(), sample_position("IBM", "5", "105"));
        g.fail_cid_lookup_count = 1;
    }
    let mut p_lu = make_plan("IBM", "entry-lu", "5");
    p_lu.entry_order_id = Some("e-lu".into());
    p_lu.filled_qty = fd("5");
    p_lu.status = GatewayExitPlanStatus::AwaitingFill;
    let p_lu_id = p_lu.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_lu).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_lu_id, None).await;
    assert_eq!(
        state.exit_plans.lock().await.get(&p_lu_id).unwrap().status,
        GatewayExitPlanStatus::RetryPending
    );
    assert!(broker.ledger.lock().await.submitted_requests.is_empty());

    // 2. Submit error + terminal Canceled/Rejected/Expired lookup must NOT adopt as Armed.
    for term in [OrderStatus::Canceled, OrderStatus::Rejected, OrderStatus::Expired] {
        let rev_before = state.exit_plans.lock().await.get(&p_lu_id).unwrap().exit_revision;
        broker.ledger.lock().await.fail_submit_with_terminal = Some(term);
        tokio::time::sleep(Duration::from_millis(60)).await;
        arm_or_upsize_exit_for_plan(&state, &plugin, &p_lu_id, Some(fd("5"))).await;
        let p = state.exit_plans.lock().await.get(&p_lu_id).unwrap();
        assert_eq!(p.status, GatewayExitPlanStatus::RetryPending, "must not adopt {term:?} as Armed");
        assert!(p.exit_revision > rev_before, "must advance revision after terminal {term:?}");
    }

    // 3. replace_order resize passes target + existing.filled_qty (total order qty).
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        g.replaced_requests.clear();
        let mut entry = sample_order("e-rq", "entry-rq", "ORCL", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "10");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("10");
        let mut active = sample_order("tp-rq", "exit_tp_rq_v1", "ORCL", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        active.filled_qty = fd("2");
        active.status = OrderStatus::PartiallyFilled;
        g.orders.extend([entry, active]);
        g.positions.insert("ORCL".into(), sample_position("ORCL", "8", "105"));
    }
    let mut p_rq = make_plan("ORCL", "entry-rq", "10");
    p_rq.entry_order_id = Some("e-rq".into());
    p_rq.filled_qty = fd("10");
    p_rq.primary_exit_order_id = Some("tp-rq".into());
    p_rq.armed_exit_order_ids = vec!["tp-rq".into()];
    p_rq.status = GatewayExitPlanStatus::Armed;
    let p_rq_id = p_rq.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_rq).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_rq_id, None).await;
    assert_eq!(broker.ledger.lock().await.replaced_requests.len(), 1);
    assert_eq!(
        broker.ledger.lock().await.replaced_requests[0].1.qty,
        Some(fd("10")),
        "replace_order qty must equal target (8) + filled (2)"
    );

    // 4. Externally replaced exit (raw_status == "replaced") must NOT permanently mark Canceled.
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        g.submitted_requests.clear();
        let mut entry = sample_order("e-er", "entry-er", "CSCO", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let mut old_tp = sample_order("tp-old", "exit_tp_er_v1", "CSCO", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        old_tp.status = OrderStatus::Canceled;
        old_tp.raw_status = "replaced".to_string();
        let ext_tp = sample_order("tp-ext", "manual-ext-1", "CSCO", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        g.orders.extend([entry, old_tp, ext_tp]);
        g.positions.insert("CSCO".into(), sample_position("CSCO", "5", "105"));
    }
    let mut p_er = make_plan("CSCO", "entry-er", "5");
    p_er.entry_order_id = Some("e-er".into());
    p_er.filled_qty = fd("5");
    p_er.primary_exit_order_id = Some("tp-old".into());
    p_er.status = GatewayExitPlanStatus::Armed;
    let p_er_id = p_er.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_er).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_er_id, None).await;
    assert_eq!(
        state.exit_plans.lock().await.get(&p_er_id).unwrap().status,
        GatewayExitPlanStatus::RetryPending
    );
    assert!(broker.ledger.lock().await.submitted_requests.is_empty());

    // 5. Equity software stop fails closed on get_clock error when enforce_market_hours = true.
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        g.canceled_ids.clear();
        g.submitted_requests.clear();
        g.clock_override = Some(Err("clock 503".to_string()));
        let mut entry = sample_order("e-ck", "entry-ck", "INTC", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let tp = sample_order("tp-ck", "exit_tp_ck_v1", "INTC", OrderSide::Sell, OrderType::Limit, OrderClass::Simple, "5");
        g.orders.extend([entry, tp]);
        g.positions.insert("INTC".into(), sample_position("INTC", "5", "85"));
    }
    let mut p_ck = make_plan("INTC", "entry-ck", "5");
    p_ck.entry_order_id = Some("e-ck".into());
    p_ck.filled_qty = fd("5");
    p_ck.primary_exit_order_id = Some("tp-ck".into());
    p_ck.armed_exit_order_ids = vec!["tp-ck".into()];
    p_ck.status = GatewayExitPlanStatus::Armed;
    let p_ck_id = p_ck.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_ck).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_ck_id, None).await;
    assert_eq!(
        state.exit_plans.lock().await.get(&p_ck_id).unwrap().status,
        GatewayExitPlanStatus::RetryPending
    );
    assert!(broker.ledger.lock().await.canceled_ids.is_empty());
    assert!(broker.ledger.lock().await.submitted_requests.is_empty());
    broker.ledger.lock().await.clock_override = None;

    // 6. Eventual consistency: live_qty == 0 right after fill waits ZERO_POSITION_COMPLETE_GRACE_POLLS.
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        let mut entry = sample_order("e-ec", "entry-ec", "QCOM", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        g.orders.push(entry);
    }
    let mut p_ec = make_plan("QCOM", "entry-ec", "5");
    p_ec.entry_order_id = Some("e-ec".into());
    p_ec.filled_qty = fd("5");
    p_ec.status = GatewayExitPlanStatus::AwaitingFill;
    let p_ec_id = p_ec.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_ec).unwrap();
    for poll_idx in 1..ZERO_POSITION_COMPLETE_GRACE_POLLS {
        {
            let mut store = state.exit_plans.lock().await;
            let mut p = store.get(&p_ec_id).unwrap();
            p.next_retry_at_utc = None;
            store.upsert(p).unwrap();
        }
        arm_or_upsize_exit_for_plan(&state, &plugin, &p_ec_id, None).await;
        let p = state.exit_plans.lock().await.get(&p_ec_id).unwrap();
        assert_eq!(p.status, GatewayExitPlanStatus::RetryPending);
        assert_eq!(p.zero_position_polls, poll_idx);
    }
    {
        let mut store = state.exit_plans.lock().await;
        let mut p = store.get(&p_ec_id).unwrap();
        p.next_retry_at_utc = None;
        store.upsert(p).unwrap();
    }
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_ec_id, None).await;
    assert_eq!(
        state.exit_plans.lock().await.get(&p_ec_id).unwrap().status,
        GatewayExitPlanStatus::Completed
    );

    // 6b. Eventual consistency recovery: position appears on poll 3 -> resets counter and arms exit!
    {
        let mut g = broker.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        g.submitted_requests.clear();
        let mut entry = sample_order("e-ecr", "entry-ecr", "AVGO", OrderSide::Buy, OrderType::Limit, OrderClass::Simple, "5");
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        g.orders.push(entry);
    }
    let mut p_ecr = make_plan("AVGO", "entry-ecr", "5");
    p_ecr.entry_order_id = Some("e-ecr".into());
    p_ecr.filled_qty = fd("5");
    p_ecr.status = GatewayExitPlanStatus::AwaitingFill;
    let p_ecr_id = p_ecr.plan_id.clone();
    state.exit_plans.lock().await.upsert(p_ecr).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_ecr_id, None).await;
    assert_eq!(
        state.exit_plans.lock().await.get(&p_ecr_id).unwrap().zero_position_polls,
        1
    );
    broker
        .ledger
        .lock()
        .await
        .positions
        .insert("AVGO".into(), sample_position("AVGO", "5", "105"));
    {
        let mut store = state.exit_plans.lock().await;
        let mut p = store.get(&p_ecr_id).unwrap();
        p.next_retry_at_utc = None;
        store.upsert(p).unwrap();
    }
    arm_or_upsize_exit_for_plan(&state, &plugin, &p_ecr_id, None).await;
    let p_ecr_after = state.exit_plans.lock().await.get(&p_ecr_id).unwrap();
    assert_eq!(p_ecr_after.status, GatewayExitPlanStatus::Armed);
    assert_eq!(p_ecr_after.zero_position_polls, 0);
    assert_eq!(broker.ledger.lock().await.submitted_requests.len(), 1);

    gw_handle.abort();
}

#[tokio::test]
async fn both_halt_endpoints_wait_for_orders_and_exit_arming() {
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", true, true, true);
    let (base, state, server) = start_server(dir.path().to_path_buf(), broker, |_| {}).await;
    let client = reqwest::Client::new();
    for rpc in [true, false] {
        let halt = ProtoKillSwitchRequest {
            enabled: true,
            reason: "operator halt".into(),
            allow_risk_reducing_closes: false,
        };
        let (path, body) = if rpc {
            ("/rpc", encode_proto(&PluginRpcRequest {
                protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
                request_id: 10,
                plugin_id: "localex".into(),
                payload: Some(PluginRpcRequestPayload::SetKillSwitch(halt)),
            }))
        } else {
            ("/v1/kill-switch", encode_proto(&halt))
        };
        let order = state.order_gate_lock.lock().await;
        let exit = state.exit_arming_lock.lock().await;
        let response = client.post(format!("{base}{path}"))
            .header("Content-Type", CONTENT_TYPE_PROTOBUF).body(body).send();
        tokio::pin!(response);
        let wait = Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, &mut response).await.is_err());
        drop(order);
        assert!(tokio::time::timeout(wait, &mut response).await.is_err());
        assert!(state.order_gate_lock.try_lock().is_err());
        drop(exit);
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        assert!(state.current_kill_switch().enabled);
        state.set_kill_switch(false, String::new(), false).unwrap();
    }
    server.abort();
}

#[tokio::test]
async fn halt_requires_explicit_clear_across_repeated_restarts() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("kill_switch.json");
    let boot = || GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        PluginRegistry::new("localex"),
    ).unwrap();
    fs::write(&path, b"{").unwrap();
    assert!(boot().current_kill_switch().enabled);
    assert!(boot().current_kill_switch().enabled);
    fs::rename(&path, dir.path().join("kill_switch.json.corrupt.20261010")).unwrap();
    assert!(boot().current_kill_switch().enabled);
    boot().set_kill_switch(false, "operator reset".into(), true).unwrap();
    assert!(!boot().current_kill_switch().enabled);
}

#[tokio::test]
async fn daily_budget_survives_gateway_restart() {
    let dir = tempdir().unwrap();
    let boot = || GatewayState::new(
        GatewayServerConfig::test_paper(dir.path().to_path_buf()),
        PluginRegistry::new("localex"),
    ).unwrap();
    let state = boot();
    assert_eq!(state.current_orders_today().await, 0);
    state.increment_orders_today().await.unwrap();
    drop(state);
    assert_eq!(boot().current_orders_today().await, 1);
    let path = dir.path().join("order_count.json");
    fs::write(&path, br#"["2000-01-01",42]"#).unwrap();
    assert_eq!(boot().current_orders_today().await, 0);
    fs::write(&path, b"{").unwrap();
    assert_eq!(boot().current_orders_today().await, usize::MAX);
    assert!(boot().increment_orders_today().await.is_err());
}

#[tokio::test]
async fn state_corrupt_kill_switch_atomic_persistence_and_alert_cap() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("kill_switch.json"), b"{ corrupt").unwrap();
    let broker = LocalExchangePlugin::new("localex", true, true, true);
    let (_base, state, gw_handle) =
        start_server(dir.path().to_path_buf(), broker, |_| {}).await;
    let ks = state.current_kill_switch();
    assert!(ks.enabled, "corrupt kill_switch.json must fail closed");
    assert!(ks.allow_risk_reducing_closes);
    assert!(ks.reason.contains("corrupt or unreadable kill_switch.json (fail-closed)"));

    // Corrupt persistence target (directory at file path) -> persist fails without mutating memory!
    fs::create_dir(dir.path().join("preferences.json")).unwrap();
    let orig_max = state.current_preferences().max_order_notional;
    let mut updated_prefs = state.current_preferences();
    updated_prefs.max_order_notional = orig_max.saturating_add(fd("1000"));
    assert!(state.update_preferences(updated_prefs).is_err());
    assert_eq!(state.current_preferences().max_order_notional, orig_max);
    assert_eq!(state.current_risk_policy().max_order_notional, orig_max);
    fs::remove_dir(dir.path().join("preferences.json")).unwrap();

    fs::create_dir(dir.path().join("pending_approvals.json")).unwrap();
    let req = OrderRequest {
        plugin_id: None,
        symbol: "AAPL".into(),
        asset_class: None,
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(fd("1")),
        notional: None,
        limit_price: Some(fd("100")),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-apr-fail".into(),
        position_intent: None,
        take_profit: None,
        stop_loss: None,
        reference_price: None,
        extra: BTreeMap::new(),
    };
    assert!(state
        .enqueue_pending_approval("localex", "AAPL".into(), Some(fd("100")), "test".into(), req.clone())
        .is_err());
    assert!(state.list_approvals().is_empty());
    fs::remove_dir(dir.path().join("pending_approvals.json")).unwrap();

    let queued = state
        .enqueue_pending_approval("localex", "AAPL".into(), Some(fd("100")), "test".into(), req)
        .unwrap();
    fs::remove_file(dir.path().join("pending_approvals.json")).unwrap();
    fs::create_dir(dir.path().join("pending_approvals.json")).unwrap();
    assert!(state
        .resolve_approval(&queued.approval_id, ApprovalStatus::Approved, None, None)
        .is_err());
    assert_eq!(
        state.get_approval(&queued.approval_id).unwrap().status,
        ApprovalStatus::Pending
    );

    // Bounded alert dispatch concurrency semaphore (64).
    let release = Latch::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let hook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_url = format!("http://{}/hook", hook_listener.local_addr().unwrap());
    let rel_s = Arc::clone(&release);
    let inf_s = Arc::clone(&in_flight);
    let max_s = Arc::clone(&max_seen);
    let hook_app = Router::new().route(
        "/hook",
        post(move || {
            let rel_s = Arc::clone(&rel_s);
            let inf_s = Arc::clone(&inf_s);
            let max_s = Arc::clone(&max_s);
            async move {
                let cur = inf_s.fetch_add(1, Ordering::SeqCst) + 1;
                max_s.fetch_max(cur, Ordering::SeqCst);
                rel_s.wait().await;
                inf_s.fetch_sub(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let hook_handle = tokio::spawn(async move {
        let _ = axum::serve(hook_listener, hook_app).await;
    });

    state
        .save_alert_destination(SaveAlertDestinationRequest {
            destination_id: "slow-hook".into(),
            kind: AlertDestinationKind::WebhookJson,
            endpoint_url: SecretString::new(hook_url),
            bearer_token: None,
            enabled: true,
            allow_loopback_http: true,
        })
        .unwrap();

    for i in 0..(MAX_CONCURRENT_ALERT_DISPATCHES + 20) {
        state.emit_alert(
            TradeAlertKind::OrderSubmitted,
            "localex",
            Some("AAPL".into()),
            Some(format!("cid-{i}")),
            None,
            None,
            "burst".into(),
        );
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(state.alert_dispatch_semaphore.available_permits(), 0);
    assert!(max_seen.load(Ordering::SeqCst) <= MAX_CONCURRENT_ALERT_DISPATCHES);
    release.open();
    for _ in 0..200 {
        if state.alert_dispatch_semaphore.available_permits() == MAX_CONCURRENT_ALERT_DISPATCHES {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        state.alert_dispatch_semaphore.available_permits(),
        MAX_CONCURRENT_ALERT_DISPATCHES
    );

    hook_handle.abort();
    gw_handle.abort();
}

#[tokio::test]
async fn fill_watcher_seen_after_dispatch_parent_check_unknown_side_cap_and_nonblocking_ws() {
    let dir = tempdir().unwrap();

    // 1. Trimmed HMAC secret.
    assert_eq!(
        sign_fill_callback_payload("  my-secret-0123456789 \r\n", 100, b"{}"),
        sign_fill_callback_payload("my-secret-0123456789", 100, b"{}")
    );

    // 2. Unknown / missing side rejected in both WS parser and Alpaca wire parser.
    let bad_ws = r#"{"stream":"trade_updates","data":{"event":"fill","execution_id":"x1","order":{"id":"o1","symbol":"AAPL","side":"weird","status":"filled","filled_qty":"1"}}}"#;
    let missing_ws = r#"{"stream":"trade_updates","data":{"event":"fill","execution_id":"x2","order":{"id":"o1","symbol":"AAPL","status":"filled","filled_qty":"1"}}}"#;
    assert!(parse_alpaca_trade_update_event("alpaca", bad_ws).is_none());
    assert!(parse_alpaca_trade_update_event("alpaca", missing_ws).is_none());
    let bad_ord_json = r#"{"id":"o1","client_order_id":"c1","symbol":"AAPL","side":"bogus","order_type":"limit","time_in_force":"day","status":"new","filled_qty":"0"}"#;
    let bad_fill_json = r#"[{"id":"f1","order_id":"o1","symbol":"AAPL","side":"","qty":"1","price":"100","transaction_time":"2026-12-23T00:00:00Z"}]"#;
    assert!(parse_alpaca_order_json(bad_ord_json, "alpaca").is_err());
    assert!(parse_alpaca_fills_json(bad_fill_json, "alpaca", None).is_err());

    // 3. parent_order_id checked on detect_active_child_legs and handle_realtime_fill_event.
    let mut parent = sample_order("parent-A", "c-a", "AAPL", OrderSide::Buy, OrderType::Market, OrderClass::Bracket, "5");
    parent.status = OrderStatus::Filled;
    let mut unrelated_oco = sample_order("exit-B", "c-b", "AAPL", OrderSide::Sell, OrderType::Limit, OrderClass::Oco, "5");
    unrelated_oco.parent_order_id = Some("parent-B".into());
    let unlinked_oco = sample_order("exit-C", "c-c", "AAPL", OrderSide::Sell, OrderType::Limit, OrderClass::Oco, "5");
    assert!(!detect_active_child_legs(
        Some(&parent),
        "parent-A",
        "AAPL",
        OrderSide::Buy,
        &[unrelated_oco.clone(), unlinked_oco.clone()]
    ));
    let mut real_child = unrelated_oco.clone();
    real_child.parent_order_id = Some("parent-A".into());
    assert!(detect_active_child_legs(
        Some(&parent),
        "parent-A",
        "AAPL",
        OrderSide::Buy,
        &[real_child]
    ));

    // 4. SeenFillStore.tracked_order_ids capped at MAX_TRACKED_ORDER_IDS with FIFO eviction.
    let mut seen = SeenFillStore::open(dir.path());
    for i in 0..(MAX_TRACKED_ORDER_IDS + 5) {
        seen.track_order_id(&format!("ord-{i}"));
    }
    assert_eq!(seen.tracked_order_count(), MAX_TRACKED_ORDER_IDS);
    assert!(!seen.is_order_tracked("ord-0"));
    assert!(seen.is_order_tracked(&format!("ord-{}", MAX_TRACKED_ORDER_IDS + 4)));

    // 5. Credential fingerprint changes when credentials rotate and never embeds raw secret.
    let spec1 = TradeUpdatesStreamSpec::Alpaca {
        plugin_id: "alpaca".into(),
        ws_url: "wss://paper-api.alpaca.markets/stream".into(),
        api_key: SecretString::new("PK_KEY_ONE"),
        api_secret: SecretString::new("SECRET_ONE_CANARY"),
    };
    let spec2 = TradeUpdatesStreamSpec::Alpaca {
        plugin_id: "alpaca".into(),
        ws_url: "wss://paper-api.alpaca.markets/stream".into(),
        api_key: SecretString::new("PK_KEY_ONE"),
        api_secret: SecretString::new("SECRET_TWO_CANARY"),
    };
    let fp1 = trade_updates_stream_fingerprint(&spec1);
    let fp2 = trade_updates_stream_fingerprint(&spec2);
    assert_ne!(fp1, fp2);
    assert!(!fp1.contains("SECRET_ONE_CANARY"));

    // 6. Mark fill_id seen AFTER callback dispatch succeeds, with bounded retry rounds.
    let fail_mode = Arc::new(AtomicBool::new(true));
    let cb_hits = Arc::new(AtomicUsize::new(0));
    let last_event: Arc<Mutex<Option<OrderFillCallbackEvent>>> = Arc::new(Mutex::new(None));
    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_url = format!("http://{}/cb", cb_listener.local_addr().unwrap());
    let fm_s = Arc::clone(&fail_mode);
    let hits_s = Arc::clone(&cb_hits);
    let last_s = Arc::clone(&last_event);
    let cb_app = Router::new().route(
        "/cb",
        post(move |body: Bytes| {
            let fm_s = Arc::clone(&fm_s);
            let hits_s = Arc::clone(&hits_s);
            let last_s = Arc::clone(&last_s);
            async move {
                hits_s.fetch_add(1, Ordering::SeqCst);
                if fm_s.load(Ordering::SeqCst) {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    if let Ok(ev) = serde_json::from_slice::<OrderFillCallbackEvent>(&body) {
                        *last_s.lock().await = Some(ev);
                    }
                    StatusCode::OK
                }
            }
        }),
    );
    let cb_handle = tokio::spawn(async move {
        let _ = axum::serve(cb_listener, cb_app).await;
    });

    let broker = LocalExchangePlugin::new("localex", true, true, true);
    let (_base, state, gw_handle) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.auth_token = Some(SecretString::new("token-retry-test-0123456789"));
        c.fill_callback_urls = vec![cb_url];
        c.callback_retry_attempts = 1;
        c.callback_retry_base_delay = Duration::from_millis(5);
    })
    .await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    // Prime empty history.
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());

    // Push a fill while receiver returns 503.
    broker.ledger.lock().await.fills.push(Fill {
        id: "fill-retry-1".into(),
        order_id: "ord-retry-1".into(),
        client_order_id: Some("cid-retry-1".into()),
        plugin_id: "localex".into(),
        symbol: "AAPL".into(),
        broker_symbol: "AAPL".into(),
        side: OrderSide::Buy,
        qty: fd("2"),
        price: fd("100"),
        executed_at_utc: Utc::now().to_rfc3339(),
    });
    assert_eq!(poll_plugin_once(&state, &plugin).await.len(), 1);
    assert!(!state.seen_fills.lock().await.contains("fill-retry-1"));

    // Receiver recovers -> poll 2 retries and marks seen; OrderFilled alert emitted only once!
    fail_mode.store(false, Ordering::SeqCst);
    assert_eq!(poll_plugin_once(&state, &plugin).await.len(), 1);
    assert!(state.seen_fills.lock().await.contains("fill-retry-1"));
    assert_eq!(cb_hits.load(Ordering::SeqCst), 2);
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());
    let alert_count = state
        .list_alerts(20)
        .iter()
        .filter(|a| a.kind == TradeAlertKind::OrderFilled && a.detail.contains("fill-retry-1"))
        .count();
    assert_eq!(alert_count, 1);

    // Permanently failing fill stops retrying after MAX_CALLBACK_FILL_DELIVERY_ROUNDS.
    fail_mode.store(true, Ordering::SeqCst);
    broker.ledger.lock().await.fills.insert(
        0,
        Fill {
            id: "fill-dead-1".into(),
            order_id: "ord-dead-1".into(),
            client_order_id: Some("cid-dead-1".into()),
            plugin_id: "localex".into(),
            symbol: "MSFT".into(),
            broker_symbol: "MSFT".into(),
            side: OrderSide::Buy,
            qty: fd("1"),
            price: fd("200"),
            executed_at_utc: Utc::now().to_rfc3339(),
        },
    );
    for _ in 0..MAX_CALLBACK_FILL_DELIVERY_ROUNDS {
        assert_eq!(poll_plugin_once(&state, &plugin).await.len(), 1);
    }
    assert!(state.seen_fills.lock().await.contains("fill-dead-1"));
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());

    // 7. handle_realtime_fill_event checks parent_order_id on open-order fallback.
    fail_mode.store(false, Ordering::SeqCst);
    broker.ledger.lock().await.orders = vec![unrelated_oco, unlinked_oco];
    let ev_ws = OrderFillCallbackEvent {
        fill_id: "ws-child-check".into(),
        order_id: "parent-A".into(),
        client_order_id: "c-a".into(),
        parent_order_id: None,
        plugin_id: "localex".into(),
        symbol: "AAPL".into(),
        asset_type: "equity".into(),
        side: "buy".into(),
        filled_qty: "5".into(),
        filled_avg_price: "100".into(),
        order_status: "filled".into(),
        order_class: "bracket".into(),
        has_active_child_legs: false,
        armed_exit_order_ids: Vec::new(),
        occurred_at_utc: Utc::now().to_rfc3339(),
    };
    assert!(handle_realtime_fill_event(&state, ev_ws).await);
    let dispatched_ws = last_event.lock().await.clone().unwrap();
    assert_eq!(dispatched_ws.fill_id, "ws-child-check");
    assert!(!dispatched_ws.has_active_child_legs);

    // 8. WS read loop does not block inline across a slow callback (responds to Ping with Pong immediately).
    let dir_ws = tempdir().unwrap();
    let slow_release = Latch::new();
    let slow_rel_s = Arc::clone(&slow_release);
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_url = format!("http://{}/slow", slow_listener.local_addr().unwrap());
    let slow_app = Router::new().route(
        "/slow",
        post(move || {
            let slow_rel_s = Arc::clone(&slow_rel_s);
            async move {
                slow_rel_s.wait().await;
                StatusCode::OK
            }
        }),
    );
    let slow_handle = tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let pong_received = Latch::new();
    let pong_s = Arc::clone(&pong_received);
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_handle = tokio::spawn(async move {
        if let Ok((stream, _)) = ws_listener.accept().await {
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.next().await; // auth
            let _ = ws.next().await; // listen
            let fill_frame = json!({
                "stream": "trade_updates",
                "data": {
                    "event": "fill",
                    "execution_id": "ws-slow-exec-1",
                    "qty": "1",
                    "price": "100",
                    "timestamp": "2026-12-23T15:00:00Z",
                    "order": {
                        "id": "ord-ws-slow-1",
                        "client_order_id": "cid-ws-slow-1",
                        "symbol": "AAPL",
                        "side": "buy",
                        "status": "filled",
                        "filled_qty": "1",
                        "filled_avg_price": "100"
                    }
                }
            })
            .to_string();
            let _ = ws.send(Message::Text(fill_frame.into())).await;
            let _ = ws.send(Message::Ping(b"alive".to_vec().into())).await;
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Pong(ref p) if p.as_ref() == b"alive") {
                    pong_s.open();
                    break;
                }
            }
        }
    });

    let ws_broker = LocalExchangePlugin::new("alpaca", true, true, true);
    ws_broker.ledger.lock().await.ws_spec = Some(TradeUpdatesStreamSpec::Alpaca {
        plugin_id: "alpaca".into(),
        ws_url: format!("ws://{ws_addr}/stream"),
        api_key: SecretString::new("PK_WS_NONBLOCK"),
        api_secret: SecretString::new("SECRET_WS_NONBLOCK"),
    });
    let (_b2, ws_state, gw2) = start_server(dir_ws.path().to_path_buf(), ws_broker, |c| {
        c.auth_token = Some(SecretString::new("token-ws-nonblock-0123456789"));
        c.fill_callback_urls = vec![slow_url];
        c.fill_poll_interval = Duration::from_secs(60);
    })
    .await;
    let watcher = spawn_fill_watcher(ws_state);
    tokio::time::timeout(Duration::from_secs(2), pong_received.wait())
        .await
        .expect("WS read loop must respond to Ping without waiting for slow callback");
    slow_release.open();

    watcher.abort();
    gw2.abort();
    ws_handle.abort();
    slow_handle.abort();
    gw_handle.abort();
    cb_handle.abort();
}

#[test]
fn gateway_core_oco_stop_limit_and_proto_saturation_and_binary_env_fail_closed() {
    // 1. FixedDecimal -> DecimalValue saturates instead of returning 0 on overflow.
    let max_dv = DecimalValue::from(FixedDecimal::MAX);
    assert_eq!(max_dv.units, i64::MAX);
    assert_eq!(max_dv.nanos, 999_999_999);
    assert!(FixedDecimal::try_from(max_dv).unwrap().is_positive());

    let min_dv = DecimalValue::from(FixedDecimal::MIN);
    assert_eq!(min_dv.units, i64::MIN);
    assert_eq!(min_dv.nanos, -999_999_999);
    assert!(FixedDecimal::try_from(min_dv).unwrap().is_negative());

    // 2. OCO stop_loss.limit_price vs stop_loss.stop_price geometry for both Sell and Buy exits.
    let base_ctx = |pos_qty: &str| PolicyContext {
        config: RiskPolicyConfig {
            require_bracket_on_entry: false,
            ..RiskPolicyConfig::default()
        },
        live_locks: LiveSafetyLocks::default(),
        plugin_environment: ExecutionEnvironment::Paper,
        kill_switch: KillSwitchState::default(),
        account: Account {
            plugin_id: "localex".into(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA".into(),
            account_label: "***PA".into(),
            status: "ACTIVE".into(),
            currency: "USD".into(),
            cash: fd("100000"),
            buying_power: fd("100000"),
            equity: fd("100000"),
            non_marginable_buying_power: Some(fd("100000")),
            last_equity: Some(fd("100000")),
            options_trading_level: 2,
            shorting_enabled: true,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        },
        positions: vec![sample_position("AAPL", pos_qty, "100")],
        asset: None,
        daily_pnl: FixedDecimal::ZERO,
        orders_submitted_today: 0,
        reference_price: Some(fd("100")),
        market_clock: None,
        open_orders: Vec::new(),
        exclude_order_id: None,
        wash_sale_cooldowns: Vec::new(),
    };
    let make_oco = |side: OrderSide, tp: &str, sl: &str, sl_lim: &str| OrderRequest {
        plugin_id: None,
        symbol: "AAPL".into(),
        asset_class: Some(AssetClass::UsEquity),
        side,
        order_type: OrderType::Limit,
        order_class: OrderClass::Oco,
        time_in_force: TimeInForce::Gtc,
        qty: Some(fd("5")),
        notional: None,
        limit_price: Some(fd(tp)),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "cid-oco-test".into(),
        position_intent: Some(if side == OrderSide::Sell {
            PositionIntent::SellToClose
        } else {
            PositionIntent::BuyToClose
        }),
        take_profit: Some(TakeProfitSpec {
            limit_price: fd(tp),
        }),
        stop_loss: Some(StopLossSpec {
            stop_price: fd(sl),
            limit_price: Some(fd(sl_lim)),
        }),
        reference_price: Some(fd("100")),
        extra: BTreeMap::new(),
    };

    let mut live = base_ctx("5");
    live.config.environment = ExecutionEnvironment::Live;
    live.account.environment = ExecutionEnvironment::Live;
    live.plugin_environment = ExecutionEnvironment::Live;
    live.live_locks = LiveSafetyLocks { allow_live_execution: true, confirm_live_execution: true };
    let close = make_oco(OrderSide::Sell, "110", "95", "94.5");
    let mut open = close.clone();
    open.side = OrderSide::Buy;
    open.order_class = OrderClass::Simple;
    open.limit_price = Some(fd("100"));
    open.position_intent = None;
    open.take_profit = None;
    open.stop_loss = None;
    let allowed = evaluate_pre_trade_policy(&open, &live);
    assert!(allowed.allowed, "{:?}", allowed.rejection_reasons);
    for baseline in [None, Some(fd("0")), Some(fd("-1"))] {
        live.account.last_equity = baseline;
        assert!(evaluate_pre_trade_policy(&close, &live).allowed);
        let rejected = evaluate_pre_trade_policy(&open, &live);
        assert!(!rejected.allowed);
        assert!(rejected.verdicts.iter().any(|v| v.rule_id == "loss_baseline" && !v.passed));
    }

    let bad_sell = evaluate_pre_trade_policy(&make_oco(OrderSide::Sell, "110", "95", "96"), &base_ctx("5"));
    assert!(!bad_sell.allowed);
    assert!(bad_sell.verdicts.iter().any(|v| v.rule_id == "oco_stop_limit_order" && !v.passed));
    let ok_sell = evaluate_pre_trade_policy(&make_oco(OrderSide::Sell, "110", "95", "94.5"), &base_ctx("5"));
    assert!(ok_sell.allowed, "expected valid sell OCO, got {:?}", ok_sell.rejection_reasons);

    let bad_buy = evaluate_pre_trade_policy(&make_oco(OrderSide::Buy, "90", "105", "104"), &base_ctx("-5"));
    assert!(!bad_buy.allowed);
    assert!(bad_buy.verdicts.iter().any(|v| v.rule_id == "oco_stop_limit_order" && !v.passed));
    let ok_buy = evaluate_pre_trade_policy(&make_oco(OrderSide::Buy, "90", "105", "105.5"), &base_ctx("-5"));
    assert!(ok_buy.allowed, "expected valid buy-to-cover OCO, got {:?}", ok_buy.rejection_reasons);

    let zero_lim = evaluate_pre_trade_policy(&make_oco(OrderSide::Sell, "110", "95", "0"), &base_ctx("5"));
    assert!(!zero_lim.allowed);
    assert!(zero_lim.verdicts.iter().any(|v| v.rule_id == "oco_stop_limit_positive" && !v.passed));

    // 3. Real compiled binary exits 2 on invalid risk env vars.
    let bin = env!("CARGO_BIN_EXE_quantvibe-trade-gateway");
    let vault = tempdir().unwrap();
    for (k, v) in [
        ("QUANT_GATEWAY_REQUIRE_BRACKET_ON_ENTRY", "tru"),
        ("QUANT_GATEWAY_MAX_SINGLE_POSITION_PCT", "1.5"),
        ("QUANT_GATEWAY_MAX_ORDER_NOTIONAL", "0"),
    ] {
        let out = std::process::Command::new(bin)
            .args(["serve", "--bind", "127.0.0.1:0", "--vault-dir"])
            .arg(vault.path())
            .env(k, v)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {k}={v}");
    }
}

#[derive(Default)]
struct AlpacaLoopbackState {
    last_orders_limit: Option<String>,
    fill_pages_requested: usize,
    all_fills: Vec<Value>,
}

#[tokio::test]
async fn alpaca_client_list_orders_defaults_500_and_list_fills_paginates_bounded_with_symbol_filter()
{
    let mut pages = Vec::new();
    for i in 0..600usize {
        let sym = if i == 150 || i == 199 || i == 250 || i == 550 {
            "AAPL"
        } else {
            "MSFT"
        };
        pages.push(json!({
            "id": format!("act-{i:04}"),
            "order_id": format!("ord-{i:04}"),
            "symbol": sym,
            "side": "buy",
            "qty": "1",
            "price": "100.00",
            "transaction_time": "2026-12-23T15:00:00Z"
        }));
    }
    let st = Arc::new(Mutex::new(AlpacaLoopbackState {
        last_orders_limit: None,
        fill_pages_requested: 0,
        all_fills: pages,
    }));
    let app = Router::new()
        .route(
            "/v2/orders",
            get(
                |State(st): State<Arc<Mutex<AlpacaLoopbackState>>>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    st.lock().await.last_orders_limit = q.get("limit").cloned();
                    Json(json!([]))
                },
            ),
        )
        .route(
            "/v2/account/activities/FILL",
            get(
                |State(st): State<Arc<Mutex<AlpacaLoopbackState>>>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    let mut g = st.lock().await;
                    g.fill_pages_requested += 1;
                    let page_size: usize = q
                        .get("page_size")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(100);
                    let start = match q.get("page_token") {
                        None => 0,
                        Some(tok) => g
                            .all_fills
                            .iter()
                            .position(|v| v["id"].as_str() == Some(tok.as_str()))
                            .map(|idx| idx + 1)
                            .unwrap_or(g.all_fills.len()),
                    };
                    let slice: Vec<Value> = g
                        .all_fills
                        .iter()
                        .skip(start)
                        .take(page_size)
                        .cloned()
                        .collect();
                    Json(Value::Array(slice))
                },
            ),
        )
        .with_state(Arc::clone(&st));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let creds =
        AlpacaCredentials::new(ExecutionEnvironment::Paper, "PK_AUDIT_001", "sec-audit-001")
            .unwrap();
    let cfg =
        AlpacaPluginConfig::new(ExecutionEnvironment::Paper, creds, LiveSafetyLocks::default())
            .with_loopback_url(base);
    let plugin = AlpacaPlugin::new(cfg).unwrap();

    // 1. list_orders defaults to 500 when limit is None.
    let _ = plugin
        .list_orders(&OrderFilter {
            status: None,
            limit: None,
            symbols: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(st.lock().await.last_orders_limit.as_deref(), Some("500"));

    // 2. list_fills with symbol filter paginates across 3 pages to collect 3 AAPL fills.
    let aapl_fills = plugin
        .list_fills(&FillFilter {
            symbol: Some("AAPL".into()),
            limit: Some(3),
        })
        .await
        .unwrap();
    assert_eq!(aapl_fills.len(), 3);
    assert_eq!(aapl_fills[0].id, "act-0150");
    assert_eq!(aapl_fills[1].id, "act-0199");
    assert_eq!(aapl_fills[2].id, "act-0250");
    assert_eq!(st.lock().await.fill_pages_requested, 3);

    // 3. Pagination is strictly bounded to 5 pages of 100 (does not fetch act-0550 on page 6).
    st.lock().await.fill_pages_requested = 0;
    let bounded = plugin
        .list_fills(&FillFilter {
            symbol: Some("AAPL".into()),
            limit: Some(10),
        })
        .await
        .unwrap();
    assert_eq!(st.lock().await.fill_pages_requested, 5);
    assert_eq!(bounded.len(), 3);

    srv.abort();
}

#[tokio::test]
async fn full_e2e_protobuf_submit_instant_fill_exit_arming_callback_replace_cancel_and_kill_switch_restart()
{
    let dir = tempdir().unwrap();
    let broker = LocalExchangePlugin::new("localex", false, false, true);
    // Entry order fills immediately on submit; resting TP exit remains open!
    let token = "e2e-proto-shared-secret-987654321";

    let cb_events: Arc<Mutex<Vec<OrderFillCallbackEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_done = Latch::new();
    let cb_sig_ok = Arc::new(AtomicBool::new(false));
    let cb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cb_url = format!("http://{}/cb", cb_listener.local_addr().unwrap());
    let ev_s = Arc::clone(&cb_events);
    let done_s = Arc::clone(&cb_done);
    let sig_s = Arc::clone(&cb_sig_ok);
    let cb_app = Router::new().route(
        "/cb",
        post(move |headers: HeaderMap, body: Bytes| {
            let ev_s = Arc::clone(&ev_s);
            let done_s = Arc::clone(&done_s);
            let sig_s = Arc::clone(&sig_s);
            async move {
                let ts: i64 = headers
                    .get(HEADER_GATEWAY_TIMESTAMP)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                let sig = headers
                    .get(HEADER_GATEWAY_SIGNATURE)
                    .unwrap()
                    .to_str()
                    .unwrap();
                if verify_fill_callback_signature(token, ts, &body, sig) {
                    sig_s.store(true, Ordering::SeqCst);
                }
                let ev: OrderFillCallbackEvent = serde_json::from_slice(&body).unwrap();
                ev_s.lock().await.push(ev);
                done_s.open();
                StatusCode::OK
            }
        }),
    );
    let cb_handle = tokio::spawn(async move {
        let _ = axum::serve(cb_listener, cb_app).await;
    });

    // Boot #1: submit opening Buy with TP/SL over binary Protobuf -> instant fill ->
    // immediate gateway exit arming -> signed async callback after order_gate_lock drops.
    let (base1, state1, gw1) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.auth_token = Some(SecretString::new(format!("  {token}  ")));
        c.fill_callback_urls = vec![cb_url.clone()];
        c.risk_policy.require_bracket_on_entry = true;
    })
    .await;
    broker.ledger.lock().await.instant_fill_once = Some(fd("120.00"));

    let http = reqwest::Client::new();
    let entry_req = OrderRequest {
        plugin_id: Some("localex".into()),
        symbol: "NVDA".into(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Buy,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(fd("4")),
        notional: None,
        limit_price: Some(fd("120.00")),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "e2e-proto-entry-1".into(),
        position_intent: Some(PositionIntent::BuyToOpen),
        take_profit: Some(TakeProfitSpec {
            limit_price: fd("145.00"),
        }),
        stop_loss: Some(StopLossSpec {
            stop_price: fd("108.00"),
            limit_price: None,
        }),
        reference_price: Some(fd("120.00")),
        extra: BTreeMap::new(),
    };
    let pb_submit = ProtoSubmitOrderRequest::from(&entry_req);
    let budget = dir.path().join("order_count.json");
    fs::create_dir(&budget).unwrap();
    let denied = http.post(format!("{base1}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&pb_submit)).send().await.unwrap();
    assert!(!denied.status().is_success());
    assert!(broker.ledger.lock().await.submitted_requests.is_empty());
    assert!(state1.exit_plans.lock().await.list_all().is_empty());
    fs::remove_dir(&budget).unwrap();
    let submit_resp = http
        .post(format!("{base1}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&pb_submit))
        .send()
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::CREATED);
    let entry_pb: ProtoOrder = decode_proto(&submit_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(entry_pb.client_order_id, "e2e-proto-entry-1");
    let replay = http.post(format!("{base1}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&pb_submit)).send().await.unwrap();
    assert!(replay.status().is_success());
    assert_eq!(state1.current_orders_today().await, 1);

    // Instant fill must have immediately armed a resting TP exit AND dispatched the signed callback!
    tokio::time::timeout(Duration::from_secs(3), cb_done.wait())
        .await
        .unwrap();
    assert!(cb_sig_ok.load(Ordering::SeqCst));
    let cb_ev = cb_events.lock().await[0].clone();
    assert_eq!(cb_ev.order_id, entry_pb.id);
    assert_eq!(cb_ev.armed_exit_order_ids.len(), 1);
    let armed_exit_id = cb_ev.armed_exit_order_ids[0].clone();

    // Replace armed exit over binary Protobuf PATCH /v1/orders/{id}.
    let pb_replace = ProtoReplaceOrderRequest {
        order_id: armed_exit_id.clone(),
        plugin_id: "localex".into(),
        qty: None,
        time_in_force: 0,
        limit_price: Some(DecimalValue::from(fd("150.00"))),
        stop_price: None,
        trail: None,
        client_order_id: String::new(),
        stop_limit_price: None,
    };
    let rep_resp = http
        .patch(format!("{base1}/v1/orders/{armed_exit_id}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&pb_replace))
        .send()
        .await
        .unwrap();
    assert_eq!(rep_resp.status(), StatusCode::OK);
    let replaced_pb: ProtoOrder = decode_proto(&rep_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        state1.exit_plans.lock().await.list_all()[0].take_profit_price,
        Some(fd("150.00"))
    );

    // Cancel replaced exit over binary Protobuf POST /rpc CancelOrder -> disarms plan cleanly.
    let rpc_cancel = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 99,
        plugin_id: "localex".into(),
        payload: Some(PluginRpcRequestPayload::CancelOrder(ProtoCancelOrderRequest {
            order_id: replaced_pb.id.clone(),
        })),
    };
    let cancel_resp = http
        .post(format!("{base1}/rpc"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&rpc_cancel))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    let cancel_pb: PluginRpcResponse = decode_proto(&cancel_resp.bytes().await.unwrap()).unwrap();
    assert!(matches!(
        cancel_pb.payload,
        Some(PluginRpcResponsePayload::CancelOrder(c)) if c.canceled
    ));
    assert_eq!(
        state1.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::Canceled
    );

    // Corrupt kill_switch.json on disk and boot fresh GatewayState #2 -> MUST fail closed!
    gw1.abort();
    drop(state1);
    fs::write(dir.path().join("kill_switch.json"), b"{ truncated").unwrap();
    let (base2, state2, gw2) = start_server(dir.path().to_path_buf(), broker.clone(), |c| {
        c.auth_token = Some(SecretString::new(token));
        c.risk_policy.require_bracket_on_entry = false;
    })
    .await;
    assert!(state2.current_kill_switch().enabled);

    // Opening buy over Protobuf MUST be rejected by fail-closed kill switch.
    let mut open_req = entry_req.clone();
    open_req.client_order_id = "e2e-proto-blocked-by-ks".into();
    let blocked = http
        .post(format!("{base2}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&ProtoSubmitOrderRequest::from(&open_req)))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(state2.current_orders_today().await, 1);
    fs::remove_file(&budget).unwrap();
    fs::create_dir(&budget).unwrap();

    // Risk-reducing close of existing NVDA position MUST still be allowed under fail-closed kill switch.
    let close_req = OrderRequest {
        plugin_id: Some("localex".into()),
        symbol: "NVDA".into(),
        asset_class: Some(AssetClass::UsEquity),
        side: OrderSide::Sell,
        order_type: OrderType::Limit,
        order_class: OrderClass::Simple,
        time_in_force: TimeInForce::Day,
        qty: Some(fd("4")),
        notional: None,
        limit_price: Some(fd("121.00")),
        stop_price: None,
        trail_percent: None,
        trail_price: None,
        extended_hours: false,
        client_order_id: "e2e-proto-close-under-ks".into(),
        position_intent: Some(PositionIntent::SellToClose),
        take_profit: None,
        stop_loss: None,
        reference_price: Some(fd("121.00")),
        extra: BTreeMap::new(),
    };
    let close_resp = http
        .post(format!("{base2}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&ProtoSubmitOrderRequest::from(&close_req)))
        .send()
        .await
        .unwrap();
    assert_eq!(close_resp.status(), StatusCode::CREATED);
    fs::remove_dir(&budget).unwrap();

    // Operator explicitly disarms kill switch over binary Protobuf -> opening order now passes!
    let disarm = ProtoKillSwitchRequest {
        enabled: false,
        reason: "operator verified state".into(),
        allow_risk_reducing_closes: true,
    };
    let ks_resp = http
        .post(format!("{base2}/v1/kill-switch"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&disarm))
        .send()
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), StatusCode::OK);
    let ks_state: ProtoKillSwitchState = decode_proto(&ks_resp.bytes().await.unwrap()).unwrap();
    assert!(!ks_state.enabled);

    open_req.client_order_id = "e2e-proto-after-disarm".into();
    let ok_after = http
        .post(format!("{base2}/v1/orders"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&ProtoSubmitOrderRequest::from(&open_req)))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_after.status(), StatusCode::CREATED);
    assert_eq!(state2.current_orders_today().await, 2);

    gw2.abort();
    cb_handle.abort();
}

#[tokio::test]
async fn verifier_r1_exit_arming_partial_cancel_replaced_fill_fresh_qty_and_fail_closed_regressions()
{
    let make_plan = |sym: &str, cid: &str, qty: &str| {
        let req = OrderRequest {
            plugin_id: Some("localex".into()),
            symbol: sym.into(),
            asset_class: Some(AssetClass::UsEquity),
            side: OrderSide::Buy,
            order_type: OrderType::Limit,
            order_class: OrderClass::Simple,
            time_in_force: TimeInForce::Day,
            qty: Some(fd(qty)),
            notional: None,
            limit_price: Some(fd("100")),
            stop_price: None,
            trail_percent: None,
            trail_price: None,
            extended_hours: false,
            client_order_id: cid.into(),
            position_intent: None,
            take_profit: Some(TakeProfitSpec {
                limit_price: fd("120"),
            }),
            stop_loss: Some(StopLossSpec {
                stop_price: fd("90"),
                limit_price: None,
            }),
            reference_price: Some(fd("100")),
            extra: BTreeMap::new(),
        };
        GatewayPendingExitPlan::new_write_ahead("localex", &req).unwrap()
    };

    // (1) Resize-cancel partial fill (Canceled with filled_qty=3 of 10):
    //     Poll 1 aborts re-arm with RetryPending + primary_exit_order_id=None (no revision bump).
    //     Poll 2 MUST NOT permanently cancel the plan; it subtracts 3 and arms remaining 7!
    let dir1 = tempdir().unwrap();
    let broker1 = LocalExchangePlugin::new("localex", false, false, false);
    let (_b1, state1, gw1) =
        start_server(dir1.path().to_path_buf(), broker1.clone(), |_| {}).await;
    let plugin1: Arc<dyn BrokerPlugin> = broker1.clone();

    let mut p1 = make_plan("NFLX", "entry-v1-pfill", "10");
    p1.entry_order_id = Some("e-v1".into());
    p1.filled_qty = fd("10");
    p1.status = GatewayExitPlanStatus::Armed;
    let tp1_cid = deterministic_gateway_exit_client_order_id(p1.idempotency_key(), "tp", 1);
    p1.primary_exit_order_id = Some("tp-v1".into());
    p1.armed_exit_order_ids = vec!["tp-v1".into()];
    let p1_id = p1.plan_id.clone();
    state1.exit_plans.lock().await.upsert(p1).unwrap();
    {
        let mut g = broker1.ledger.lock().await;
        let mut entry = sample_order(
            "e-v1",
            "entry-v1-pfill",
            "NFLX",
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "10",
        );
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("10");
        // Resting TP covers only 5 (needs upsize to 10 via non-replace cancel+resubmit).
        let tp = sample_order(
            "tp-v1",
            &tp1_cid,
            "NFLX",
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        g.orders.extend([entry, tp]);
        g.positions
            .insert("NFLX".into(), sample_position("NFLX", "10", "105"));
        g.cancel_fills_order_qty = Some((OrderStatus::Canceled, fd("3")));
    }
    arm_or_upsize_exit_for_plan(&state1, &plugin1, &p1_id, None).await;
    let p1_mid = state1.exit_plans.lock().await.get(&p1_id).unwrap();
    assert_eq!(p1_mid.status, GatewayExitPlanStatus::RetryPending);
    assert_eq!(p1_mid.exit_revision, 1);
    assert!(p1_mid.primary_exit_order_id.is_none());
    assert!(broker1.ledger.lock().await.submitted_requests.is_empty());

    // Position reflects 7 remaining shares after partial fill of 3; next poll arms ONLY 7!
    broker1
        .ledger
        .lock()
        .await
        .positions
        .insert("NFLX".into(), sample_position("NFLX", "7", "105"));
    {
        let mut store = state1.exit_plans.lock().await;
        let mut p = store.get(&p1_id).unwrap();
        p.next_retry_at_utc = None;
        store.upsert(p).unwrap();
    }
    arm_or_upsize_exit_for_plan(&state1, &plugin1, &p1_id, None).await;
    let p1_done = state1.exit_plans.lock().await.get(&p1_id).unwrap();
    assert_eq!(p1_done.status, GatewayExitPlanStatus::Armed);
    assert_eq!(p1_done.exit_revision, 2);
    let sub1 = broker1.ledger.lock().await.submitted_requests.clone();
    assert_eq!(sub1.len(), 1);
    assert_eq!(sub1[0].qty, Some(fd("7")));
    gw1.abort();

    // (2) AI-replaced filled exit (`ord_2` Filled=5, stale `ord_1` under expected_cid v1 Canceled=0)
    //     while `live_qty == 5` (sibling lot or position lag) MUST NOT wipe primary_exit_order_id
    //     or submit a duplicate 5-share sell!
    let dir2 = tempdir().unwrap();
    let broker2 = LocalExchangePlugin::new("localex", false, false, true);
    let (_b2, state2, gw2) =
        start_server(dir2.path().to_path_buf(), broker2.clone(), |_| {}).await;
    let plugin2: Arc<dyn BrokerPlugin> = broker2.clone();

    let mut p2 = make_plan("UBER", "entry-v2-repl", "5");
    p2.entry_order_id = Some("e-v2".into());
    p2.filled_qty = fd("5");
    p2.status = GatewayExitPlanStatus::Armed;
    let old_v1_cid = deterministic_gateway_exit_client_order_id(p2.idempotency_key(), "tp", 1);
    p2.primary_exit_order_id = Some("ord-2-replaced".into());
    p2.armed_exit_order_ids = vec!["ord-2-replaced".into()];
    let p2_id = p2.plan_id.clone();
    state2.exit_plans.lock().await.upsert(p2).unwrap();
    {
        let mut g = broker2.ledger.lock().await;
        let mut entry = sample_order(
            "e-v2",
            "entry-v2-repl",
            "UBER",
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let mut ord1 = sample_order(
            "ord-1-old",
            &old_v1_cid,
            "UBER",
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        ord1.status = OrderStatus::Canceled;
        ord1.raw_status = "replaced".to_string();
        let mut ord2 = sample_order(
            "ord-2-replaced",
            "ai-patched-cid-2",
            "UBER",
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        ord2.status = OrderStatus::Filled;
        ord2.raw_status = "filled".to_string();
        ord2.filled_qty = fd("5");
        g.orders.extend([entry, ord1, ord2]);
        g.positions
            .insert("UBER".into(), sample_position("UBER", "5", "120"));
    }
    arm_or_upsize_exit_for_plan(&state2, &plugin2, &p2_id, None).await;
    let p2_after = state2.exit_plans.lock().await.get(&p2_id).unwrap();
    assert_eq!(p2_after.status, GatewayExitPlanStatus::Completed);
    assert!(
        broker2.ledger.lock().await.submitted_requests.is_empty(),
        "must not submit duplicate sell after AI-replaced exit already filled"
    );
    gw2.abort();

    // (3) Fresh live_qty AND fresh open orders after resize-cancel prevent overselling on top of
    //     unrelated closing exits (tested on both replace-rejected fallback AND non-replace brokers).
    for supports_replace in [true, false] {
        let dir3 = tempdir().unwrap();
        let broker3 = LocalExchangePlugin::new("localex", false, false, supports_replace);
        let (_b3, state3, gw3) =
            start_server(dir3.path().to_path_buf(), broker3.clone(), |_| {}).await;
        let plugin3: Arc<dyn BrokerPlugin> = broker3.clone();

        let mut p3 = make_plan("SHOP", "entry-v3-fresh", "10");
        p3.entry_order_id = Some("e-v3".into());
        p3.filled_qty = fd("10");
        p3.status = GatewayExitPlanStatus::Armed;
        let tp3_cid = deterministic_gateway_exit_client_order_id(p3.idempotency_key(), "tp", 1);
        p3.primary_exit_order_id = Some("tp-v3".into());
        p3.armed_exit_order_ids = vec!["tp-v3".into()];
        let p3_id = p3.plan_id.clone();
        state3.exit_plans.lock().await.upsert(p3).unwrap();
        {
            let mut g = broker3.ledger.lock().await;
            let mut entry = sample_order(
                "e-v3",
                "entry-v3-fresh",
                "SHOP",
                OrderSide::Buy,
                OrderType::Limit,
                OrderClass::Simple,
                "10",
            );
            entry.status = OrderStatus::Filled;
            entry.filled_qty = fd("10");
            // Active exit covers 5; unrelated open exit covers 3; initial live_qty = 10 -> upsize wants 7.
            let tp = sample_order(
                "tp-v3",
                &tp3_cid,
                "SHOP",
                OrderSide::Sell,
                OrderType::Limit,
                OrderClass::Simple,
                "5",
            );
            let unrelated_existing = sample_order(
                "ag-unrel-1",
                "exit_ag_shop_1",
                "SHOP",
                OrderSide::Sell,
                OrderType::Limit,
                OrderClass::Simple,
                "3",
            );
            g.orders.extend([entry, tp, unrelated_existing]);
            g.positions
                .insert("SHOP".into(), sample_position("SHOP", "10", "105"));
            g.fail_replace_non_transient = supports_replace;
            // Mid-cancel: 2 shares close externally (`fresh_live_qty = 8`) AND another 1-share unrelated
            // closing order arrives (`total unrelated = 4`), leaving ONLY `8 - 4 = 4` uncovered!
            g.cancel_updates_position = Some(("SHOP".into(), sample_position("SHOP", "8", "105")));
            g.cancel_adds_order = Some(sample_order(
                "ag-unrel-2",
                "exit_ag_shop_2",
                "SHOP",
                OrderSide::Sell,
                OrderType::Limit,
                OrderClass::Simple,
                "1",
            ));
        }
        arm_or_upsize_exit_for_plan(&state3, &plugin3, &p3_id, None).await;
        let sub3 = broker3.ledger.lock().await.submitted_requests.clone();
        assert_eq!(sub3.len(), 1);
        assert_eq!(
            sub3[0].qty,
            Some(fd("4")),
            "supports_replace={supports_replace}: must use refreshed live_qty (8) minus refreshed unrelated exits (4) = 4"
        );
        gw3.abort();
    }

    // (4a) Equity software stop with `has_explicit_clock_override() == true` (and enforce_market_hours=false)
    //      MUST fail closed on `get_clock` error instead of canceling TP or submitting.
    let dir4 = tempdir().unwrap();
    let broker4 = LocalExchangePlugin::new("localex", false, false, true);
    let (_b4, state4, gw4) = start_server(dir4.path().to_path_buf(), broker4.clone(), |c| {
        c.enforce_market_hours = false;
    })
    .await;
    let plugin4: Arc<dyn BrokerPlugin> = broker4.clone();
    {
        let mut g = broker4.ledger.lock().await;
        g.has_explicit_clock = true;
        g.clock_override = Some(Err("clock 503".into()));
        let mut entry = sample_order(
            "e-v4a",
            "entry-v4a",
            "CRM",
            OrderSide::Buy,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        entry.status = OrderStatus::Filled;
        entry.filled_qty = fd("5");
        let tp = sample_order(
            "tp-v4a",
            "exit_tp_v4a_v1",
            "CRM",
            OrderSide::Sell,
            OrderType::Limit,
            OrderClass::Simple,
            "5",
        );
        g.orders.extend([entry, tp]);
        g.positions
            .insert("CRM".into(), sample_position("CRM", "5", "85"));
    }
    let mut p4a = make_plan("CRM", "entry-v4a", "5");
    p4a.entry_order_id = Some("e-v4a".into());
    p4a.filled_qty = fd("5");
    p4a.primary_exit_order_id = Some("tp-v4a".into());
    p4a.armed_exit_order_ids = vec!["tp-v4a".into()];
    p4a.status = GatewayExitPlanStatus::Armed;
    let p4a_id = p4a.plan_id.clone();
    state4.exit_plans.lock().await.upsert(p4a).unwrap();
    arm_or_upsize_exit_for_plan(&state4, &plugin4, &p4a_id, None).await;
    assert_eq!(
        state4.exit_plans.lock().await.get(&p4a_id).unwrap().status,
        GatewayExitPlanStatus::RetryPending
    );
    assert!(broker4.ledger.lock().await.canceled_ids.is_empty());
    assert!(broker4.ledger.lock().await.submitted_requests.is_empty());

    // (4b) Partial entry (`filled_qty=4 < entry_qty=10`) with missing `entry_order` (e.g. transient
    //      lookup error) and `live_qty == 0` MUST stay alive (`AwaitingFill`), never `Completed`!
    {
        let mut g = broker4.ledger.lock().await;
        g.orders.clear();
        g.positions.clear();
        g.clock_override = None;
        g.fail_cid_lookup_count = 1;
    }
    let mut p4b = make_plan("SNOW", "entry-v4b-missing", "10");
    p4b.entry_order_id = Some("e-v4b".into());
    p4b.filled_qty = fd("4");
    p4b.status = GatewayExitPlanStatus::PartiallyArmed;
    let p4b_id = p4b.plan_id.clone();
    state4.exit_plans.lock().await.upsert(p4b).unwrap();
    arm_or_upsize_exit_for_plan(&state4, &plugin4, &p4b_id, None).await;
    let p4b_after = state4.exit_plans.lock().await.get(&p4b_id).unwrap();
    assert_ne!(p4b_after.status, GatewayExitPlanStatus::Completed);
    assert_eq!(p4b_after.status, GatewayExitPlanStatus::AwaitingFill);

    gw4.abort();

    // (5) Transient 503 on `list_positions` or `list_orders(open)` right after resize-cancel
    //     confirms terminal MUST persist cleared `primary_exit_order_id = None` + bumped revision
    //     and re-arm cleanly on the next poll (NEVER permanently cancel the plan)!
    for (supports_replace, fail_positions) in [(true, true), (true, false), (false, true), (false, false)] {
        let dir5 = tempdir().unwrap();
        let broker5 = LocalExchangePlugin::new("localex", false, false, supports_replace);
        let (_b5, state5, gw5) =
            start_server(dir5.path().to_path_buf(), broker5.clone(), |_| {}).await;
        let plugin5: Arc<dyn BrokerPlugin> = broker5.clone();

        let mut p5 = make_plan("PLTR", "entry-v5-503", "10");
        p5.entry_order_id = Some("e-v5".into());
        p5.filled_qty = fd("10");
        p5.status = GatewayExitPlanStatus::Armed;
        let tp5_cid = deterministic_gateway_exit_client_order_id(p5.idempotency_key(), "tp", 1);
        p5.primary_exit_order_id = Some("tp-v5".into());
        p5.armed_exit_order_ids = vec!["tp-v5".into()];
        let p5_id = p5.plan_id.clone();
        state5.exit_plans.lock().await.upsert(p5).unwrap();
        {
            let mut g = broker5.ledger.lock().await;
            let mut entry = sample_order(
                "e-v5",
                "entry-v5-503",
                "PLTR",
                OrderSide::Buy,
                OrderType::Limit,
                OrderClass::Simple,
                "10",
            );
            entry.status = OrderStatus::Filled;
            entry.filled_qty = fd("10");
            // Resting TP covers 5, live position is 10 -> triggers resize cancel.
            let tp = sample_order(
                "tp-v5",
                &tp5_cid,
                "PLTR",
                OrderSide::Sell,
                OrderType::Limit,
                OrderClass::Simple,
                "5",
            );
            g.orders.extend([entry, tp]);
            g.positions
                .insert("PLTR".into(), sample_position("PLTR", "10", "105"));
            g.fail_replace_non_transient = supports_replace;
            if fail_positions {
                g.fail_list_positions_after_cancel_count = 1;
            } else {
                g.fail_open_orders_count = 1;
            }
        }
        // Poll 1: cancel succeeds, then post-cancel list_positions/list_orders fails with 503.
        arm_or_upsize_exit_for_plan(&state5, &plugin5, &p5_id, None).await;
        let p5_mid = state5.exit_plans.lock().await.get(&p5_id).unwrap();
        assert_eq!(p5_mid.status, GatewayExitPlanStatus::RetryPending);
        assert!(
            p5_mid.primary_exit_order_id.is_none(),
            "supports_replace={supports_replace} fail_positions={fail_positions}: primary_exit_order_id must be cleared before post-cancel fetches"
        );
        let expected_rev = if supports_replace { 3 } else { 2 };
        assert_eq!(p5_mid.exit_revision, expected_rev);
        assert!(broker5.ledger.lock().await.submitted_requests.is_empty());

        // Poll 2: broker recovers -> MUST re-arm 10 shares under v2 instead of marking Canceled!
        {
            let mut store = state5.exit_plans.lock().await;
            let mut p = store.get(&p5_id).unwrap();
            p.next_retry_at_utc = None;
            store.upsert(p).unwrap();
        }
        arm_or_upsize_exit_for_plan(&state5, &plugin5, &p5_id, None).await;
        let p5_done = state5.exit_plans.lock().await.get(&p5_id).unwrap();
        assert_eq!(p5_done.status, GatewayExitPlanStatus::Armed);
        let sub5 = broker5.ledger.lock().await.submitted_requests.clone();
        assert_eq!(sub5.len(), 1);
        assert_eq!(sub5[0].qty, Some(fd("10")));
        gw5.abort();
    }
}
