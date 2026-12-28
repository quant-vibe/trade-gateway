//! Zero-mock loopback HTTP regression tests for `GET /v1/orders/{id}` and default
//! `BrokerPlugin::get_order` on nested bracket/OCO/OTO child legs and orders past
//! the default 100-order list window.

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use gateway_core::proto::{decode_proto, ProtoOrder, ProtoOrderStatus, CONTENT_TYPE_PROTOBUF};
use gateway_core::{
    Account, Asset, AssetClass, ExecutionEnvironment, Fill, FillFilter, FixedDecimal, GatewayError,
    HealthStatus, LiveSafetyLocks, Order, OrderClass, OrderFilter, OrderRequest, OrderSide,
    OrderStatus, OrderType, PluginCapabilities, Position, ReplaceOrderRequest, TimeInForce,
};
use gateway_plugin_sdk::{
    find_order_recursive, BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport,
    PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::fill_watcher::find_order_recursive as server_find_order_recursive;
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Default)]
struct LoopbackAlpacaState {
    list_requests: Vec<HashMap<String, String>>,
    get_requests: Vec<String>,
    list_all_orders: Value,
    fill_history: Vec<Value>,
    positions: Vec<Value>,
    orders_by_id: BTreeMap<String, (StatusCode, Value)>,
}

struct AlpacaOrderSpec<'a> {
    id: &'a str,
    symbol: &'a str,
    side: &'a str,
    order_type: &'a str,
    status: &'a str,
    filled_qty: &'a str,
    filled_avg_price: Option<&'a str>,
    parent_order_id: Option<&'a str>,
    legs: Option<Vec<Value>>,
}

fn alpaca_order_json(spec: AlpacaOrderSpec<'_>) -> Value {
    json!({
        "id": spec.id,
        "client_order_id": format!("cid-{}", spec.id),
        "created_at": "2026-12-15T14:43:36Z",
        "updated_at": "2026-12-15T17:16:45Z",
        "submitted_at": "2026-12-15T14:43:36Z",
        "symbol": spec.symbol,
        "asset_class": "us_equity",
        "qty": "10",
        "filled_qty": spec.filled_qty,
        "filled_avg_price": spec.filled_avg_price,
        "order_class": if spec.legs.is_some() { Some("bracket") } else { None },
        "type": spec.order_type,
        "order_type": spec.order_type,
        "side": spec.side,
        "time_in_force": "gtc",
        "stop_price": if spec.order_type == "stop" { Some("30.00") } else { None },
        "status": spec.status,
        "extended_hours": false,
        "parent_order_id": spec.parent_order_id,
        "legs": spec.legs,
    })
}

async fn spawn_loopback_alpaca(
    initial: LoopbackAlpacaState,
) -> (String, Arc<Mutex<LoopbackAlpacaState>>) {
    let state = Arc::new(Mutex::new(initial));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/orders",
            get(
                |Query(q): Query<HashMap<String, String>>,
                 State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
                    let mut guard = st.lock().await;
                    guard.list_requests.push(q);
                    (StatusCode::OK, Json(guard.list_all_orders.clone()))
                },
            ),
        )
        .route(
            "/v2/orders/{id}",
            get(
                |Path(id): Path<String>, State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
                    let mut guard = st.lock().await;
                    guard.get_requests.push(id.clone());
                    match guard.orders_by_id.get(&id).cloned() {
                        Some((code, body)) => (code, Json(body)),
                        None => (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "code": 40410000, "message": "order not found." })),
                        ),
                    }
                },
            ),
        )
        .route("/v2/stocks/snapshots", get(|| async { Json(json!({})) }))
        .route("/v2/account/activities/FILL", get(|State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
            Json(st.lock().await.fill_history.clone())
        }))
        .route("/v2/positions", get(|State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
            Json(st.lock().await.positions.clone())
        }))
        .route("/v2/orders:by_client_order_id", get(|State(st): State<Arc<Mutex<LoopbackAlpacaState>>>| async move {
            let guard = st.lock().await;
            let (code, body) = guard.orders_by_id.get("entry").cloned().unwrap_or((StatusCode::NOT_FOUND, Value::Null));
            (code, Json(body))
        }))
        .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), state)
}

async fn spawn_gateway(
    default_plugin: &str,
    plugin: Arc<dyn BrokerPlugin>,
) -> (String, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let registry = PluginRegistry::new(default_plugin);
    registry.register(plugin).unwrap();
    let srv_cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    let gw_state = GatewayState::new(srv_cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(gw_state)).await.unwrap();
    });
    (format!("http://{addr}"), dir)
}

#[tokio::test]
async fn alpaca_get_order_fetches_child_leg_directly_over_json_and_protobuf() {
    let parent_id = "d83a7d48-0000-4000-8000-000000000001";
    let canceled_leg_id = "822af445-0000-4000-8000-000000000002";
    let filled_leg_id = "3d3d9ed3-0000-4000-8000-000000000003";
    let aged_leg_id = "f1f3c090-0000-4000-8000-000000000004";
    let unavailable_id = "a560847f-0000-4000-8000-000000000005";

    let canceled_leg = alpaca_order_json(AlpacaOrderSpec {
        id: canceled_leg_id,
        symbol: "SQQQ",
        side: "sell",
        order_type: "stop",
        status: "canceled",
        filled_qty: "0",
        filled_avg_price: None,
        parent_order_id: Some(parent_id),
        legs: None,
    });
    let filled_leg = alpaca_order_json(AlpacaOrderSpec {
        id: filled_leg_id,
        symbol: "CSCO",
        side: "sell",
        order_type: "limit",
        status: "filled",
        filled_qty: "10",
        filled_avg_price: Some("62.50"),
        parent_order_id: Some(parent_id),
        legs: None,
    });
    let aged_leg = alpaca_order_json(AlpacaOrderSpec {
        id: aged_leg_id,
        symbol: "SQQQ",
        side: "sell",
        order_type: "stop",
        status: "canceled",
        filled_qty: "0",
        filled_avg_price: None,
        parent_order_id: None,
        legs: None,
    });
    let parent = alpaca_order_json(AlpacaOrderSpec {
        id: parent_id,
        symbol: "SQQQ",
        side: "buy",
        order_type: "market",
        status: "filled",
        filled_qty: "10",
        filled_avg_price: Some("31.00"),
        parent_order_id: None,
        legs: Some(vec![canceled_leg.clone(), filled_leg.clone()]),
    });

    let mut orders_by_id = BTreeMap::new();
    let mut missing = canceled_leg.clone();
    missing["id"] = "missing".into();
    missing.as_object_mut().unwrap().remove("filled_qty");
    let mut conflict = canceled_leg.clone();
    conflict["id"] = "conflict".into();
    conflict["filled_at"] = "2026-12-15T17:16:45Z".into();
    for (id, qty, price) in [("excess", "11", "100"), ("inexact", "0.0000000001", "0"), ("negative", "1", "-1")] {
        let mut invalid = canceled_leg.clone();
        invalid["id"] = id.into();
        invalid["filled_qty"] = qty.into();
        invalid["filled_avg_price"] = price.into();
        orders_by_id.insert(id.into(), (StatusCode::OK, invalid));
    }
    orders_by_id.insert("missing".into(), (StatusCode::OK, missing));
    orders_by_id.insert("conflict".into(), (StatusCode::OK, conflict));
    orders_by_id.insert(canceled_leg_id.to_string(), (StatusCode::OK, canceled_leg));
    orders_by_id.insert(filled_leg_id.to_string(), (StatusCode::OK, filled_leg));
    orders_by_id.insert(aged_leg_id.to_string(), (StatusCode::OK, aged_leg));
    orders_by_id.insert(
        unavailable_id.to_string(),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "message": "upstream unavailable" }),
        ),
    );

    // Notice `list_all_orders` only exposes `parent` at top level (legs nested inside)
    // and omits `aged_leg_id` entirely (representing an order older than the list window).
    let (alpaca_url, alpaca_state) = spawn_loopback_alpaca(LoopbackAlpacaState {
        list_all_orders: json!([parent]),
        orders_by_id,
        ..Default::default()
    })
    .await;

    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKTESTNESTED00001",
        "example-canary-secret-value-01",
    )
    .unwrap();
    let cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&alpaca_url);
    let plugin = Arc::new(AlpacaPlugin::new(cfg).unwrap());
    let (gw_url, _dir) = spawn_gateway("alpaca", plugin.clone()).await;
    let http = reqwest::Client::new();

    // 1. JSON lookup of a canceled nested bracket stop leg returns 200.
    let resp = http
        .get(format!("{gw_url}/v1/orders/{canceled_leg_id}"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["id"], canceled_leg_id);
    assert_eq!(body["symbol"], "SQQQ");
    assert_eq!(body["raw_status"], "canceled");
    assert_eq!(body["filled_qty"], "0");

    // 2. Protobuf lookup of a filled child leg returns 200 with exact filled_qty.
    let resp = http
        .get(format!("{gw_url}/v1/orders/{filled_leg_id}"))
        .header("accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.bytes().await.unwrap();
    let proto: ProtoOrder = decode_proto(&bytes).unwrap();
    assert_eq!(proto.id, filled_leg_id);
    assert_eq!(proto.raw_status, "filled");
    assert_eq!(proto.status, ProtoOrderStatus::Filled as i32);
    assert_eq!(
        proto.filled_qty,
        Some(FixedDecimal::from_i64(10).unwrap().into())
    );

    // 3. Aged order absent from `GET /v2/orders?status=all` still resolves via direct GET.
    let resp = http
        .get(format!("{gw_url}/v1/orders/{aged_leg_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let aged_body: Value = resp.json().await.unwrap();
    assert_eq!(aged_body["id"], aged_leg_id);

    // 4. Unknown order returns 404.
    let resp = http
        .get(format!("{gw_url}/v1/orders/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // 5. Upstream 503 fails closed (never swallowed as Ok(None)).
    let err = plugin.get_order(unavailable_id).await.unwrap_err();
    assert!(
        matches!(err, GatewayError::Unavailable(_)),
        "expected Unavailable, got {err:?}"
    );

    // 6. Empty/whitespace order_id returns Ok(None) without making an upstream HTTP call.
    assert!(plugin.get_order("   ").await.unwrap().is_none());

    for (id, accept) in [
        ("missing", "application/json"),
        ("conflict", "application/x-protobuf"),
        ("excess", "application/json"),
        ("inexact", "application/x-protobuf"),
        ("negative", "application/json"),
    ] {
        let response = http
            .get(format!("{gw_url}/v1/orders/{id}"))
            .header("accept", accept)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{id}");
    }
    let recorded = alpaca_state.lock().await;
    assert!(
        recorded.list_requests.is_empty(),
        "AlpacaPlugin::get_order must not scan GET /v2/orders, saw {:?}",
        recorded.list_requests
    );
    assert_eq!(
        recorded.get_requests,
        vec![
            canceled_leg_id.to_string(),
            filled_leg_id.to_string(),
            aged_leg_id.to_string(),
            "does-not-exist".to_string(),
            unavailable_id.to_string(),
            "missing".into(),
            "conflict".into(),
            "excess".into(),
            "inexact".into(),
            "negative".into(),
        ]
    );
    drop(recorded);
    // Empty snapshots and an unavailable latest quote endpoint must fail closed.
    let failed_feed = http.get(format!("{gw_url}/v1/quotes/latest?symbols=SPY")).send().await.unwrap();
    assert_eq!(failed_feed.status(), StatusCode::SERVICE_UNAVAILABLE);
    use gateway_server::exit_arming::wait_for_order_terminal;
    assert!(wait_for_order_terminal(plugin.as_ref(), "absent", "SQQQ").await.is_err());
    let confirmed = wait_for_order_terminal(plugin.as_ref(), aged_leg_id, "SQQQ").await.unwrap().unwrap();
    assert_eq!(confirmed.id, aged_leg_id);
    assert_eq!(confirmed.status, OrderStatus::Canceled);
}

#[tokio::test]
async fn fill_recovery_preserves_cumulative_quantity_and_entry_ownership() {
    use gateway_server::exit_arming::{arm_or_upsize_exit_for_plan, GatewayPendingExitPlan, GatewayExitPlanStatus};
    use gateway_server::fill_watcher::poll_plugin_once;
    let entry = alpaca_order_json(AlpacaOrderSpec {
        id: "entry", symbol: "SQQQ", side: "buy", order_type: "limit",
        status: "canceled", filled_qty: "3", filled_avg_price: Some("30"),
        parent_order_id: None, legs: None,
    });
    let mut malformed = entry.clone();
    malformed["filled_qty"] = Value::Null;
    let (url, book) = spawn_loopback_alpaca(LoopbackAlpacaState {
        list_all_orders: json!([malformed]),
        ..Default::default()
    }).await;
    let credentials = AlpacaCredentials::new(ExecutionEnvironment::Paper, "PKTESTNESTED00001", "example-canary-secret-value-01").unwrap();
    let config = AlpacaPluginConfig::new(ExecutionEnvironment::Paper, credentials, LiveSafetyLocks::default()).with_loopback_url(&url);
    let plugin: Arc<dyn BrokerPlugin> = Arc::new(AlpacaPlugin::new(config).unwrap());
    let registry = PluginRegistry::new("alpaca");
    registry.register(plugin.clone()).unwrap();
    let dir = tempdir().unwrap();
    let state = GatewayState::new(GatewayServerConfig::test_paper(dir.path().to_path_buf()), registry).unwrap();
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());
    assert!(state.seen_fills.lock().await.is_plugin_primed(&plugin.metadata().id));
    book.lock().await.fill_history.push(json!({
        "id":"fill2", "order_id":"entry", "activity_type":"FILL", "transaction_time":"2026-12-15T17:16:45Z",
        "symbol":"SQQQ", "side":"buy", "qty":"1", "price":"30"
    }));
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());
    assert!(!state.seen_fills.lock().await.contains("fill2"));
    book.lock().await.list_all_orders = json!([entry]);
    let events = poll_plugin_once(&state, &plugin).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].filled_qty, "3");
    assert!(poll_plugin_once(&state, &plugin).await.is_empty());

    let req: OrderRequest = serde_json::from_value(json!({
        "symbol":"SQQQ", "qty":"10", "client_order_id":"cid-entry", "order_type":"limit",
        "limit_price":"30", "side":"buy", "take_profit":{"limit_price":"35"}
    })).unwrap();
    let mut plan = GatewayPendingExitPlan::new_write_ahead(&plugin.metadata().id, &req).unwrap();
    let id = plan.plan_id.clone();
    {
        let mut b = book.lock().await;
        b.list_all_orders = json!([]);
        b.positions = vec![json!({"symbol":"SQQQ","asset_class":"us_equity","qty":"50","avg_entry_price":"30","current_price":"30","market_value":"1500","unrealized_pl":"0","side":"long"})];
    }
    state.exit_plans.lock().await.upsert(plan.clone()).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &id, None).await;
    let waiting = state.exit_plans.lock().await.get(&id).unwrap();
    assert_eq!(waiting.status, GatewayExitPlanStatus::Submitting);
    assert!(waiting.last_error.is_none(), "{:?}", waiting.last_error);
    plan.created_at_utc = "2020-01-01T12:00:00Z".into();
    state.exit_plans.lock().await.upsert(plan).unwrap();
    book.lock().await.orders_by_id.insert("entry".into(), (StatusCode::BAD_GATEWAY, Value::Null));
    arm_or_upsize_exit_for_plan(&state, &plugin, &id, None).await;
    let pending = state.exit_plans.lock().await.get(&id).unwrap();
    assert!(!pending.status.is_terminal());
    assert!(pending.last_error.unwrap().contains("entry lookup failed"));
    let three = FixedDecimal::from_i64(3).unwrap();
    arm_or_upsize_exit_for_plan(&state, &plugin, &id, Some(three)).await;
    let pending = state.exit_plans.lock().await.get(&id).unwrap();
    assert!(!pending.status.is_terminal());
    assert_eq!(pending.filled_qty, three);
    book.lock().await.orders_by_id.remove("entry");
    arm_or_upsize_exit_for_plan(&state, &plugin, &id, None).await;
    let recovered = state.exit_plans.lock().await.get(&id).unwrap();
    assert_ne!(recovered.status, GatewayExitPlanStatus::Canceled);
    assert_eq!(recovered.filled_qty, three);
    {
        let mut b = book.lock().await;
        b.positions.clear();
        b.orders_by_id.insert("entry".into(), (StatusCode::BAD_GATEWAY, Value::Null));
    }
    let mut prior = recovered;
    prior.primary_exit_order_id = Some("exit-1".into());
    prior.armed_exit_order_ids = vec!["exit-1".into(), "exit-2".into()];
    state.exit_plans.lock().await.upsert(prior.clone()).unwrap();
    let retained = arm_or_upsize_exit_for_plan(&state, &plugin, &id, Some(three)).await;
    assert_eq!(retained, prior.armed_exit_order_ids);
    let partial = state.exit_plans.lock().await.get(&id).unwrap();
    assert_eq!(partial.status, GatewayExitPlanStatus::AwaitingFill);
    assert_eq!(partial.filled_qty, three);
    assert_eq!(partial.armed_exit_order_ids, prior.armed_exit_order_ids);
    assert_eq!(partial.primary_exit_order_id, prior.primary_exit_order_id);
}

struct ListOnlyOrderBookPlugin {
    id: String,
    orders: Vec<Order>,
    filters: Mutex<Vec<OrderFilter>>,
}

#[async_trait]
impl BrokerPlugin for ListOnlyOrderBookPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.id.clone(),
            name: "List-Only Order Book Plugin".to_string(),
            version: "0.1.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "In-memory plugin exercising default BrokerPlugin::get_order".to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_equities: true,
                supports_bracket_orders: true,
                supports_oco_orders: true,
                ..Default::default()
            },
            credential_fields: Vec::new(),
        }
    }

    async fn health(&self) -> Result<HealthStatus, GatewayError> {
        Ok(HealthStatus {
            ok: true,
            plugin_id: self.id.clone(),
            environment: ExecutionEnvironment::Paper,
            message: "ok".to_string(),
            latency_ms: Some(0),
        })
    }

    async fn get_account(&self) -> Result<Account, GatewayError> {
        Ok(Account {
            plugin_id: self.id.clone(),
            environment: ExecutionEnvironment::Paper,
            account_id: "PA-BOOK-001".to_string(),
            account_label: "***001".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(50_000).unwrap(),
            buying_power: FixedDecimal::from_i64(50_000).unwrap(),
            equity: FixedDecimal::from_i64(50_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(50_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(50_000).unwrap()),
            options_trading_level: 0,
            shorting_enabled: false,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        Ok(Vec::new())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        self.filters.lock().await.push(filter.clone());
        Ok(self.orders.clone())
    }

    async fn list_fills(&self, _filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        Ok(Vec::new())
    }

    async fn get_asset(&self, _symbol: &str) -> Result<Asset, GatewayError> {
        Err(GatewayError::NotFound("unused".to_string()))
    }

    async fn submit_order(&self, _request: &OrderRequest) -> Result<Order, GatewayError> {
        Err(GatewayError::NotFound("unused".to_string()))
    }

    async fn cancel_order(&self, _order_id: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    async fn replace_order(
        &self,
        _order_id: &str,
        _request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        Err(GatewayError::NotFound("unused".to_string()))
    }

    async fn get_order_by_client_id(
        &self,
        _client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        Ok(None)
    }
}

fn sample_order(
    id: &str,
    symbol: &str,
    status: OrderStatus,
    raw_status: &str,
    filled_qty: i64,
    legs: Vec<Order>,
) -> Order {
    Order {
        id: id.to_string(),
        client_order_id: format!("cid-{id}"),
        plugin_id: "list_only".to_string(),
        symbol: symbol.to_string(),
        broker_symbol: symbol.to_string(),
        asset_class: AssetClass::UsEquity,
        side: OrderSide::Sell,
        order_type: OrderType::Stop,
        order_class: if legs.is_empty() {
            OrderClass::Simple
        } else {
            OrderClass::Bracket
        },
        time_in_force: TimeInForce::Gtc,
        qty: Some(FixedDecimal::from_i64(10).unwrap()),
        notional: None,
        filled_qty: FixedDecimal::from_i64(filled_qty).unwrap(),
        filled_avg_price: None,
        limit_price: None,
        stop_price: Some(FixedDecimal::from_i64(30).unwrap()),
        extended_hours: false,
        status,
        raw_status: raw_status.to_string(),
        position_intent: None,
        submitted_at_utc: None,
        filled_at_utc: None,
        parent_order_id: None,
        legs,
    }
}

#[tokio::test]
async fn default_trait_get_order_searches_nested_legs_with_limit_500() {
    let grandchild = sample_order(
        "deep-oco-leg",
        "SQQQ",
        OrderStatus::Filled,
        "filled",
        10,
        vec![],
    );
    let child = sample_order(
        "nested-stop-leg",
        "SQQQ",
        OrderStatus::Canceled,
        "canceled",
        0,
        vec![grandchild],
    );
    let parent = sample_order(
        "bracket-parent-1",
        "SQQQ",
        OrderStatus::Filled,
        "filled",
        10,
        vec![child],
    );
    let tree = vec![parent];

    assert_eq!(
        find_order_recursive(&tree, "  nested-stop-leg  ").map(|o| o.id.as_str()),
        Some("nested-stop-leg")
    );
    assert_eq!(
        server_find_order_recursive(&tree, "deep-oco-leg").map(|o| o.id.as_str()),
        Some("deep-oco-leg")
    );
    assert!(find_order_recursive(&tree, "   ").is_none());
    assert!(find_order_recursive(&tree, "missing").is_none());

    let plugin = Arc::new(ListOnlyOrderBookPlugin {
        id: "list_only".to_string(),
        orders: tree,
        filters: Mutex::new(Vec::new()),
    });
    let (gw_url, _dir) = spawn_gateway("list_only", plugin.clone()).await;
    let http = reqwest::Client::new();

    let resp = http
        .get(format!("{gw_url}/v1/orders/nested-stop-leg"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["id"], "nested-stop-leg");
    assert_eq!(body["raw_status"], "canceled");

    let resp = http
        .get(format!("{gw_url}/v1/orders/deep-oco-leg"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let deep_body: Value = resp.json().await.unwrap();
    assert_eq!(deep_body["id"], "deep-oco-leg");
    assert_eq!(deep_body["raw_status"], "filled");

    let resp = http
        .get(format!("{gw_url}/v1/orders/not-in-tree"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let filters = plugin.filters.lock().await;
    assert_eq!(filters.len(), 3);
    for filter in filters.iter() {
        assert_eq!(filter.status.as_deref(), Some("all"));
        assert_eq!(filter.limit, Some(500));
        assert!(filter.symbols.is_empty());
    }
}
