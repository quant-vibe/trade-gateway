//! End-to-end HTTP Binary Protobuf & JSON integration tests for:
//! - US 23/5 & 24/5 Extended/Overnight Market Hours (`GET /v1/clock` & `POST /rpc` `GetClock`)
//! - `Asset.overnight_tradable` (Protobuf tag 13) across PaperSim, Alpaca, and Robinhood
//! - Session-aware Common Layer policy enforcement during Overnight, Pre-Market, Maintenance Break, and Closed

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use gateway_core::proto::{
    decode_proto, encode_proto, DecimalValue, PluginRpcRequest, PluginRpcRequestPayload,
    PluginRpcResponse, PluginRpcResponsePayload, ProtoAsset, ProtoAssetClass, ProtoGatewayRpcError,
    ProtoGetClockRequest, ProtoMarketClock, ProtoOrder, ProtoOrderSide, ProtoOrderType,
    ProtoPositionIntent, ProtoQuotesResponse, ProtoSubmitOrderRequest, ProtoTimeInForce,
    CONTENT_TYPE_PROTOBUF,
};
use gateway_core::{ExecutionEnvironment, FixedDecimal, LiveSafetyLocks, SecretString};
use gateway_plugin_sdk::{BrokerPlugin, PluginRegistry, PLUGIN_PROTOCOL_VERSION};
use gateway_server::{build_router, GatewayServerConfig, GatewayState};
use plugin_alpaca::{AlpacaCredentials, AlpacaPlugin, AlpacaPluginConfig};
use plugin_papersim::PaperSimPlugin;
use plugin_robinhood::{RobinhoodAuth, RobinhoodPlugin, RobinhoodPluginConfig};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn parse_utc(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .expect("valid RFC3339 timestamp")
        .with_timezone(&Utc)
}

#[tokio::test]
async fn get_clock_and_asset_overnight_tag13_binary_protobuf_and_json_e2e() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    // Sunday 21:41:50 ET == 2026-12-07T02:41:50Z
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-07T02:41:50Z")))
        .await;
    papersim.set_overnight_tradable("ILLIQ", false).await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new("clock-e2e-bearer-token-987654321"));
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let tok = "clock-e2e-bearer-token-987654321";

    // 1. Unauthenticated GET /v1/clock MUST be rejected with 401.
    assert_eq!(
        http.get(format!("{base}/v1/clock"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2. Authenticated Binary Protobuf GET /v1/clock with strict security headers.
    let clock_proto_resp = http
        .get(format!("{base}/v1/clock"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(clock_proto_resp.status(), 200);
    assert_eq!(
        clock_proto_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some(CONTENT_TYPE_PROTOBUF)
    );
    assert_eq!(
        clock_proto_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        clock_proto_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let clock_proto: ProtoMarketClock =
        decode_proto(&clock_proto_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(clock_proto.timestamp_utc, "2026-12-07T02:41:50Z");
    assert!(!clock_proto.is_open);
    assert_eq!(clock_proto.next_open_utc, "2026-12-07T14:30:00Z");
    assert_eq!(clock_proto.next_close_utc, "2026-12-07T21:00:00Z");
    assert_eq!(clock_proto.session_phase, "overnight");
    assert!(clock_proto.can_trade_equities);
    assert!(!clock_proto.can_trade_options);
    assert!(clock_proto.is_extended_hours);
    assert_eq!(clock_proto.schedule_mode, "23_5");

    // 3. Authenticated JSON GET /v1/clock matches field-for-field.
    let clock_json_resp = http
        .get(format!("{base}/v1/clock"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(clock_json_resp.status(), 200);
    assert_eq!(
        clock_json_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        clock_json_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let clock_json: Value = clock_json_resp.json().await.unwrap();
    assert_eq!(clock_json["session_phase"], "overnight");
    assert_eq!(clock_json["is_open"], false);
    assert_eq!(clock_json["can_trade_equities"], true);
    assert_eq!(clock_json["can_trade_options"], false);
    assert_eq!(clock_json["is_extended_hours"], true);
    assert_eq!(clock_json["schedule_mode"], "23_5");

    // 4. Binary Protobuf POST /rpc GetClock round-trip.
    let rpc_req = PluginRpcRequest {
        protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
        request_id: 505,
        plugin_id: "papersim".to_string(),
        payload: Some(PluginRpcRequestPayload::GetClock(ProtoGetClockRequest {})),
    };
    let rpc_resp_raw = http
        .post(format!("{base}/rpc"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&rpc_req))
        .send()
        .await
        .unwrap();
    assert_eq!(rpc_resp_raw.status(), 200);
    let rpc_resp: PluginRpcResponse = decode_proto(&rpc_resp_raw.bytes().await.unwrap()).unwrap();
    assert_eq!(rpc_resp.request_id, 505);
    match rpc_resp.payload {
        Some(PluginRpcResponsePayload::Clock(resp)) => {
            assert_eq!(resp.clock, Some(clock_proto));
        }
        other => panic!("expected Clock RPC payload, got {other:?}"),
    }

    // 5. Binary Protobuf GET /v1/assets/BRK.B tag-13 overnight_tradable round-trip!
    let brk_resp = http
        .get(format!("{base}/v1/assets/BRK.B"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(brk_resp.status(), 200);
    let brk_proto: ProtoAsset = decode_proto(&brk_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(brk_proto.symbol, "BRK-B");
    assert_eq!(brk_proto.broker_symbol, "BRK.B");
    assert!(brk_proto.overnight_tradable);

    // Standard equities default to overnight_tradable=true; overridden ticker & options are false.
    for sym in ["SPY", "NVDA", "MSFT", "AAPL", "SHY", "V", "XLP", "SOXL"] {
        let resp = http
            .get(format!("{base}/v1/assets/{sym}"))
            .header("Authorization", format!("Bearer {tok}"))
            .header("Accept", CONTENT_TYPE_PROTOBUF)
            .send()
            .await
            .unwrap();
        let asset: ProtoAsset = decode_proto(&resp.bytes().await.unwrap()).unwrap();
        assert!(asset.overnight_tradable, "{sym} should be overnight_tradable");
    }

    let illiq_resp = http
        .get(format!("{base}/v1/assets/ILLIQ"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    let illiq: ProtoAsset = decode_proto(&illiq_resp.bytes().await.unwrap()).unwrap();
    assert!(!illiq.overnight_tradable);

    let opt_resp = http
        .get(format!("{base}/v1/assets/NVDA261218C00140000"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    let opt: ProtoAsset = decode_proto(&opt_resp.bytes().await.unwrap()).unwrap();
    assert!(!opt.overnight_tradable);
}

#[tokio::test]
async fn overnight_and_maintenance_break_policy_enforcement_http_protobuf_e2e() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    // Sunday 21:41:50 ET == overnight
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-07T02:41:50Z")))
        .await;
    papersim.set_overnight_tradable("NONOVN", false).await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    // Explicit opt-out so this test exercises overnight extended-hours equity entry rules.
    cfg.risk_policy.require_bracket_on_entry = false;
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Overnight BRK.B LIMIT + DAY + whole shares + extended_hours=true -> 201 Created & filled!
    let ok_req = ProtoSubmitOrderRequest {
        symbol: "BRK.B".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(5).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(455).unwrap())),
        extended_hours: true,
        client_order_id: "ovn-brk-ok-1".to_string(),
        ..Default::default()
    };
    let ok_resp = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&ok_req))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 201);
    let filled_ord: ProtoOrder = decode_proto(&ok_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(filled_ord.symbol, "BRK-B");
    assert_eq!(filled_ord.broker_symbol, "BRK.B");
    assert!(filled_ord.extended_hours);
    assert_eq!(filled_ord.raw_status, "filled");

    // 2. Non-overnight equity -> 422 rejected with overnight_not_tradable!
    let non_ovn_req = ProtoSubmitOrderRequest {
        symbol: "NONOVN".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(2).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(50).unwrap())),
        extended_hours: true,
        client_order_id: "ovn-nonovn-reject".to_string(),
        ..Default::default()
    };
    let r_non_ovn = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&non_ovn_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_non_ovn.status(), 422);
    let err_non_ovn: ProtoGatewayRpcError = decode_proto(&r_non_ovn.bytes().await.unwrap()).unwrap();
    assert!(
        err_non_ovn.message.contains("overnight_not_tradable"),
        "unexpected error: {}",
        err_non_ovn.message
    );

    // 3. Option during overnight -> 422 rejected with options_regular_hours_only!
    let opt_req = ProtoSubmitOrderRequest {
        symbol: "NVDA261218C00140000".to_string(),
        asset_class: ProtoAssetClass::UsOption as i32,
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(1).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(5).unwrap())),
        extended_hours: false,
        client_order_id: "ovn-opt-reject".to_string(),
        ..Default::default()
    };
    let r_opt = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&opt_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_opt.status(), 422);
    let err_opt: ProtoGatewayRpcError = decode_proto(&r_opt.bytes().await.unwrap()).unwrap();
    assert!(
        err_opt.message.contains("options_regular_hours_only"),
        "unexpected error: {}",
        err_opt.message
    );

    // 4. Fractional qty during overnight -> 422 rejected!
    let frac_req = ProtoSubmitOrderRequest {
        symbol: "BRK.B".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(
            FixedDecimal::from_str_exact("1.5").unwrap(),
        )),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(455).unwrap())),
        extended_hours: true,
        client_order_id: "ovn-frac-reject".to_string(),
        ..Default::default()
    };
    let r_frac = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&frac_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_frac.status(), 422);

    // 5. Market order during overnight -> 422 rejected!
    let mkt_req = ProtoSubmitOrderRequest {
        symbol: "BRK.B".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Market as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(2).unwrap())),
        reference_price: Some(DecimalValue::from(FixedDecimal::from_i64(450).unwrap())),
        extended_hours: true,
        client_order_id: "ovn-mkt-reject".to_string(),
        ..Default::default()
    };
    let r_mkt = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&mkt_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mkt.status(), 422);

    // 6. Switch clock to Daily Maintenance Break (Mon 20:30 ET == 2026-12-08T01:30:00Z)
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-08T01:30:00Z")))
        .await;

    let mb_open_req = ProtoSubmitOrderRequest {
        symbol: "BRK.B".to_string(),
        side: ProtoOrderSide::Buy as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(1).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(455).unwrap())),
        extended_hours: true,
        client_order_id: "mb-open-reject".to_string(),
        ..Default::default()
    };
    let r_mb = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&mb_open_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mb.status(), 422);
    let err_mb: ProtoGatewayRpcError = decode_proto(&r_mb.bytes().await.unwrap()).unwrap();
    assert!(
        err_mb.message.contains("market_closed"),
        "unexpected error: {}",
        err_mb.message
    );

    // Strictly risk-reducing close of held 5 BRK-B shares during maintenance break -> 201 Created!
    let mb_close_req = ProtoSubmitOrderRequest {
        symbol: "BRK-B".to_string(),
        side: ProtoOrderSide::Sell as i32,
        order_type: ProtoOrderType::Limit as i32,
        time_in_force: ProtoTimeInForce::Day as i32,
        qty: Some(DecimalValue::from(FixedDecimal::from_i64(2).unwrap())),
        limit_price: Some(DecimalValue::from(FixedDecimal::from_i64(445).unwrap())),
        extended_hours: false,
        position_intent: ProtoPositionIntent::SellToClose as i32,
        client_order_id: "mb-close-ok".to_string(),
        ..Default::default()
    };
    let r_mb_close = http
        .post(format!("{base}/v1/orders"))
        .header("Content-Type", CONTENT_TYPE_PROTOBUF)
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .body(encode_proto(&mb_close_req))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mb_close.status(), 201);
}

#[derive(Default)]
struct AlpacaOvernightMock {
    submitted_orders: Vec<Value>,
}

async fn spawn_alpaca_overnight_mock() -> (String, Arc<Mutex<AlpacaOvernightMock>>) {
    let st = Arc::new(Mutex::new(AlpacaOvernightMock::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/clock",
            get(|| async {
                Json(json!({
                    "timestamp": "2026-12-06T21:41:50-05:00",
                    "is_open": false,
                    "next_open": "2026-12-07T09:30:00-05:00",
                    "next_close": "2026-12-07T16:00:00-05:00"
                }))
            }),
        )
        .route(
            "/v2/account",
            get(|| async {
                Json(json!({
                    "id": "paper-acct",
                    "account_number": "PA77889900",
                    "status": "ACTIVE",
                    "currency": "USD",
                    "cash": "50000.00",
                    "buying_power": "100000.00",
                    "non_marginable_buying_power": "50000.00",
                    "equity": "100000.00",
                    "last_equity": "100000.00",
                    "options_trading_level": 2,
                    "shorting_enabled": true,
                    "trading_blocked": false,
                    "account_blocked": false,
                    "trade_suspended_by_user": false
                }))
            }),
        )
        .route("/v2/positions", get(|| async { Json(json!([])) }))
        .route(
            "/v2/orders:by_client_order_id",
            get(|| async { (StatusCode::NOT_FOUND, Json(json!({"message": "not found"}))) }),
        )
        .route(
            "/v2/assets/{sym}",
            get(|Path(sym): Path<String>| async move {
                match sym.as_str() {
                    "BRK.B" => Json(json!({
                        "symbol": "BRK.B",
                        "class": "us_equity",
                        "name": "Berkshire Hathaway B",
                        "exchange": "NYSE",
                        "status": "active",
                        "tradable": true,
                        "marginable": true,
                        "shortable": true,
                        "easy_to_borrow": true,
                        "fractionable": true,
                        "overnight_tradable": true
                    })),
                    "SPY" => Json(json!({
                        "symbol": "SPY",
                        "class": "us_equity",
                        "name": "SPDR S&P 500",
                        "exchange": "ARCA",
                        "status": "active",
                        "tradable": true,
                        "marginable": true,
                        "shortable": true,
                        "easy_to_borrow": true,
                        "fractionable": true,
                        "attributes": ["overnight_tradable"]
                    })),
                    other => Json(json!({
                        "symbol": other,
                        "class": "us_equity",
                        "name": other,
                        "exchange": "NASDAQ",
                        "status": "active",
                        "tradable": true,
                        "marginable": true,
                        "shortable": false,
                        "easy_to_borrow": false,
                        "fractionable": false,
                        "overnight_tradable": false
                    })),
                }
            }),
        )
        .route(
            "/v2/account/activities/FILL",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/v2/orders",
            get(|| async { Json(json!([])) }).post(
                |State(mock): State<Arc<Mutex<AlpacaOvernightMock>>>, Json(body): Json<Value>| async move {
                    mock.lock().await.submitted_orders.push(body.clone());
                    let ambiguous = matches!(body["client_order_id"].as_str(), Some("delayed-ack" | "approval-ack"));
                    Json(json!({
                        "id": "alpaca-ovn-1",
                        "client_order_id": body["client_order_id"],
                        "symbol": body["symbol"],
                        "asset_class": "us_equity",
                        "side": body["side"],
                        "type": body["type"],
                        "time_in_force": body["time_in_force"],
                        "qty": body["qty"],
                        "filled_qty": if ambiguous { None } else { Some("0") },
                        "limit_price": body["limit_price"],
                        "extended_hours": body["extended_hours"],
                        "status": if ambiguous { "canceled" } else { "accepted" }
                    }))
                },
            ),
        )
        .with_state(st.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

#[tokio::test]
async fn alpaca_clock_merge_and_overnight_asset_gate_e2e() {
    let (alpaca_url, alpaca_mock) = spawn_alpaca_overnight_mock().await;
    let dir = tempdir().unwrap();

    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKOVERNIGHTTEST123456",
        "paper_secret_overnight_test",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&alpaca_url);
    let alpaca = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    // Explicit opt-out so this test exercises Alpaca overnight extended-hours equity entries.
    cfg.risk_policy.require_bracket_on_entry = false;
    let state = GatewayState::new(cfg.clone(), registry).unwrap();

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let serving = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. GET /v1/clock queries Alpaca /v2/clock and merges with deterministic 23/5!
    let clock_resp = http
        .get(format!("{base}/v1/clock"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(clock_resp.status(), 200);
    let clock: ProtoMarketClock = decode_proto(&clock_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(clock.timestamp_utc, "2026-12-07T02:41:50Z");
    assert_eq!(clock.session_phase, "overnight");
    assert!(!clock.is_open);
    assert!(clock.can_trade_equities);
    assert!(!clock.can_trade_options);
    assert!(clock.is_extended_hours);

    // 2. BRK.B (explicit overnight_tradable) & SPY (attributes) both map to overnight_tradable=true.
    for sym in ["BRK.B", "SPY"] {
        let r = http
            .get(format!("{base}/v1/assets/{sym}"))
            .header("Accept", CONTENT_TYPE_PROTOBUF)
            .send()
            .await
            .unwrap();
        let a: ProtoAsset = decode_proto(&r.bytes().await.unwrap()).unwrap();
        assert!(a.overnight_tradable, "{sym} should be overnight_tradable");
    }

    // 3. NONOVN is rejected at Layer 1 BEFORE reaching Alpaca /v2/orders!
    let r_bad = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NONOVN",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "100.00",
            "extended_hours": true,
            "client_order_id": "alp-nonovn-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 422);
    assert!(alpaca_mock.lock().await.submitted_orders.is_empty());

    // 4. BRK-B LIMIT+DAY+extended_hours=true passes Layer 1 and reaches Alpaca as BRK.B!
    let r_ok = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "3",
            "limit_price": "455.00",
            "extended_hours": true,
            "client_order_id": "alp-brk-ovn-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 201);
    let submitted = alpaca_mock.lock().await.submitted_orders.clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0]["symbol"], "BRK.B");
    assert_eq!(submitted[0]["extended_hours"], true);

    let request = json!({
        "symbol":"SPY", "side":"buy", "order_type":"limit", "time_in_force":"day",
        "qty":"1", "limit_price":"455.00", "extended_hours":true, "client_order_id":"delayed-ack"
    });
    let result = http.post(format!("{base}/v1/orders")).json(&request).send().await.unwrap();
    assert_eq!(result.status(), 502);
    let lookup = http.get(format!("{base}/v1/orders/by-client-id/delayed-ack")).send().await.unwrap();
    assert_eq!(lookup.status(), 503);
    let mut ticket = request.clone();
    ticket["client_order_id"] = "approval-ack".into();
    ticket["take_profit"] = json!({"limit_price":"475"});
    let pending = state.enqueue_pending_approval("alpaca", "SPY".into(), None,
        "operator review".into(), serde_json::from_value(ticket).unwrap()).unwrap();
    let approval = format!("{base}/v1/approvals/{}", pending.approval_id);
    assert_eq!(http.post(format!("{approval}/approve")).send().await.unwrap().status(), 502);
    assert_eq!(http.post(format!("{approval}/reject")).send().await.unwrap().status(), 503);
    let mut plan = state.exit_plans.lock().await.list_all().into_iter()
        .find(|p| p.entry_client_order_id == "approval-ack").unwrap();
    plan.created_at_utc = "2020-01-01T12:00:00Z".into();
    let id = plan.plan_id.clone();
    state.exit_plans.lock().await.upsert(plan).unwrap();
    let plugin = state.registry.resolve(Some("alpaca")).unwrap();
    gateway_server::exit_arming::arm_or_upsize_exit_for_plan(&state, &plugin, &id, None).await;
    assert!(!state.exit_plans.lock().await.get(&id).unwrap().status.is_terminal());
    serving.abort();
    let _ = serving.await;
    drop(state);
    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();
    let restarted = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let after = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, build_router(restarted)).await.unwrap();
    });
    let lookup = http.get(format!("{after}/v1/orders/by-client-id/delayed-ack")).send().await.unwrap();
    assert_eq!(lookup.status(), 503);
    let mut acknowledged = request.clone();
    acknowledged["client_order_id"] = "alp-brk-ovn-1".into();
    acknowledged["symbol"] = "BRK-B".into();
    acknowledged["qty"] = "3".into();
    assert_eq!(http.post(format!("{after}/v1/orders")).json(&acknowledged).send().await.unwrap().status(), 503);
    assert_eq!(alpaca_mock.lock().await.submitted_orders.iter()
        .filter(|order| order["client_order_id"] == "alp-brk-ovn-1").count(), 1);
    let resend = || http.post(format!("{after}/v1/orders")).json(&request).send();
    let (first, second) = tokio::join!(resend(), resend());
    assert_eq!(first.unwrap().status(), 503);
    assert_eq!(second.unwrap().status(), 503);
    assert_eq!(alpaca_mock.lock().await.submitted_orders.iter()
        .filter(|order| order["client_order_id"] == "delayed-ack").count(), 1);
    server.abort();
}

#[tokio::test]
async fn robinhood_maps_24h_overnight_tradable_and_deterministic_23_5_clock() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let base_for_route = base_url.clone();

    let app = Router::new().route(
        "/instruments/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let base = base_for_route.clone();
            async move {
                let sym = params.get("symbol").cloned().unwrap_or_default();
                let all_day = if sym == "BRK.B" {
                    "tradable"
                } else {
                    "untradable"
                };
                Json(json!({
                    "results": [{
                        "url": format!("{base}/instruments/{sym}/"),
                        "symbol": sym,
                        "name": format!("{sym} Equity"),
                        "state": "active",
                        "tradeable": true,
                        "fractional_tradability": "tradable",
                        "all_day_tradability": all_day,
                        "market": "XNYS"
                    }]
                }))
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = RobinhoodPluginConfig::new(
        ExecutionEnvironment::Paper,
        RobinhoodAuth::oauth("rh-test-oauth-token-123456").unwrap(),
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&base_url);
    let rh = RobinhoodPlugin::new(cfg).unwrap();

    let brk = rh.get_asset("BRK-B").await.unwrap();
    assert_eq!(brk.symbol, "BRK-B");
    assert_eq!(brk.broker_symbol, "BRK.B");
    assert!(brk.overnight_tradable);

    let illiq = rh.get_asset("ILLIQ").await.unwrap();
    assert!(!illiq.overnight_tradable);

    let clock = rh.get_clock().await.unwrap();
    assert_eq!(clock.schedule_mode, "23_5");
    assert!(!clock.timestamp_utc.is_empty());
    assert!(!clock.next_open_utc.is_empty());
    assert!(!clock.next_close_utc.is_empty());
}

#[tokio::test]
async fn order_replace_enforces_overnight_and_maintenance_break_policy_e2e() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    // Start in Regular Trading Hours (Mon 11:00 ET == 2026-12-07T16:00:00Z)
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-07T16:00:00Z")))
        .await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    // Explicit opt-out so this test exercises regular vs overnight simple order replace rules.
    cfg.risk_policy.require_bracket_on_entry = false;
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. Place a passive regular-hours order (extended_hours=false, Limit below mark $450 -> rests)
    let r_reg: Value = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "4",
            "limit_price": "430.00",
            "extended_hours": false,
            "client_order_id": "reg-rest-1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reg_order_id = r_reg["id"].as_str().unwrap().to_string();

    // 2. Transition clock to Sunday Overnight (21:41 ET == 2026-12-07T02:41:50Z)
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-07T02:41:50Z")))
        .await;

    // Attempting to PATCH the regular-hours (extended_hours=false) order during overnight -> 422!
    let patch_reg_in_ovn = http
        .patch(format!("{base}/v1/orders/{reg_order_id}"))
        .json(&json!({ "limit_price": "432.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_reg_in_ovn.status(), 422);
    let patch_reg_body: Value = patch_reg_in_ovn.json().await.unwrap();
    assert!(
        patch_reg_body["detail"]
            .as_str()
            .unwrap_or("")
            .contains("extended_hours_required"),
        "unexpected detail: {patch_reg_body}"
    );

    // 3. Place a passive overnight order (extended_hours=true, Limit $440 < mark $450 -> rests)
    let r_ovn: Value = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "4",
            "limit_price": "440.00",
            "extended_hours": true,
            "client_order_id": "ovn-rest-1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ovn_order_id = r_ovn["id"].as_str().unwrap().to_string();

    // Replacing overnight order to GTC -> 422 extended_hours_day_only!
    let patch_gtc = http
        .patch(format!("{base}/v1/orders/{ovn_order_id}"))
        .json(&json!({ "time_in_force": "gtc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_gtc.status(), 422);
    let patch_gtc_body: Value = patch_gtc.json().await.unwrap();
    assert!(patch_gtc_body["detail"]
        .as_str()
        .unwrap_or("")
        .contains("extended_hours_day_only"));

    // Replacing overnight order to fractional qty -> 422 extended_hours_whole_shares!
    let patch_frac = http
        .patch(format!("{base}/v1/orders/{ovn_order_id}"))
        .json(&json!({ "qty": "2.5" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_frac.status(), 422);
    let patch_frac_body: Value = patch_frac.json().await.unwrap();
    assert!(patch_frac_body["detail"]
        .as_str()
        .unwrap_or("")
        .contains("extended_hours_whole_shares"));

    // Valid overnight limit price tweak -> 200 OK!
    let patch_ok = http
        .patch(format!("{base}/v1/orders/{ovn_order_id}"))
        .json(&json!({ "limit_price": "442.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_ok.status(), 200);
    let replaced: Value = patch_ok.json().await.unwrap();
    let replaced_id = replaced["id"].as_str().unwrap().to_string();
    assert_eq!(replaced["limit_price"], "442");

    // 4. Switch to Maintenance Break (Mon 20:30 ET == 2026-12-08T01:30:00Z):
    //    replacing an opening order MUST be rejected with market_closed!
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-08T01:30:00Z")))
        .await;
    let patch_mb = http
        .patch(format!("{base}/v1/orders/{replaced_id}"))
        .json(&json!({ "limit_price": "443.00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_mb.status(), 422);
    let patch_mb_body: Value = patch_mb.json().await.unwrap();
    assert!(patch_mb_body["detail"]
        .as_str()
        .unwrap_or("")
        .contains("market_closed"));
}

#[tokio::test]
async fn alpaca_clock_and_overnight_asset_lookup_failures_fail_closed_e2e() {
    let fail_clock_503 = Arc::new(Mutex::new(true));
    let submitted_count = Arc::new(Mutex::new(0usize));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let app = Router::new()
        .route(
            "/v2/clock",
            get({
                let fail = fail_clock_503.clone();
                move || {
                    let fail = fail.clone();
                    async move {
                        if *fail.lock().await {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"message": "upstream clock unavailable"})),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "timestamp": "2026-12-06T21:41:50-05:00",
                                    "is_open": false,
                                    "next_open": "2026-12-07T09:30:00-05:00",
                                    "next_close": "2026-12-07T16:00:00-05:00"
                                })),
                            )
                        }
                    }
                }
            }),
        )
        .route(
            "/v2/account",
            get(|| async {
                Json(json!({
                    "id": "paper-acct-fc",
                    "account_number": "PA99887766",
                    "status": "ACTIVE",
                    "currency": "USD",
                    "cash": "50000.00",
                    "buying_power": "100000.00",
                    "equity": "100000.00",
                    "shorting_enabled": true,
                    "trading_blocked": false,
                    "account_blocked": false,
                    "trade_suspended_by_user": false
                }))
            }),
        )
        .route("/v2/positions", get(|| async { Json(json!([])) }))
        .route(
            "/v2/orders:by_client_order_id",
            get(|| async { (StatusCode::NOT_FOUND, Json(json!({"message": "not found"}))) }),
        )
        .route(
            "/v2/assets/{sym}",
            get(|Path(sym): Path<String>| async move {
                if sym == "FLAKY" {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"message": "asset endpoint 503"})),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        Json(json!({"message": format!("asset {sym} not found")})),
                    )
                }
            }),
        )
        .route(
            "/v2/account/activities/FILL",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/v2/orders",
            get(|| async { Json(json!([])) }).post({
                let cnt = submitted_count.clone();
                move || {
                    let cnt = cnt.clone();
                    async move {
                        *cnt.lock().await += 1;
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"message": "should never reach broker"})),
                        )
                    }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dir = tempdir().unwrap();
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PKFAILCLOSEDTEST1234",
        "secret_fail_closed",
    )
    .unwrap();
    let alpaca = Arc::new(
        AlpacaPlugin::new(
            AlpacaPluginConfig::new(
                ExecutionEnvironment::Paper,
                creds,
                LiveSafetyLocks::default(),
            )
            .with_loopback_url(format!("http://{addr}")),
        )
        .unwrap(),
    );

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();
    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    let state = GatewayState::new(cfg, registry).unwrap();

    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", gw_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(gw_listener, build_router(state)).await.unwrap();
    });

    let http = reqwest::Client::new();

    // 1. When Alpaca /v2/clock returns 503, gateway MUST fail closed with 503 (NOT fall back to wall clock!)
    let r_clock_503 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK-B",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "450.00",
            "extended_hours": true,
            "client_order_id": "fc-clock-503"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_clock_503.status(), 503);

    // 2. Restore /v2/clock to overnight: missing asset (404) MUST fail closed with 422 overnight_not_tradable!
    *fail_clock_503.lock().await = false;
    let r_asset_404 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "MISSING",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "50.00",
            "extended_hours": true,
            "client_order_id": "fc-asset-404"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_asset_404.status(), 422);
    let body_404: Value = r_asset_404.json().await.unwrap();
    assert!(
        body_404["detail"]
            .as_str()
            .unwrap_or("")
            .contains("overnight_not_tradable"),
        "unexpected body: {body_404}"
    );

    // 3. Asset lookup 503 during overnight -> 503 unavailable (fail closed)!
    let r_asset_503 = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "FLAKY",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "1",
            "limit_price": "50.00",
            "extended_hours": true,
            "client_order_id": "fc-asset-503"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_asset_503.status(), 503);

    assert_eq!(*submitted_count.lock().await, 0);
}

#[test]
fn quantvibe_agent_wire_compatibility_proto_tags_round_trip() {
    // Mirrors quantvibe-agent's 4-field MarketClockProto (tags 1..=4) to guarantee forward/backward wire parity.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    struct AgentLegacyMarketClockProto {
        #[prost(string, tag = "1")]
        timestamp_utc: String,
        #[prost(bool, tag = "2")]
        is_open: bool,
        #[prost(string, tag = "3")]
        next_open_utc: String,
        #[prost(string, tag = "4")]
        next_close_utc: String,
    }

    // Mirrors quantvibe-agent's Asset (tags 1..=12) before tag 13 adoption.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    struct AgentLegacyAssetProto {
        #[prost(string, tag = "1")]
        symbol: String,
        #[prost(string, tag = "2")]
        broker_symbol: String,
        #[prost(bool, tag = "8")]
        tradable: bool,
        #[prost(bool, tag = "12")]
        fractionable: bool,
    }

    let gw_clock = ProtoMarketClock {
        timestamp_utc: "2026-12-07T02:41:50Z".to_string(),
        is_open: false,
        next_open_utc: "2026-12-07T14:30:00Z".to_string(),
        next_close_utc: "2026-12-07T21:00:00Z".to_string(),
        session_phase: "overnight".to_string(),
        can_trade_equities: true,
        can_trade_options: false,
        is_extended_hours: true,
        schedule_mode: "23_5".to_string(),
    };
    let clock_bytes = encode_proto(&gw_clock);
    let legacy_decoded: AgentLegacyMarketClockProto = decode_proto(&clock_bytes).unwrap();
    assert_eq!(legacy_decoded.timestamp_utc, "2026-12-07T02:41:50Z");
    assert!(!legacy_decoded.is_open);
    assert_eq!(legacy_decoded.next_open_utc, "2026-12-07T14:30:00Z");
    assert_eq!(legacy_decoded.next_close_utc, "2026-12-07T21:00:00Z");

    let gw_asset = ProtoAsset {
        symbol: "BRK-B".to_string(),
        broker_symbol: "BRK.B".to_string(),
        asset_class: ProtoAssetClass::UsEquity as i32,
        tradable: true,
        fractionable: true,
        overnight_tradable: true,
        ..Default::default()
    };
    let asset_bytes = encode_proto(&gw_asset);
    let legacy_asset: AgentLegacyAssetProto = decode_proto(&asset_bytes).unwrap();
    assert_eq!(legacy_asset.symbol, "BRK-B");
    assert_eq!(legacy_asset.broker_symbol, "BRK.B");
    assert!(legacy_asset.tradable);
    assert!(legacy_asset.fractionable);

    // Decoding an older 12-field Asset without tag 13 cleanly defaults overnight_tradable=false.
    let old_bytes = encode_proto(&legacy_asset);
    let gw_from_old: ProtoAsset = decode_proto(&old_bytes).unwrap();
    assert_eq!(gw_from_old.symbol, "BRK-B");
    assert!(!gw_from_old.overnight_tradable);
}

#[tokio::test]
async fn get_latest_quotes_alpaca_binary_protobuf_and_json_e2e() {
    let fresh = Utc::now() - chrono::Duration::seconds(10);
    let stamp = fresh.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let mock_alpaca = Router::new().route(
        "/v2/stocks/quotes/latest",
        get(
            move |Query(params): Query<HashMap<String, String>>| async move {
                let syms = params.get("symbols").cloned().unwrap_or_default();
                assert!(
                    syms.contains("BRK.B"),
                    "expected BRK.B wire symbol, got {syms}"
                );
                assert!(
                    syms.contains("NVDA"),
                    "expected NVDA wire symbol, got {syms}"
                );
                Json(json!({
                    "quotes": {
                        "BRK.B": {
                            "bp": 510.20,
                            "ap": 510.40,
                            "t": fresh
                        },
                        "NVDA": {
                            "bp": 141.50,
                            "ap": 141.60,
                            "t": "2026-12-07T09:10:05Z"
                        }
                    }
                }))
            },
        ),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_base = format!("http://{}", mock_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_alpaca).await.unwrap();
    });

    let dir = tempdir().unwrap();
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PK1234567890ABCDEFGH",
        "mock-alpaca-secret-0123456789",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&mock_base);
    let alpaca = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new("quotes-e2e-bearer-token-987654321"));
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let tok = "quotes-e2e-bearer-token-987654321";

    // 1. Unauthenticated MUST be 401.
    assert_eq!(
        http.get(format!("{base}/v1/quotes/latest?symbols=BRK-B,NVDA"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2. Binary Protobuf response matches quant-agent QuoteProto tags 1..5.
    let pb_resp = http
        .get(format!("{base}/v1/quotes/latest?symbols=BRK-B,NVDA"))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Accept", CONTENT_TYPE_PROTOBUF)
        .send()
        .await
        .unwrap();
    assert_eq!(pb_resp.status(), 200);
    let decoded: ProtoQuotesResponse = decode_proto(&pb_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(decoded.quotes.len(), 2);
    let brk = decoded
        .quotes
        .iter()
        .find(|q| q.symbol == "BRK-B")
        .expect("canonical BRK-B quote");
    assert_eq!(brk.timestamp_utc, stamp);
    assert_eq!(
        FixedDecimal::try_from(brk.bid_price.unwrap())
            .unwrap()
            .to_string(),
        "510.2"
    );
    assert_eq!(
        FixedDecimal::try_from(brk.last_price.unwrap())
            .unwrap()
            .to_string(),
        "510.3"
    );

    // 3. JSON response returns canonical symbols keyed under `quotes`.
    let json_resp = http
        .get(format!("{base}/v1/quotes/latest?symbols=BRK-B,NVDA"))
        .header("Authorization", format!("Bearer {tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(json_resp.status(), 200);
    let payload: Value = json_resp.json().await.unwrap();
    assert_eq!(payload["quotes"]["BRK-B"]["timestamp_utc"], stamp);
    assert!(payload["quotes"]["NVDA"]["bid_price"].is_null());
    assert!(payload["quotes"]["NVDA"]["ask_price"].is_null());
    assert_eq!(payload["quotes"]["NVDA"]["last_price"], "141.55");
    assert_eq!(
        payload["quotes"]["NVDA"]["timestamp_utc"],
        "2026-12-07T09:10:05Z"
    );
}

#[tokio::test]
async fn get_latest_quotes_prefers_alpaca_snapshot_trade_price_and_guards_stale_book_e2e() {
    let observed = Utc::now() - chrono::Duration::seconds(10);
    let at = move |offset| {
        (observed + chrono::Duration::seconds(offset))
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    };
    let alpaca_upstream = Router::new()
        .route(
            "/v2/stocks/snapshots",
            get(
                move |Query(params): Query<HashMap<String, String>>| async move {
                    let syms = params.get("symbols").cloned().unwrap_or_default();
                    if syms == "BIPC,BRK.B" {
                        return Json(json!({"BRK.B": {
                            "latestTrade":{"t":at(-280),"p":510.20,"s":100},
                            "latestQuote":{"t":at(-305),"bp":510.40,"ap":510.20}
                        }, "BIPC": {
                            "latestTrade":{"t":at(-280),"p":49.10,"s":50},
                            "latestQuote":{"t":at(-305),"bp":55.00,"ap":41.00}
                        }}));
                    }
                    if syms == "BRK.B,BIPC" {
                        return Json(json!({"BRK.B": {
                            "latestTrade":{"t":at(-301),"p":510.20,"s":100},
                            "latestQuote":{"t":at(600),"bp":510.40,"ap":510.20}
                        }, "BIPC": {
                            "latestTrade":{"t":at(-1160),"p":49.10,"s":50},
                            "latestQuote":{"t":at(-1160),"bp":55.00,"ap":41.00}
                        }}));
                    }
                    if syms == "BRK.B" {
                        return Json(json!({"BRK.B": {
                            "latestTrade":{"t":at(2),"p":510.20,"s":100},
                            "latestQuote":{"t":at(2),"bp":510.40,"ap":510.20}
                        }}));
                    }
                    if syms == "SPY" {
                        return Json(json!({"SPY": {
                            "latestTrade":{"t":at(0),"p":305.28,"s":100},
                            "latestQuote":{"t":at(5),"bp":288.01,"ap":308.95}
                        }}));
                    }
                    if syms == "BIPC" {
                        return Json(json!({"BIPC": {
                            "latestTrade":{"t":"2026-12-17T16:40:00Z","p":49.10,"s":50},
                            "latestQuote":{"t":"2026-12-17T14:40:00Z","bp":41.00,"ap":41.01}
                        }}));
                    }
                    if syms == "JBL,BIPC" || syms == "BIPC,JBL" {
                        return Json(json!({"JBL": {
                            "latestTrade":{"t":at(5),"p":305.28,"s":100},
                            "latestQuote":{"t":at(6),"bp":0,"ap":308.95}
                        }, "BIPC": {
                            "latestTrade":{"t":"2026-12-17T16:40:00Z","p":49.10,"s":50},
                            "latestQuote":{"t":"2026-12-17T16:40:01Z","bp":41.00,"ap":0}
                        }}));
                    }
                    if syms == "JBL" {
                        return Json(json!({"JBL": {
                            "latestTrade":{"t":"2026-11-20T20:55:00Z","p":305.28,"s":100},
                            "latestQuote":{"t":at(0),"bp":288.01,"ap":308.95}
                        }}));
                    }
                    assert!(
                        syms.contains("JBL"),
                        "expected JBL in snapshots query, got {syms}"
                    );
                    assert!(
                        syms.contains("BIPC"),
                        "expected BIPC in snapshots query, got {syms}"
                    );
                    Json(json!({
                        "JBL": {
                            "latestTrade": {
                                "t": at(5),
                                "p": 305.28,
                                "s": 100
                            },
                            "latestQuote": {
                                "t": at(0),
                                "bp": 288.01,
                                "ap": 308.95
                            }
                        },
                        "BIPC": {
                            "latestTrade": {
                                "t": "2026-12-17T16:40:00Z",
                                "p": 49.10,
                                "s": 50
                            },
                            "latestQuote": {
                                "t": "2026-11-20T20:55:00Z",
                                "bp": 41.00,
                                "ap": 55.00
                            }
                        }
                    }))
                },
            ),
        )
        .route(
            "/v2/stocks/quotes/latest",
            get(
                move |Query(params): Query<HashMap<String, String>>| async move {
                    let syms = params.get("symbols").cloned().unwrap_or_default();
                    if syms == "BIPC" {
                        return Json(json!({"quotes": {}}));
                    }
                    assert!(
                        matches!(syms.as_str(), "BIPC,BRK.B" | "BRK.B,BIPC"),
                        "refresh only stale or missing symbols, got {syms}"
                    );
                    Json(json!({
                        "quotes": {
                            "BRK.B": {
                                "bp": 510.20,
                                "ap": 510.40,
                                "t": at(2)
                            }
                        }
                    }))
                },
            ),
        );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_base = format!("http://{}", upstream_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(upstream_listener, alpaca_upstream)
            .await
            .unwrap();
    });

    let dir = tempdir().unwrap();
    let creds = AlpacaCredentials::new(
        ExecutionEnvironment::Paper,
        "PK1234567890ABCDEFGH",
        "paper-alpaca-secret-0123456789",
    )
    .unwrap();
    let alpaca_cfg = AlpacaPluginConfig::new(
        ExecutionEnvironment::Paper,
        creds,
        LiveSafetyLocks::default(),
    )
    .with_loopback_url(&upstream_base);
    let alpaca = Arc::new(AlpacaPlugin::new(alpaca_cfg).unwrap());

    let registry = PluginRegistry::new("alpaca");
    registry.register(alpaca).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.auth_token = Some(SecretString::new("snapshot-quotes-token-987654321"));
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{base}/v1/quotes/latest?symbols=JBL,BIPC,BRK-B"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let payload: Value = resp.json().await.unwrap();

    // JBL: real latestTrade (305.28) wins over thin-IEX midpoint (298.48), keeping live bid/ask.
    assert_eq!(payload["quotes"]["JBL"]["last_price"], "305.28");
    assert_eq!(payload["quotes"]["JBL"]["bid_price"], "288.01");
    assert_eq!(payload["quotes"]["JBL"]["ask_price"], "308.95");
    assert_eq!(payload["quotes"]["JBL"]["timestamp_utc"], at(0));

    // BIPC: 27-day-old bid/ask is omitted instead of being stamped with today's trade timestamp.
    assert_eq!(payload["quotes"]["BIPC"]["last_price"], "49.1");
    assert!(payload["quotes"]["BIPC"]["bid_price"].is_null());
    assert!(payload["quotes"]["BIPC"]["ask_price"].is_null());
    assert_eq!(
        payload["quotes"]["BIPC"]["timestamp_utc"],
        "2026-12-17T16:40:00Z"
    );

    // BRK-B: absent from snapshots response, cleanly falls back to /v2/stocks/quotes/latest.
    assert_eq!(payload["quotes"]["BRK-B"]["last_price"], "510.3");
    assert_eq!(payload["quotes"]["BRK-B"]["bid_price"], "510.2");
    assert_eq!(payload["quotes"]["BRK-B"]["ask_price"], "510.4");
    let quote = http
        .get(format!("{base}/v1/quotes/latest?symbols=JBL"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(quote["quotes"]["JBL"]["last_price"], "298.48");
    assert_eq!(quote["quotes"]["JBL"]["timestamp_utc"], at(0));
    let refreshed = http
        .get(format!("{base}/v1/quotes/latest?symbols=BRK-B,BIPC"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(refreshed["quotes"]["BRK-B"]["timestamp_utc"], at(2));
    assert_eq!(refreshed["quotes"]["BRK-B"]["last_price"], "510.3");
    assert_eq!(refreshed["quotes"]["BRK-B"]["bid_price"], "510.2");
    assert_eq!(refreshed["quotes"]["BRK-B"]["ask_price"], "510.4");
    // A 900s book can be 1170s old after two slow reads with retries.
    assert_eq!(refreshed["quotes"]["BIPC"]["timestamp_utc"], at(-1160));
    assert_eq!(refreshed["quotes"]["BIPC"]["bid_price"], "55");
    assert_eq!(refreshed["quotes"]["BIPC"]["ask_price"], "41");
    let skewed = http
        .get(format!("{base}/v1/quotes/latest?symbols=BIPC,BRK-B"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(skewed["quotes"]["BRK-B"]["timestamp_utc"], at(2));
    // Retain the veto on a crossed book when no replacement is available.
    assert_eq!(skewed["quotes"]["BIPC"]["timestamp_utc"], at(-305));
    assert_eq!(skewed["quotes"]["BIPC"]["bid_price"], "55");
    assert_eq!(skewed["quotes"]["BIPC"]["ask_price"], "41");
    let crossed = http
        .get(format!("{base}/v1/quotes/latest?symbols=BRK-B"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(crossed["quotes"]["BRK-B"]["bid_price"], "510.4");
    assert_eq!(crossed["quotes"]["BRK-B"]["ask_price"], "510.2");
    assert_eq!(crossed["quotes"]["BRK-B"]["last_price"], "510.2");
    let near = http
        .get(format!("{base}/v1/quotes/latest?symbols=SPY"))
        .header("Authorization", "Bearer snapshot-quotes-token-987654321")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(near["quotes"]["SPY"]["last_price"], "305.28");
    assert_eq!(near["quotes"]["SPY"]["timestamp_utc"], at(0));
    for symbols in ["BIPC", "JBL,BIPC"] {
        let payload = http
            .get(format!("{base}/v1/quotes/latest?symbols={symbols}"))
            .header("Authorization", "Bearer snapshot-quotes-token-987654321")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        let b = &payload["quotes"]["BIPC"];
        assert_eq!(b["last_price"], "49.1");
        assert_eq!(b["timestamp_utc"], "2026-12-17T16:40:00Z");
        assert!(b["bid_price"].is_null() && b["ask_price"].is_null());
        if symbols.contains("JBL") {
            let j = &payload["quotes"]["JBL"];
            assert_eq!(j["last_price"], "305.28");
            assert_eq!(j["timestamp_utc"], at(5));
            assert!(j["bid_price"].is_null() && j["ask_price"].is_null());
        }
    }
}

#[tokio::test]
async fn after_hours_allows_rth_queued_oco_protective_exit_e2e() {
    let dir = tempdir().unwrap();
    let papersim = Arc::new(PaperSimPlugin::new(FixedDecimal::from_i64(100_000).unwrap()));
    // 1. Open an equity position during RTH (Mon 11:00 ET == 2026-12-07T16:00:00Z)
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-07T16:00:00Z")))
        .await;

    let registry = PluginRegistry::new("papersim");
    registry.register(papersim.clone()).unwrap();

    let mut cfg = GatewayServerConfig::test_paper(dir.path().to_path_buf());
    cfg.enforce_market_hours = true;
    cfg.risk_policy.require_bracket_on_entry = false;
    let state = GatewayState::new(cfg, registry).unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http = reqwest::Client::new();

    // Buy 5 shares of BRK.B during RTH with marketable limit above $450 mark so it fills immediately
    let buy_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "buy",
            "order_type": "limit",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "455.00",
            "extended_hours": false,
            "client_order_id": "rth-open-brk-5"
        }))
        .send()
        .await
        .unwrap();
    let buy_status = buy_resp.status();
    let buy_body: Value = buy_resp.json().await.unwrap();
    assert!(
        buy_status.is_success(),
        "expected RTH buy to fill, got {buy_status}: {buy_body}"
    );

    // 2. Move clock to After-Hours (Tue 18:47 ET == 2026-12-15T23:47:53Z)
    papersim
        .set_clock_utc(Some(parse_utc("2026-12-15T23:47:53Z")))
        .await;

    // 3. Submit strictly risk-reducing GTC OCO protective exit (extended_hours=false) -> ALLOWED!
    let oco_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "sell",
            "order_type": "limit",
            "order_class": "oco",
            "time_in_force": "gtc",
            "qty": "5",
            "limit_price": "475.00",
            "extended_hours": false,
            "position_intent": "sell_to_close",
            "take_profit": { "limit_price": "475.00" },
            "stop_loss": { "stop_price": "430.00" },
            "client_order_id": "after-hours-rth-oco-1"
        }))
        .send()
        .await
        .unwrap();
    let oco_status = oco_resp.status();
    let oco_body: Value = oco_resp.json().await.unwrap();
    assert!(
        oco_status.is_success(),
        "expected after-hours RTH-queued GTC OCO exit to succeed, got {oco_status}: {oco_body}"
    );
    assert_eq!(oco_body["order_class"], "oco");
    assert_eq!(oco_body["extended_hours"], false);

    // Cancel the OCO so subsequent rejection tests have available position qty
    let oco_id = oco_body["id"].as_str().unwrap();
    assert!(http
        .delete(format!("{base}/v1/orders/{oco_id}"))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());

    // 4. Accidental DAY Simple Limit sell missing extended_hours=true -> 422 extended_hours_required!
    let bad_day_sell = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "455.00",
            "extended_hours": false,
            "position_intent": "sell_to_close",
            "client_order_id": "after-hours-day-simple-no-ext"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_day_sell.status(), 422);
    let bad_day_body: Value = bad_day_sell.json().await.unwrap();
    assert!(
        bad_day_body["detail"]
            .as_str()
            .unwrap_or("")
            .contains("extended_hours_required"),
        "unexpected detail: {bad_day_body}"
    );

    // 5. OCO with extended_hours=true -> 422 extended_hours_simple_only!
    let bad_ext_oco = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "BRK.B",
            "side": "sell",
            "order_type": "limit",
            "order_class": "oco",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "475.00",
            "extended_hours": true,
            "position_intent": "sell_to_close",
            "take_profit": { "limit_price": "475.00" },
            "stop_loss": { "stop_price": "430.00" },
            "client_order_id": "after-hours-oco-ext-true"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ext_oco.status(), 422);
    let bad_ext_body: Value = bad_ext_oco.json().await.unwrap();
    assert!(
        bad_ext_body["detail"]
            .as_str()
            .unwrap_or("")
            .contains("extended_hours_simple_only"),
        "unexpected detail: {bad_ext_body}"
    );
}
