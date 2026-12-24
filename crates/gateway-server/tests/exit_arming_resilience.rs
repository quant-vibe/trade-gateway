//! Non-happy-path resilience integration tests for Gateway-Owned Write-Ahead Exit Arming:
//! 1. Container restart mid-flight (write-ahead durability + restart recovery, zero duplicates)
//! 2. Broker API timeout on exit submit (broker accepted -> adopted by deterministic client_order_id)
//! 3. Broker transient 503/429 on exit submit (RetryPending backoff + alert + eventual recovery)
//! 4. Partial fills (3/10 then 7/10) with `replace_order` upsizing clamped <= live position_qty
//! 5. Multi-day option `DAY` exit expiration & next-open automatic re-arming (preserving AI PATCH price)
//! 6. Corrupted/truncated `pending_exit_plans.json` quarantine (no crash-loop, no blind dump)

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::Utc;
use gateway_core::{
    canonicalize_symbol, is_occ_option_symbol, Account, Asset, AssetClass, ExecutionEnvironment,
    Fill, FillFilter, FixedDecimal, GatewayError, HealthStatus, MarketClock, Order, OrderClass,
    OrderFilter, OrderRequest, OrderSide, OrderStatus, OrderType, PluginCapabilities, Position,
    ReplaceOrderRequest, TimeInForce,
};
use gateway_plugin_sdk::{
    BrokerPlugin, PluginMetadata, PluginRegistry, PluginTransport, PLUGIN_PROTOCOL_VERSION,
};
use gateway_server::fill_watcher::poll_plugin_once;
use gateway_server::{
    build_router, reconcile_exit_plans_for_plugin, GatewayExitPlanStatus, GatewayServerConfig,
    GatewayState, PENDING_EXIT_PLANS_FILE_NAME,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Debug, Default)]
struct FaultBrokerInner {
    positions: BTreeMap<String, Position>,
    orders: Vec<Order>,
    fills: Vec<Fill>,
    submitted_wire_requests: Vec<OrderRequest>,
    replaced_requests: Vec<(String, ReplaceOrderRequest)>,
    clock_open: bool,
    clock_override: Option<MarketClock>,
    overnight_tradable_override: Option<bool>,
    /// If > 0, next N exit submissions accept the order internally THEN return Unavailable (timeout).
    accept_then_timeout_exit_count: usize,
    /// If > 0, next N exit submissions fail with 503 Unavailable WITHOUT accepting the order.
    transient_503_exit_count: usize,
    list_positions_ok_before_fail: usize,
    transient_list_positions_error_count: usize,
    transient_replace_error_count: usize,
    non_atomic_cancel_then_fail_replace_count: usize,
    non_atomic_pending_cancel_then_fail_replace_count: usize,
    record_rejected_replace_count: usize,
    fill_replacement_and_cancel_old_then_fail_count: usize,
    seq: u64,
}

struct FaultInjectingBroker {
    plugin_id: String,
    capabilities: PluginCapabilities,
    inner: Mutex<FaultBrokerInner>,
}

impl FaultInjectingBroker {
    fn new(plugin_id: &str, supports_bracket: bool, supports_oco: bool) -> Arc<Self> {
        Arc::new(Self {
            plugin_id: plugin_id.to_string(),
            capabilities: PluginCapabilities {
                supports_paper: true,
                supports_live: false,
                supports_equities: true,
                supports_options: true,
                supports_fractional: false,
                supports_extended_hours: true,
                supports_bracket_orders: supports_bracket,
                supports_oco_orders: supports_oco,
                supports_order_replace: true,
            },
            inner: Mutex::new(FaultBrokerInner {
                clock_open: true,
                ..Default::default()
            }),
        })
    }

    async fn set_clock_open(&self, open: bool) {
        let mut st = self.inner.lock().await;
        st.clock_open = open;
        st.clock_override = None;
    }

    async fn set_clock(&self, clock: MarketClock) {
        let mut st = self.inner.lock().await;
        st.clock_open = clock.is_open;
        st.clock_override = Some(clock);
    }

    async fn set_overnight_tradable(&self, tradable: bool) {
        self.inner.lock().await.overnight_tradable_override = Some(tradable);
    }

    async fn set_live_position_price(&self, symbol: &str, price: &str) {
        let canon = canonicalize_symbol(symbol);
        let px = FixedDecimal::from_str_exact(price).unwrap();
        let mut st = self.inner.lock().await;
        if let Some(pos) = st.positions.get_mut(&canon) {
            pos.current_price = px;
        }
    }

    async fn submitted_wire_requests(&self) -> Vec<OrderRequest> {
        self.inner.lock().await.submitted_wire_requests.clone()
    }

    async fn set_accept_then_timeout_exit_count(&self, n: usize) {
        self.inner.lock().await.accept_then_timeout_exit_count = n;
    }

    async fn set_transient_503_exit_count(&self, n: usize) {
        self.inner.lock().await.transient_503_exit_count = n;
    }

    async fn set_transient_list_positions_error_after_ok(
        &self,
        ok_calls: usize,
        fail_calls: usize,
    ) {
        let mut st = self.inner.lock().await;
        st.list_positions_ok_before_fail = ok_calls;
        st.transient_list_positions_error_count = fail_calls;
    }

    async fn set_transient_replace_error_count(&self, n: usize) {
        self.inner.lock().await.transient_replace_error_count = n;
    }

    async fn set_non_atomic_cancel_then_fail_replace_count(&self, n: usize) {
        self.inner
            .lock()
            .await
            .non_atomic_cancel_then_fail_replace_count = n;
    }

    async fn set_non_atomic_pending_cancel_then_fail_replace_count(&self, n: usize) {
        self.inner
            .lock()
            .await
            .non_atomic_pending_cancel_then_fail_replace_count = n;
    }

    async fn set_record_rejected_replace_count(&self, n: usize) {
        self.inner.lock().await.record_rejected_replace_count = n;
    }

    async fn set_fill_replacement_and_cancel_old_then_fail_count(&self, n: usize) {
        self.inner
            .lock()
            .await
            .fill_replacement_and_cancel_old_then_fail_count = n;
    }

    async fn set_order_raw_status(&self, order_id: &str, raw_status: &str) {
        let mut st = self.inner.lock().await;
        if let Some(ord) = st.orders.iter_mut().find(|o| o.id == order_id) {
            ord.raw_status = raw_status.to_string();
        }
    }

    async fn seed_position(&self, symbol: &str, asset_class: AssetClass, qty: i64, price: &str) {
        let canon = canonicalize_symbol(symbol);
        let q = FixedDecimal::from_i64(qty).unwrap();
        let px = FixedDecimal::from_str_exact(price).unwrap();
        let mult = if asset_class == AssetClass::UsOption {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };
        let mv = q.checked_mul(px).unwrap().checked_mul(mult).unwrap();
        self.inner.lock().await.positions.insert(
            canon.clone(),
            Position {
                symbol: canon.clone(),
                broker_symbol: canon,
                asset_class,
                qty: q,
                avg_entry_price: px,
                current_price: px,
                market_value: mv,
                unrealized_pl: FixedDecimal::ZERO,
                cost_basis: Some(mv),
            },
        );
    }

    async fn set_live_position_qty(&self, symbol: &str, qty: i64) {
        let canon = canonicalize_symbol(symbol);
        let mut st = self.inner.lock().await;
        if qty <= 0 {
            st.positions.remove(&canon);
        } else if let Some(pos) = st.positions.get_mut(&canon) {
            pos.qty = FixedDecimal::from_i64(qty).unwrap();
        }
    }

    async fn simulate_partial_or_full_fill(
        &self,
        order_id: &str,
        delta_qty: i64,
        fill_price: &str,
    ) {
        let mut st = self.inner.lock().await;
        let delta = FixedDecimal::from_i64(delta_qty).unwrap();
        let px = FixedDecimal::from_str_exact(fill_price).unwrap();
        let now = Utc::now().to_rfc3339();
        let seq = {
            st.seq += 1;
            st.seq
        };

        let Some(ord) = st.orders.iter_mut().find(|o| o.id == order_id) else {
            panic!("order {order_id} not found in FaultInjectingBroker");
        };
        ord.filled_qty = ord.filled_qty.checked_add(delta).unwrap();
        ord.filled_avg_price = Some(px);
        let total_qty = ord.qty.unwrap_or(delta);
        if ord.filled_qty >= total_qty {
            ord.status = OrderStatus::Filled;
            ord.raw_status = "filled".to_string();
            ord.filled_at_utc = Some(now.clone());
        } else {
            ord.status = OrderStatus::PartiallyFilled;
            ord.raw_status = "partially_filled".to_string();
        }
        let symbol = ord.symbol.clone();
        let broker_symbol = ord.broker_symbol.clone();
        let asset_class = ord.asset_class.clone();
        let side = ord.side;
        let cid = ord.client_order_id.clone();

        let mult = if asset_class == AssetClass::UsOption {
            FixedDecimal::HUNDRED
        } else {
            FixedDecimal::ONE
        };
        let entry = st
            .positions
            .entry(symbol.clone())
            .or_insert_with(|| Position {
                symbol: symbol.clone(),
                broker_symbol: broker_symbol.clone(),
                asset_class: asset_class.clone(),
                qty: FixedDecimal::ZERO,
                avg_entry_price: px,
                current_price: px,
                market_value: FixedDecimal::ZERO,
                unrealized_pl: FixedDecimal::ZERO,
                cost_basis: Some(FixedDecimal::ZERO),
            });
        entry.qty = match side {
            OrderSide::Buy => entry.qty.checked_add(delta).unwrap(),
            OrderSide::Sell => entry.qty.checked_sub(delta).unwrap(),
        };
        entry.current_price = px;
        entry.market_value = entry
            .qty
            .checked_mul(px)
            .unwrap()
            .checked_mul(mult)
            .unwrap();
        if entry.qty.is_zero() {
            st.positions.remove(&symbol);
        }

        st.fills.push(Fill {
            id: format!("fill-{seq}"),
            order_id: order_id.to_string(),
            client_order_id: Some(cid),
            plugin_id: self.plugin_id.clone(),
            symbol,
            broker_symbol,
            side,
            qty: delta,
            price: px,
            executed_at_utc: now,
        });
    }

    async fn expire_order(&self, order_id: &str) {
        let mut st = self.inner.lock().await;
        if let Some(ord) = st.orders.iter_mut().find(|o| o.id == order_id) {
            ord.status = OrderStatus::Expired;
            ord.raw_status = "expired".to_string();
        }
    }

    async fn exit_orders(&self) -> Vec<Order> {
        self.inner
            .lock()
            .await
            .orders
            .iter()
            .filter(|o| o.side == OrderSide::Sell)
            .cloned()
            .collect()
    }
}

#[async_trait]
impl BrokerPlugin for FaultInjectingBroker {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.plugin_id.clone(),
            name: "FaultInjectingBroker".to_string(),
            version: "1.0.0".to_string(),
            protocol_version: PLUGIN_PROTOCOL_VERSION.to_string(),
            transport: PluginTransport::Builtin,
            environment: ExecutionEnvironment::Paper,
            description: "Deterministic fault-injection test broker".to_string(),
            capabilities: self.capabilities.clone(),
            credential_fields: Vec::new(),
        }
    }

    fn has_explicit_clock_override(&self) -> bool {
        true
    }

    async fn get_clock(&self) -> Result<MarketClock, GatewayError> {
        let st = self.inner.lock().await;
        if let Some(ref c) = st.clock_override {
            return Ok(c.clone());
        }
        let open = st.clock_open;
        Ok(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: open,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: if open {
                "regular".to_string()
            } else {
                "closed".to_string()
            },
            can_trade_equities: open,
            can_trade_options: open,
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
            account_id: "PA-FAULT-1".to_string(),
            account_label: "***LT-1".to_string(),
            status: "ACTIVE".to_string(),
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(100_000).unwrap(),
            buying_power: FixedDecimal::from_i64(100_000).unwrap(),
            equity: FixedDecimal::from_i64(100_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(100_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(100_000).unwrap()),
            options_trading_level: 3,
            shorting_enabled: true,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
            pattern_day_trader: false,
            daytrade_count: 0,
        })
    }

    async fn list_positions(&self) -> Result<Vec<Position>, GatewayError> {
        let mut st = self.inner.lock().await;
        if st.list_positions_ok_before_fail > 0 {
            st.list_positions_ok_before_fail -= 1;
        } else if st.transient_list_positions_error_count > 0 {
            st.transient_list_positions_error_count -= 1;
            return Err(GatewayError::Unavailable(
                "HTTP 503 transient positions fetch failure".to_string(),
            ));
        }
        Ok(st.positions.values().cloned().collect())
    }

    async fn list_orders(&self, filter: &OrderFilter) -> Result<Vec<Order>, GatewayError> {
        let st = self.inner.lock().await;
        let status = filter.status.as_deref().unwrap_or("all");
        let syms: Vec<String> = filter
            .symbols
            .iter()
            .map(|s| canonicalize_symbol(s))
            .collect();
        let out: Vec<Order> = st
            .orders
            .iter()
            .filter(|o| match status {
                "open" => !o.status.is_terminal(),
                "closed" => o.status.is_terminal(),
                _ => true,
            })
            .filter(|o| syms.is_empty() || syms.contains(&o.symbol))
            .cloned()
            .collect();
        Ok(out)
    }

    async fn list_fills(&self, filter: &FillFilter) -> Result<Vec<Fill>, GatewayError> {
        let st = self.inner.lock().await;
        let sym = filter.symbol.as_deref().map(canonicalize_symbol);
        let out: Vec<Fill> = st
            .fills
            .iter()
            .rev()
            .filter(|f| sym.as_deref().is_none_or(|s| s == f.symbol))
            .cloned()
            .collect();
        Ok(out)
    }

    async fn get_asset(&self, symbol: &str) -> Result<Asset, GatewayError> {
        let canon = canonicalize_symbol(symbol);
        let is_opt = is_occ_option_symbol(&canon);
        let ov = self.inner.lock().await.overnight_tradable_override;
        Ok(Asset {
            symbol: canon.clone(),
            broker_symbol: canon,
            asset_class: if is_opt {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            },
            name: "Mock".to_string(),
            exchange: "SIM".to_string(),
            status: "active".to_string(),
            tradable: true,
            marginable: !is_opt,
            shortable: !is_opt,
            easy_to_borrow: !is_opt,
            fractionable: !is_opt,
            overnight_tradable: ov.unwrap_or(!is_opt),
        })
    }

    async fn submit_order(&self, request: &OrderRequest) -> Result<Order, GatewayError> {
        let mut st = self.inner.lock().await;
        let is_exit = request.side == OrderSide::Sell;

        if is_exit && st.transient_503_exit_count > 0 {
            st.transient_503_exit_count -= 1;
            return Err(GatewayError::Unavailable(
                "HTTP 503 upstream broker temporarily unavailable".to_string(),
            ));
        }

        if let Some(existing) = st
            .orders
            .iter()
            .find(|o| o.client_order_id == request.client_order_id)
            .cloned()
        {
            return Ok(existing);
        }

        st.submitted_wire_requests.push(request.clone());
        st.seq += 1;
        let id = format!("fb-ord-{}", st.seq);
        let canon = canonicalize_symbol(&request.symbol);
        let asset_class = request.asset_class.clone().unwrap_or_else(|| {
            if is_occ_option_symbol(&canon) {
                AssetClass::UsOption
            } else {
                AssetClass::UsEquity
            }
        });
        let order = Order {
            id,
            client_order_id: request.client_order_id.clone(),
            plugin_id: self.plugin_id.clone(),
            symbol: canon.clone(),
            broker_symbol: canon,
            asset_class,
            side: request.side,
            order_type: request.order_type,
            order_class: request.order_class,
            time_in_force: request.time_in_force,
            qty: request.qty,
            notional: request.notional,
            filled_qty: FixedDecimal::ZERO,
            filled_avg_price: None,
            limit_price: request.limit_price,
            stop_price: request.stop_price,
            extended_hours: request.extended_hours,
            status: OrderStatus::Submitted,
            raw_status: "accepted".to_string(),
            position_intent: request.position_intent,
            submitted_at_utc: Some(Utc::now().to_rfc3339()),
            filled_at_utc: None,
            parent_order_id: None,
            legs: Vec::new(),
        };
        st.orders.push(order.clone());

        if is_exit && st.accept_then_timeout_exit_count > 0 {
            st.accept_then_timeout_exit_count -= 1;
            return Err(GatewayError::Unavailable(
                "ambiguous socket timeout after broker accepted order".to_string(),
            ));
        }

        Ok(order)
    }

    async fn cancel_order(&self, order_id: &str) -> Result<(), GatewayError> {
        let mut st = self.inner.lock().await;
        if let Some(ord) = st.orders.iter_mut().find(|o| o.id == order_id) {
            ord.status = OrderStatus::Canceled;
            ord.raw_status = "canceled".to_string();
        }
        Ok(())
    }

    async fn replace_order(
        &self,
        order_id: &str,
        request: &ReplaceOrderRequest,
    ) -> Result<Order, GatewayError> {
        let mut st = self.inner.lock().await;
        st.replaced_requests
            .push((order_id.to_string(), request.clone()));
        if st.transient_replace_error_count > 0 {
            st.transient_replace_error_count -= 1;
            return Err(GatewayError::Unavailable(
                "HTTP 503 transient replace_order failure".to_string(),
            ));
        }
        if st.non_atomic_cancel_then_fail_replace_count > 0 {
            st.non_atomic_cancel_then_fail_replace_count -= 1;
            if let Some(old) = st.orders.iter_mut().find(|o| o.id == order_id) {
                old.status = OrderStatus::Canceled;
                old.raw_status = "canceled".to_string();
            }
            return Err(GatewayError::Unavailable(
                "non-atomic replace canceled old order then failed submit".to_string(),
            ));
        }
        if st.non_atomic_pending_cancel_then_fail_replace_count > 0 {
            st.non_atomic_pending_cancel_then_fail_replace_count -= 1;
            if let Some(old) = st.orders.iter_mut().find(|o| o.id == order_id) {
                old.status = OrderStatus::Submitted;
                old.raw_status = "pending_cancel".to_string();
            }
            return Err(GatewayError::Unavailable(
                "non-atomic replace left old order pending_cancel then failed submit".to_string(),
            ));
        }
        if st.record_rejected_replace_count > 0 {
            st.record_rejected_replace_count -= 1;
            st.seq += 1;
            let rej_id = format!("fb-ord-{}", st.seq);
            let mut rej = st
                .orders
                .iter()
                .find(|o| o.id == order_id)
                .cloned()
                .ok_or_else(|| GatewayError::NotFound(format!("order {order_id} not found")))?;
            rej.id = rej_id;
            rej.status = OrderStatus::Rejected;
            rej.raw_status = "rejected".to_string();
            if let Some(ref cid) = request.client_order_id {
                rej.client_order_id = cid.clone();
            }
            st.orders.push(rej);
            return Err(GatewayError::Validation(
                "broker rejected replacement order".to_string(),
            ));
        }
        if st.fill_replacement_and_cancel_old_then_fail_count > 0 {
            st.fill_replacement_and_cancel_old_then_fail_count -= 1;
            st.seq += 1;
            let fill_id = format!("fb-ord-{}", st.seq);
            let mut filled = {
                let old = st
                    .orders
                    .iter_mut()
                    .find(|o| o.id == order_id)
                    .ok_or_else(|| GatewayError::NotFound(format!("order {order_id} not found")))?;
                old.status = OrderStatus::Canceled;
                old.raw_status = "replaced".to_string();
                old.clone()
            };
            filled.id = fill_id;
            filled.status = OrderStatus::Filled;
            filled.raw_status = "filled".to_string();
            filled.filled_qty = filled.qty.unwrap_or(FixedDecimal::ZERO);
            if let Some(lp) = request.effective_limit_price() {
                filled.limit_price = Some(lp);
            }
            if let Some(ref cid) = request.client_order_id {
                filled.client_order_id = cid.clone();
            }
            let filled_sym = filled.symbol.clone();
            let deduct = filled.filled_qty;
            if deduct.is_positive() {
                let remove_pos = if let Some(pos) = st.positions.get_mut(&filled_sym) {
                    pos.qty = pos.qty.checked_sub(deduct).unwrap_or(FixedDecimal::ZERO);
                    !pos.qty.is_positive()
                } else {
                    false
                };
                if remove_pos {
                    st.positions.remove(&filled_sym);
                }
            }
            st.orders.push(filled);
            return Err(GatewayError::Unavailable(
                "ambiguous timeout after replacement filled".to_string(),
            ));
        }
        st.seq += 1;
        let new_id = format!("fb-ord-{}", st.seq);
        let mut replacement = {
            let old = st
                .orders
                .iter_mut()
                .find(|o| o.id == order_id)
                .ok_or_else(|| GatewayError::NotFound(format!("order {order_id} not found")))?;
            old.status = OrderStatus::Canceled;
            old.raw_status = "replaced".to_string();
            old.clone()
        };
        replacement.id = new_id;
        replacement.status = OrderStatus::Submitted;
        replacement.raw_status = "accepted".to_string();
        if let Some(q) = request.qty {
            replacement.qty = Some(q);
        }
        if let Some(lp) = request.effective_limit_price() {
            replacement.limit_price = Some(lp);
        }
        if let Some(sp) = request.stop_price {
            replacement.stop_price = Some(sp);
        }
        if let Some(tif) = request.time_in_force {
            replacement.time_in_force = tif;
        }
        if let Some(ref cid) = request.client_order_id {
            replacement.client_order_id = cid.clone();
        }
        st.orders.push(replacement.clone());
        Ok(replacement)
    }

    async fn get_order_by_client_id(
        &self,
        client_order_id: &str,
    ) -> Result<Option<Order>, GatewayError> {
        let st = self.inner.lock().await;
        Ok(st
            .orders
            .iter()
            .rev()
            .find(|o| o.client_order_id == client_order_id)
            .cloned())
    }
}

async fn start_gateway(
    vault_dir: std::path::PathBuf,
    broker: Arc<FaultInjectingBroker>,
) -> (String, Arc<GatewayState>) {
    let registry = PluginRegistry::new(&broker.plugin_id);
    registry.register(broker).unwrap();
    let mut cfg = GatewayServerConfig::test_paper(vault_dir);
    cfg.exit_retry_base_delay = std::time::Duration::from_millis(15);
    let state = GatewayState::new(cfg, registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (base, state)
}

#[tokio::test]
async fn scenario_1_container_restart_write_ahead_recovers_option_exit_without_duplicates() {
    let dir = tempdir().unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base1, state1) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let http = reqwest::Client::new();

    // Submit long option BUY_TO_OPEN with take_profit target in the SAME SubmitOrder instruction.
    let resp = http
        .post(format!("{base1}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "cid-opt-restart-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: Value = resp.json().await.unwrap();
    let entry_id = created["id"].as_str().unwrap().to_string();

    // Wire request sent to broker MUST be clean `order_class=simple` with broker-unsupported legs stripped!
    {
        let wire = &broker.inner.lock().await.submitted_wire_requests[0];
        assert_eq!(wire.order_class, OrderClass::Simple);
        assert!(wire.take_profit.is_none());
        assert!(wire.stop_loss.is_none());
    }
    assert!(dir.path().join(PENDING_EXIT_PLANS_FILE_NAME).exists());

    // Simulate container crash: drop first gateway instance completely!
    drop(state1);

    // While gateway container is dead, broker fills the option entry order!
    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;

    // Boot fresh gateway instance reading the same vault_dir + broker.
    let (_base2, state2) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    // Initial startup poll primes seen fills AND reconciles persisted write-ahead plans!
    let _ = poll_plugin_once(&state2, &plugin).await;

    let exits = broker.exit_orders().await;
    assert_eq!(
        exits.len(),
        1,
        "must arm exactly one option SELL_TO_CLOSE exit on restart"
    );
    assert_eq!(exits[0].order_type, OrderType::Limit);
    assert_eq!(exits[0].order_class, OrderClass::Simple);
    assert_eq!(exits[0].time_in_force, TimeInForce::Day);
    assert_eq!(exits[0].qty, Some(FixedDecimal::from_i64(2).unwrap()));
    assert_eq!(
        exits[0].limit_price,
        Some(FixedDecimal::from_str_exact("6.50").unwrap())
    );
    assert_eq!(
        exits[0].position_intent,
        Some(gateway_core::PositionIntent::SellToClose)
    );

    // Reconcile again -> ZERO duplicates!
    reconcile_exit_plans_for_plugin(&state2, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);
}

#[tokio::test]
async fn scenario_2_ambiguous_broker_timeout_adopts_accepted_exit_with_zero_duplicates() {
    let dir = tempdir().unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    broker.set_accept_then_timeout_exit_count(1).await;
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let _ = poll_plugin_once(&state, &plugin).await; // prime

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "client_order_id": "cid-timeout-aapl-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let events = poll_plugin_once(&state, &plugin).await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].armed_exit_order_ids.len(),
        1,
        "ambiguous timeout must adopt already-accepted exit order immediately"
    );

    // Subsequent reconcile ticks must NEVER place a second sell order!
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);

    let plans = state.exit_plans.lock().await.list_all();
    assert_eq!(plans[0].status, GatewayExitPlanStatus::Armed);
}

#[tokio::test]
async fn scenario_3_transient_503_enters_retry_pending_alerts_and_recovers() {
    let dir = tempdir().unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    broker.set_transient_503_exit_count(3).await;
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let _ = poll_plugin_once(&state, &plugin).await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "MSFT",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "4",
            "limit_price": "400.00",
            "take_profit": { "limit_price": "430.00" },
            "client_order_id": "cid-503-msft-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 4, "400.00")
        .await;

    // Attempt 1 (during fill poll) fails with 503 -> RetryPending!
    let _ = poll_plugin_once(&state, &plugin).await;
    assert_eq!(
        state.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::RetryPending
    );

    // Attempts 2 & 3 fail with 503 -> triggers critical alert on attempt 3!
    for _ in 0..2 {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        reconcile_exit_plans_for_plugin(&state, &plugin).await;
    }
    let alerts = state.list_alerts(50);
    assert!(
        alerts
            .iter()
            .any(|a| a.detail.contains("[exit_arming_retry]")),
        "expected critical retry alert after 3 failed attempts"
    );

    // Attempt 4 succeeds cleanly -> Armed!
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plans = state.exit_plans.lock().await.list_all();
    assert_eq!(plans[0].status, GatewayExitPlanStatus::Armed);
    assert_eq!(broker.exit_orders().await.len(), 1);
}

#[tokio::test]
async fn scenario_4_partial_fills_upsize_single_exit_clamped_to_live_position() {
    let dir = tempdir().unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let _ = poll_plugin_once(&state, &plugin).await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AMD",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "10",
            "limit_price": "150.00",
            "take_profit": { "limit_price": "168.00" },
            "client_order_id": "cid-partial-amd-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Partial fill #1: 3 of 10 shares!
    broker
        .simulate_partial_or_full_fill(&entry_id, 3, "150.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    let active_exits_1: Vec<Order> = broker
        .exit_orders()
        .await
        .into_iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    assert_eq!(active_exits_1.len(), 1);
    assert_eq!(
        active_exits_1[0].qty,
        Some(FixedDecimal::from_i64(3).unwrap())
    );
    assert_eq!(
        state.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::PartiallyArmed
    );

    // Partial fill #2: remaining 7 of 10 shares -> position is 10, suppose 2 were manually closed
    // leaving live position == 8: upsize MUST clamp to 8 (NEVER oversell / short!).
    broker
        .simulate_partial_or_full_fill(&entry_id, 7, "150.00")
        .await;
    broker.set_live_position_qty("AMD", 8).await;
    let _ = poll_plugin_once(&state, &plugin).await;

    let active_exits_2: Vec<Order> = broker
        .exit_orders()
        .await
        .into_iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    assert_eq!(
        active_exits_2.len(),
        1,
        "must maintain exactly ONE active resting exit order via replace_order upsize"
    );
    assert_eq!(
        active_exits_2[0].qty,
        Some(FixedDecimal::from_i64(8).unwrap()),
        "upsized exit qty must be strictly clamped <= live broker position_qty"
    );
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);
    assert_eq!(
        state.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::Armed
    );
}

#[tokio::test]
async fn scenario_5_multiday_option_day_expiration_rearms_at_next_open_preserving_ai_patch_price() {
    let dir = tempdir().unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    broker.set_clock_open(true).await;
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let _ = poll_plugin_once(&state, &plugin).await;

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "SPY261218C00600000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "3",
            "limit_price": "5.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "client_order_id": "cid-multiday-opt-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 3, "5.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    let initial_exit_id = broker
        .exit_orders()
        .await
        .into_iter()
        .find(|o| !o.status.is_terminal())
        .unwrap()
        .id;

    // AI adjusts the option target price from $6.50 -> $7.75 via PATCH /v1/orders/{id}!
    let patch_resp = http
        .patch(format!("{base}/v1/orders/{initial_exit_id}"))
        .json(&json!({ "limit_price": "7.75" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let replaced_id = patch_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // End of day (16:00 ET): DAY option order expires while market closes; position still held (suppose 2 left)!
    broker.set_clock_open(false).await;
    broker.expire_order(&replaced_id).await;
    broker.set_live_position_qty("SPY261218C00600000", 2).await;

    // Reconcile overnight while market is CLOSED -> must NOT submit any order!
    let exit_count_before_open = broker.exit_orders().await.len();
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), exit_count_before_open);

    // Next morning 09:30 ET: market opens -> gateway AUTOMATICALLY re-arms SELL_TO_CLOSE DAY LIMIT
    // at AI's UPDATED $7.75 target clamped to current live position (2 contracts)!
    broker.set_clock_open(true).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let open_exits: Vec<Order> = broker
        .exit_orders()
        .await
        .into_iter()
        .filter(|o| !o.status.is_terminal())
        .collect();
    assert_eq!(open_exits.len(), 1);
    assert_eq!(open_exits[0].qty, Some(FixedDecimal::from_i64(2).unwrap()));
    assert_eq!(
        open_exits[0].limit_price,
        Some(FixedDecimal::from_str_exact("7.75").unwrap())
    );
    assert_eq!(open_exits[0].time_in_force, TimeInForce::Day);
    assert!(open_exits[0].client_order_id.ends_with("_v2"));
}

#[tokio::test]
async fn scenario_6_corrupt_exit_plan_store_quarantines_cleanly_without_crash_or_blind_dump() {
    let dir = tempdir().unwrap();
    let corrupt_path = dir.path().join(PENDING_EXIT_PLANS_FILE_NAME);
    std::fs::write(&corrupt_path, b"{ \"plans\": [ { \"broken").unwrap();

    let broker = FaultInjectingBroker::new("alpaca", true, true);
    broker
        .seed_position("MSFT", AssetClass::UsEquity, 5, "410.00")
        .await;

    // Booting gateway MUST succeed (no crash-loop!), quarantine the corrupt file, emit a critical
    // alert, and submit ZERO blind sell orders for MSFT!
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();
    let _ = poll_plugin_once(&state, &plugin).await;

    assert!(!corrupt_path.exists());
    let quarantined_files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("pending_exit_plans.json.corrupt."))
        .collect();
    assert_eq!(quarantined_files.len(), 1);

    let http = reqwest::Client::new();
    let alerts_json: Value = http
        .get(format!("{base}/v1/alerts"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alerts = alerts_json["alerts"].as_array().unwrap();
    assert!(
        alerts.iter().any(|a| a["detail"]
            .as_str()
            .unwrap_or("")
            .contains("[state_corrupt_quarantined]")),
        "expected critical quarantine alert in /v1/alerts"
    );

    // Zero blind sell orders submitted for MSFT!
    assert!(broker.exit_orders().await.is_empty());
    assert_eq!(broker.list_positions().await.unwrap().len(), 1);
}

#[tokio::test]
async fn scenario_7_software_oco_stop_respects_extended_hours_and_closed_sessions() {
    let dir = tempdir().unwrap();
    // Non-OCO broker (e.g. Robinhood-style software-OCO) with extended-hours support
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let create_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "client_order_id": "sw-oco-ext-entry-1",
            "reference_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "stop_loss": { "stop_price": "190.00", "limit_price": "189.00" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let entry_id = create_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Fill during regular session -> arms resting Simple TP limit order.
    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    let tp_orders = broker.exit_orders().await;
    assert_eq!(tp_orders.len(), 1);
    let tp_id = tp_orders[0].id.clone();

    // Price breaches stop_loss ($188 <= $190).
    broker.set_live_position_price("AAPL", "188.00").await;

    // 1. During maintenance_break / closed: MUST defer (do NOT cancel resting TP!).
    for phase in ["maintenance_break", "closed"] {
        broker
            .set_clock(MarketClock {
                timestamp_utc: "2026-12-08T21:15:00Z".to_string(),
                is_open: false,
                next_open_utc: "2026-12-09T14:30:00Z".to_string(),
                next_close_utc: "2026-12-09T21:00:00Z".to_string(),
                session_phase: phase.to_string(),
                can_trade_equities: false,
                can_trade_options: false,
                is_extended_hours: false,
                schedule_mode: "23_5".to_string(),
            })
            .await;
        reconcile_exit_plans_for_plugin(&state, &plugin).await;
        let exits = broker.exit_orders().await;
        assert_eq!(
            exits.len(),
            1,
            "software stop must defer during {phase} without submitting a stop order"
        );
        assert_eq!(exits[0].id, tp_id);
        assert!(
            !exits[0].status.is_terminal(),
            "resting TP must stay open during {phase}"
        );
    }

    // 2. During overnight when asset is NOT overnight_tradable: MUST defer (do NOT cancel TP!).
    broker.set_overnight_tradable(false).await;
    broker
        .set_clock(MarketClock {
            timestamp_utc: "2026-12-09T03:00:00Z".to_string(),
            is_open: false,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-09T21:00:00Z".to_string(),
            session_phase: "overnight".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        })
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);
    assert!(!broker.exit_orders().await[0].status.is_terminal());

    // 3. During after_hours with allow_extended_hours=true: cancels resting TP and submits
    //    LIMIT + DAY + Simple + extended_hours=true protective stop!
    broker
        .set_clock(MarketClock {
            timestamp_utc: "2026-12-08T22:00:00Z".to_string(),
            is_open: false,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-09T21:00:00Z".to_string(),
            session_phase: "after_hours".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        })
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits = broker.exit_orders().await;
    assert_eq!(
        exits.len(),
        2,
        "software stop should cancel TP and submit protective stop"
    );
    assert_eq!(exits[0].status, OrderStatus::Canceled);
    let stop_wire = broker
        .submitted_wire_requests()
        .await
        .into_iter()
        .last()
        .expect("stop wire request");
    assert_eq!(stop_wire.side, OrderSide::Sell);
    assert_eq!(stop_wire.order_type, OrderType::Limit);
    assert_eq!(stop_wire.order_class, OrderClass::Simple);
    assert_eq!(stop_wire.time_in_force, TimeInForce::Day);
    assert!(
        stop_wire.extended_hours,
        "after-hours software stop MUST set extended_hours=true"
    );
    assert_eq!(
        stop_wire.limit_price,
        Some(FixedDecimal::from_str_exact("189.00").unwrap())
    );
}

#[tokio::test]
async fn scenario_8_software_oco_resting_stop_never_cancels_or_resubmits_on_subsequent_polls() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-loop")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-opt-loop-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);

    // Breach stop loss -> Poll 1 cancels TP and submits Limit `exit_sl_*` for option.
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits_p1 = broker.exit_orders().await;
    assert_eq!(exits_p1.len(), 2);
    assert_eq!(exits_p1[0].status, OrderStatus::Canceled);
    assert_eq!(exits_p1[1].status, OrderStatus::Submitted);
    assert!(exits_p1[1].client_order_id.starts_with("exit_sl_"));
    assert_eq!(exits_p1[1].order_type, OrderType::Limit);
    let wire_count_after_p1 = broker.submitted_wire_requests().await.len();

    // Price continues falling while `exit_sl_*` rests unfilled -> Poll 2 & Poll 3 MUST NOT cancel or resubmit!
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits_p3 = broker.exit_orders().await;
    assert_eq!(
        exits_p3.len(),
        2,
        "must not re-submit exit_sl_* across consecutive polls"
    );
    assert_eq!(exits_p3[1].id, exits_p1[1].id);
    assert_eq!(exits_p3[1].status, OrderStatus::Submitted);
    assert_eq!(
        broker.submitted_wire_requests().await.len(),
        wire_count_after_p1
    );
    assert!(
        broker.inner.lock().await.replaced_requests.is_empty(),
        "must suppress downward mark-reprice during 30s cooldown"
    );

    // Once >= 30s cooldown has elapsed, downward mark (`1.80` < resting `2.20`) reprices ONCE via replace_order.
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    {
        let inner = broker.inner.lock().await;
        assert_eq!(inner.replaced_requests.len(), 1);
        assert_eq!(
            inner.replaced_requests[0].1.limit_price,
            Some(FixedDecimal::from_str_exact("1.80").unwrap())
        );
    }
    let exits_p4 = broker.exit_orders().await;
    assert_eq!(exits_p4.len(), 3);
    assert_eq!(exits_p4[1].status, OrderStatus::Canceled);
    assert_eq!(exits_p4[2].status, OrderStatus::Submitted);
    assert_eq!(
        exits_p4[2].limit_price,
        Some(FixedDecimal::from_str_exact("1.80").unwrap())
    );
    assert!(exits_p4[2].client_order_id.starts_with("exit_sl_"));

    // Immediate subsequent poll (< 30s) must not trigger another replace_order.
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);

    // Legacy self-heal check: even if `software_stop_triggered` was false in persisted JSON,
    // an active `exit_sl_*` order must not loop and must heal `software_stop_triggered = true`.
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        assert!(plan.software_stop_triggered);
        plan.software_stop_triggered = false;
        store.upsert(plan).unwrap();
    }
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 3);
    assert_eq!(broker.exit_orders().await[2].status, OrderStatus::Submitted);
    let healed = state
        .exit_plans
        .lock()
        .await
        .list_all()
        .into_iter()
        .next()
        .unwrap();
    assert!(healed.software_stop_triggered);
}

#[tokio::test]
async fn scenario_9_software_oco_equity_rth_without_limit_price_uses_market_order() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-mkt")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "stop_loss": { "stop_price": "190.00" },
            "client_order_id": "sw-oco-eq-mkt-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);

    broker.set_live_position_price("AAPL", "188.00").await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 2);
    assert_eq!(exits[0].status, OrderStatus::Canceled);
    let stop_wire = broker.submitted_wire_requests().await.pop().unwrap();
    assert_eq!(stop_wire.order_type, OrderType::Market);
    assert!(stop_wire.limit_price.is_none());
    assert!(!stop_wire.extended_hours);

    // Poll again -> zero duplicate cancels or submits.
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 2);
}

#[tokio::test]
async fn scenario_10_non_bracket_short_simple_entry_requires_exit_plan_and_arms_buy_to_close() {
    let dir = tempfile::Builder::new()
        .prefix("tg-short-bracket-gate")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    assert!(state.current_risk_policy().require_bracket_on_entry);
    // Even with a registered fill callback (`has_callbacks() == true`), a BARE short Simple entry
    // without explicit take_profit/stop_loss MUST still fail closed under `require_bracket_on_entry`.
    state
        .fill_callbacks
        .register("http://127.0.0.1:18080/cb")
        .unwrap();
    assert!(state.fill_callbacks.has_callbacks());

    let http = reqwest::Client::new();
    let bare_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "position_intent": "sell_to_open",
            "client_order_id": "short-simple-bare-blocked-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bare_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bare_body = bare_resp.text().await.unwrap();
    assert!(
        bare_body.contains("require_bracket_on_entry"),
        "expected require_bracket_on_entry rejection for bare short, got: {bare_body}"
    );
    assert!(broker.submitted_wire_requests().await.is_empty());
    assert!(state.exit_plans.lock().await.list_all().is_empty());

    // A short Simple entry WITH explicit take_profit + stop_loss satisfies gateway write-ahead
    // exit protection on a non-bracket broker, yet STILL fails closed under `short_equity_disabled`
    // while `allow_short_equity == false`.
    let disabled_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "position_intent": "sell_to_open",
            "take_profit": { "limit_price": "180.00" },
            "stop_loss": { "stop_price": "210.00" },
            "client_order_id": "short-simple-disabled-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let disabled_body = disabled_resp.text().await.unwrap();
    assert!(
        disabled_body.contains("short_equity_disabled"),
        "expected short_equity_disabled rejection, got: {disabled_body}"
    );
    assert!(broker.submitted_wire_requests().await.is_empty());
    assert!(state.exit_plans.lock().await.list_all().is_empty());

    // Once short equity is explicitly enabled in preferences, the planned short Simple entry
    // persists a write-ahead short exit plan cleanly and strips broker-unsupported legs on wire.
    let mut prefs = state.current_preferences();
    prefs.allow_short_equity = true;
    state.update_preferences(prefs).unwrap();

    let planned_resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "sell",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "position_intent": "sell_to_open",
            "take_profit": { "limit_price": "180.00" },
            "stop_loss": { "stop_price": "210.00" },
            "client_order_id": "short-simple-planned-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(planned_resp.status(), StatusCode::CREATED);
    let plans = state.exit_plans.lock().await.list_all();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].entry_side, OrderSide::Sell);
    assert_eq!(
        plans[0].take_profit_price,
        Some(FixedDecimal::from_str_exact("180.00").unwrap())
    );
    assert_eq!(
        plans[0].stop_loss_price,
        Some(FixedDecimal::from_str_exact("210.00").unwrap())
    );
}

#[tokio::test]
async fn scenario_11_software_oco_list_positions_error_after_tp_cancel_recovers_with_exit_sl() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-poserr")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-poserr-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);
    assert!(broker.exit_orders().await[0]
        .client_order_id
        .starts_with("exit_tp_"));

    // Breach SL, and fail the second `list_positions` call (right after TP cancel + terminal verify).
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    broker
        .set_transient_list_positions_error_after_ok(1, 1)
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_after_err = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_after_err.status, GatewayExitPlanStatus::RetryPending);
    assert!(plan_after_err.software_stop_triggered);
    assert!(plan_after_err.primary_exit_order_id.is_none());
    assert_eq!(broker.exit_orders().await.len(), 1);
    assert_eq!(broker.exit_orders().await[0].status, OrderStatus::Canceled);

    // Wait out short backoff, then Poll 2 must submit `exit_sl_*` (never Canceled / never TP).
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 2);
    assert!(exits[1].client_order_id.starts_with("exit_sl_"));
    assert_eq!(exits[1].order_type, OrderType::Limit);
    assert_eq!(exits[1].status, OrderStatus::Submitted);
    let plan_recovered = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_recovered.status, GatewayExitPlanStatus::Armed);
    assert!(plan_recovered.software_stop_triggered);
}

#[tokio::test]
async fn scenario_12_software_oco_extended_hours_503_retry_preserves_extended_hours_limit() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-ext503")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "stop_loss": { "stop_price": "190.00" },
            "client_order_id": "sw-oco-ext-503-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 1);

    // Move clock to post-market extended hours, breach stop, and fail first stop submit with 503.
    broker
        .set_clock(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: false,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: "post".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        })
        .await;
    broker.set_live_position_price("AAPL", "188.00").await;
    broker.set_transient_503_exit_count(1).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_retry = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_retry.status, GatewayExitPlanStatus::RetryPending);
    assert!(plan_retry.software_stop_triggered);
    assert_eq!(broker.exit_orders().await.len(), 1);
    assert_eq!(broker.exit_orders().await[0].status, OrderStatus::Canceled);

    // Retry after backoff -> Step 8 must preserve `Limit` + `extended_hours: true`, never `Market`.
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 2);
    assert!(exits[1].client_order_id.starts_with("exit_sl_"));
    assert_eq!(exits[1].order_type, OrderType::Limit);
    assert_eq!(
        exits[1].limit_price,
        Some(FixedDecimal::from_str_exact("188.00").unwrap())
    );
    assert!(exits[1].extended_hours);
}

#[tokio::test]
async fn scenario_13_software_oco_day_expiry_rearms_exit_sl_not_tp() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-dayexp")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-dayexp-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits_before_exp = broker.exit_orders().await;
    assert_eq!(exits_before_exp.len(), 2);
    let sl_id = exits_before_exp[1].id.clone();
    assert!(exits_before_exp[1].client_order_id.starts_with("exit_sl_"));

    // Simulate DAY expiration of the protective `exit_sl_*` order.
    broker.expire_order(&sl_id).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let exits_after_exp = broker.exit_orders().await;
    assert_eq!(exits_after_exp.len(), 3);
    assert!(
        exits_after_exp[2].client_order_id.starts_with("exit_sl_"),
        "DAY expiry re-arm must re-submit exit_sl_*, got {}",
        exits_after_exp[2].client_order_id
    );
    assert_ne!(
        exits_after_exp[2].client_order_id,
        exits_before_exp[1].client_order_id
    );
    assert_eq!(exits_after_exp[2].order_type, OrderType::Limit);
}

#[tokio::test]
async fn scenario_14_software_oco_option_zero_mark_defers_retry_pending_without_blind_market() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-zeromark")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-zeromark-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    // Trigger stop with a transient 503 on submit so Step 8 handles the re-arm.
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    broker.set_transient_503_exit_count(1).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan1 = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan1.status, GatewayExitPlanStatus::RetryPending);
    assert!(plan1.software_stop_triggered);

    // Zero out live mark before Poll 2 -> option stop MUST NOT submit blind Market; defers RetryPending.
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "0.00")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan2 = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan2.status, GatewayExitPlanStatus::RetryPending);
    assert_eq!(plan2.retry_count, 2);
    assert_eq!(broker.exit_orders().await.len(), 1);
    assert!(!broker
        .submitted_wire_requests()
        .await
        .iter()
        .any(|r| r.order_type == OrderType::Market));

    // Restore valid positive mark -> Poll 3 submits Limit `exit_sl_*` cleanly.
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "1.90")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 2);
    assert!(exits[1].client_order_id.starts_with("exit_sl_"));
    assert_eq!(exits[1].order_type, OrderType::Limit);
    assert_eq!(
        exits[1].limit_price,
        Some(FixedDecimal::from_str_exact("1.90").unwrap())
    );
}

#[tokio::test]
async fn scenario_15_software_oco_closed_session_defers_downward_reprice() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-closed-reprice")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-closed-reprice-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 2);

    // Cooldown elapsed and mark dropped, but options market is closed -> MUST NOT call replace_order.
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker.set_clock_open(false).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(broker.inner.lock().await.replaced_requests.is_empty());
    assert_eq!(broker.exit_orders().await.len(), 2);

    // Once market reopens -> reprices downward once cleanly.
    broker.set_clock_open(true).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);
    assert_eq!(
        broker.exit_orders().await.last().unwrap().limit_price,
        Some(FixedDecimal::from_str_exact("1.80").unwrap())
    );
}

#[tokio::test]
async fn scenario_16_software_oco_replace_error_obeys_30s_cooldown() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-reprice-err-cd")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-err-cd-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker.set_transient_replace_error_count(1).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);
    let plan_after_err = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert!(plan_after_err.last_stop_reprice_at_utc.is_some());
    assert!(
        plan_after_err.pending_stop_replace_cid.is_none(),
        "original order stayed open so pending_stop_replace_cid must clear"
    );

    // Immediate next poll (< 30s) MUST NOT retry replace_order after error.
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);

    // Once >= 30s passes, replace_order runs and succeeds.
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 2);
    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 3);
    assert_eq!(
        exits[2].limit_price,
        Some(FixedDecimal::from_str_exact("1.80").unwrap())
    );
}

#[tokio::test]
async fn scenario_17_software_oco_non_atomic_replace_cancel_then_fail_recovers_in_step8() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-nonatomic-replace")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "stop_loss": { "stop_price": "190.00" },
            "client_order_id": "sw-oco-nonatomic-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    // Trigger extended-hours Limit `exit_sl_*` at `188.00`.
    broker
        .set_clock(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: false,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: "post".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        })
        .await;
    broker.set_live_position_price("AAPL", "188.00").await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(broker.exit_orders().await.len(), 2);
    assert!(broker.exit_orders().await[1].extended_hours);

    // Mark drops to `185.00`, cooldown expires, and non-atomic replace cancels old `exit_sl_*` then fails submit!
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker.set_live_position_price("AAPL", "185.00").await;
    broker
        .set_non_atomic_cancel_then_fail_replace_count(1)
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_mid = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_ne!(plan_mid.status, GatewayExitPlanStatus::Canceled);
    assert!(plan_mid.pending_stop_replace_cid.is_some());
    assert_eq!(broker.exit_orders().await[1].status, OrderStatus::Canceled);

    // Next poll MUST recover via Step 8 and arm a fresh `exit_sl_*` instead of marking Canceled!
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan_done = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_done.status, GatewayExitPlanStatus::Armed);
    assert!(plan_done.pending_stop_replace_cid.is_none());
    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 3);
    assert!(exits[2].client_order_id.starts_with("exit_sl_"));
    assert_eq!(exits[2].order_type, OrderType::Limit);
    assert_eq!(
        exits[2].limit_price,
        Some(FixedDecimal::from_str_exact("185.00").unwrap())
    );
    assert!(exits[2].extended_hours);
}

#[tokio::test]
async fn scenario_18_software_oco_inflight_pending_cancel_tp_skips_reprice_and_preserves_retry_pending(
) {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-pending-cancel-tp")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-pendcancel-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    let tp_id = broker.exit_orders().await[0].id.clone();

    // Simulate interrupted TP cancel where `wait_for_order_terminal` timed out:
    // broker still sees `exit_tp_*` as non-terminal (`pending_cancel`), while plan is RetryPending
    // with `software_stop_triggered = true` and mark < TP limit.
    broker.set_order_raw_status(&tp_id, "pending_cancel").await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.software_stop_triggered = true;
        plan.status = GatewayExitPlanStatus::RetryPending;
        plan.retry_count = 1;
        plan.next_retry_at_utc = None;
        plan.last_error = Some("wait_for_order_terminal timed out".to_string());
        store.upsert(plan).unwrap();
    }

    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert!(
        broker.inner.lock().await.replaced_requests.is_empty(),
        "must never call replace_order on in-flight pending_cancel exit_tp_*"
    );
    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 1);
    assert_eq!(
        exits[0].limit_price,
        Some(FixedDecimal::from_str_exact("6.50").unwrap())
    );
    let plan_after = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_after.status, GatewayExitPlanStatus::RetryPending);
    assert_eq!(plan_after.retry_count, 1);
}

#[tokio::test]
async fn scenario_19_pending_cancel_nonatomic_replace_preserves_recovery_cid_until_canceled() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-pendcancel-replace")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("robinhood", false, false);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "AAPL",
            "asset_class": "us_equity",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "200.00",
            "reference_price": "200.00",
            "take_profit": { "limit_price": "220.00" },
            "stop_loss": { "stop_price": "190.00" },
            "client_order_id": "sw-oco-pendcancel-rep-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 5, "200.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    broker
        .set_clock(MarketClock {
            timestamp_utc: Utc::now().to_rfc3339(),
            is_open: false,
            next_open_utc: "2026-12-09T14:30:00Z".to_string(),
            next_close_utc: "2026-12-08T21:00:00Z".to_string(),
            session_phase: "post".to_string(),
            can_trade_equities: true,
            can_trade_options: false,
            is_extended_hours: true,
            schedule_mode: "23_5".to_string(),
        })
        .await;
    broker.set_live_position_price("AAPL", "188.00").await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let sl_id = broker.exit_orders().await[1].id.clone();

    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker.set_live_position_price("AAPL", "185.00").await;
    broker
        .set_non_atomic_pending_cancel_then_fail_replace_count(1)
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_after_err = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert!(
        plan_after_err.pending_stop_replace_cid.is_some(),
        "pending_stop_replace_cid must stay retained while original order is pending_cancel"
    );

    // Poll while still `pending_cancel` -> MUST NOT wipe `pending_stop_replace_cid` or re-replace!
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan_still_pending = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert!(plan_still_pending.pending_stop_replace_cid.is_some());
    assert_eq!(broker.inner.lock().await.replaced_requests.len(), 1);

    // Once `old` finally settles to `Canceled`, next poll MUST recover in Step 8 instead of Canceled!
    broker.cancel_order(&sl_id).await.unwrap();
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let plan_recovered = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_recovered.status, GatewayExitPlanStatus::Armed);
    assert!(plan_recovered.pending_stop_replace_cid.is_none());
    let exits = broker.exit_orders().await;
    assert_eq!(exits.len(), 3);
    assert!(exits[2].client_order_id.starts_with("exit_sl_"));
    assert_eq!(
        exits[2].limit_price,
        Some(FixedDecimal::from_str_exact("185.00").unwrap())
    );
}

#[tokio::test]
async fn scenario_20_rejected_replace_clears_cid_advances_revision_and_allows_later_user_cancel() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-rej-replace")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-rej-rep-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let sl_id = broker.exit_orders().await[1].id.clone();

    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    let rev_before = state.exit_plans.lock().await.list_all()[0].exit_revision;
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker.set_record_rejected_replace_count(1).await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    let plan_after_rej = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert!(plan_after_rej.pending_stop_replace_cid.is_none());
    assert!(
        plan_after_rej.exit_revision > rev_before,
        "broker-rejected replace must advance exit_revision so next reprice uses a fresh CID"
    );

    // Next reprice after 30s uses a distinct client_order_id and succeeds cleanly.
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    let rep_reqs = broker.inner.lock().await.replaced_requests.clone();
    assert_eq!(rep_reqs.len(), 2);
    assert_ne!(rep_reqs[0].1.client_order_id, rep_reqs[1].1.client_order_id);

    // If the user later cancels the resting order directly at the broker, it stays Canceled cleanly.
    let active_sl_id = broker
        .exit_orders()
        .await
        .into_iter()
        .find(|o| !o.status.is_terminal())
        .unwrap()
        .id;
    broker.cancel_order(&active_sl_id).await.unwrap();
    let _ = sl_id;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;
    assert_eq!(
        state.exit_plans.lock().await.list_all()[0].status,
        GatewayExitPlanStatus::Canceled
    );
}

#[tokio::test]
async fn scenario_21_filled_stop_replacement_with_remaining_live_qty_rearms_instead_of_completed() {
    let dir = tempfile::Builder::new()
        .prefix("tg-sw-oco-filled-rep-rem")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker = FaultInjectingBroker::new("alpaca", true, true);
    let (base, state) = start_gateway(dir.path().to_path_buf(), broker.clone()).await;
    let plugin: Arc<dyn BrokerPlugin> = broker.clone();

    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{base}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "5",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-fillrep-rem-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let entry_id = resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Entry partially fills 2 of 5 contracts; TP and then software stop are armed for 2.
    broker
        .simulate_partial_or_full_fill(&entry_id, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;
    broker
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    // Trigger downward reprice whose replacement (`filled_qty = 2`) fills while entry still open
    // and remaining 3 entry shares also arrive (`live_qty = 3 > rep.filled_qty = 2`)!
    {
        let mut store = state.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker
        .set_fill_replacement_and_cancel_old_then_fail_count(1)
        .await;
    reconcile_exit_plans_for_plugin(&state, &plugin).await;

    // Simulate remaining 3 contracts filling on entry before next reconciliation poll.
    broker
        .simulate_partial_or_full_fill(&entry_id, 3, "4.00")
        .await;
    broker
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    let _ = poll_plugin_once(&state, &plugin).await;

    let plan_after = state.exit_plans.lock().await.list_all().pop().unwrap();
    assert_ne!(
        plan_after.status,
        GatewayExitPlanStatus::Completed,
        "must NOT mark Completed while live_qty > rep.filled_qty"
    );
    assert_eq!(plan_after.status, GatewayExitPlanStatus::Armed);
    let active_sl = broker
        .exit_orders()
        .await
        .into_iter()
        .find(|o| !o.status.is_terminal())
        .expect("uncovered remainder must be re-armed");
    assert!(active_sl.client_order_id.starts_with("exit_sl_"));
    assert_eq!(active_sl.qty, Some(FixedDecimal::from_i64(3).unwrap()));
}

#[tokio::test]
async fn scenario_22_filled_stop_replacement_small_live_qty_and_stale_position_defer_safely() {
    // Part (i): BUY 3, partial 2 -> stop replacement fills 2 while returning error -> remaining 1 fills
    // (`0 < live_qty (1) <= rep.filled_qty (2)` and `!entry_still_open`) -> defers 1 poll then re-arms qty=1!
    let dir1 = tempfile::Builder::new()
        .prefix("tg-sw-oco-fillrep-small")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker1 = FaultInjectingBroker::new("alpaca", true, true);
    let (base1, state1) = start_gateway(dir1.path().to_path_buf(), broker1.clone()).await;
    let plugin1: Arc<dyn BrokerPlugin> = broker1.clone();

    let http = reqwest::Client::new();
    let resp1 = http
        .post(format!("{base1}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "3",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-fillrep-small-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::CREATED);
    let entry_id1 = resp1.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker1
        .simulate_partial_or_full_fill(&entry_id1, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state1, &plugin1).await;
    broker1
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state1, &plugin1).await;

    {
        let mut store = state1.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker1
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker1
        .set_fill_replacement_and_cancel_old_then_fail_count(1)
        .await;
    reconcile_exit_plans_for_plugin(&state1, &plugin1).await;

    // Remaining 1 entry contract fills (`entry.status == Filled`, `live_qty == 1 <= rep.filled_qty == 2`).
    broker1
        .simulate_partial_or_full_fill(&entry_id1, 1, "4.00")
        .await;
    broker1
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    // Run a single reconcile pass (`poll_plugin_once` runs arm_exit_on_fill_event + reconcile back-to-back,
    // which can race the 15ms test retry delay under CI load); Step 2 refreshes `filled_qty = 3` and `entry == Filled`.
    {
        let mut store = state1.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.next_retry_at_utc = None;
        store.upsert(plan).unwrap();
    }
    reconcile_exit_plans_for_plugin(&state1, &plugin1).await;
    let plan_deferred = state1.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_deferred.status, GatewayExitPlanStatus::RetryPending);
    assert!(plan_deferred.next_retry_at_utc.is_some());
    assert!(plan_deferred.pending_stop_replace_cid.is_none());
    assert!(plan_deferred.software_stop_triggered);

    // Wait past `next_retry_at_utc`, then Poll N+1 must re-arm exact remaining `qty == 1`.
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
    reconcile_exit_plans_for_plugin(&state1, &plugin1).await;
    let plan_rearmed = state1.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_rearmed.status, GatewayExitPlanStatus::Armed);
    let active_sl = broker1
        .exit_orders()
        .await
        .into_iter()
        .find(|o| !o.status.is_terminal())
        .expect("remaining 1 contract must be armed");
    assert!(active_sl.client_order_id.starts_with("exit_sl_"));
    assert_eq!(active_sl.qty, Some(FixedDecimal::from_i64(1).unwrap()));

    // Part (ii): Stale position (`live_qty == 2` on Poll N, then drops to `0` on Poll N+1) ->
    // Poll N defers without oversell; Poll N+1 hits Step 3 `Completed`.
    let dir2 = tempfile::Builder::new()
        .prefix("tg-sw-oco-fillrep-stale")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let broker2 = FaultInjectingBroker::new("alpaca", true, true);
    let (base2, state2) = start_gateway(dir2.path().to_path_buf(), broker2.clone()).await;
    let plugin2: Arc<dyn BrokerPlugin> = broker2.clone();

    let resp2 = http
        .post(format!("{base2}/v1/orders"))
        .json(&json!({
            "symbol": "NVDA261218C00150000",
            "asset_class": "us_option",
            "side": "buy",
            "order_type": "limit",
            "order_class": "simple",
            "time_in_force": "day",
            "qty": "2",
            "limit_price": "4.00",
            "position_intent": "buy_to_open",
            "take_profit": { "limit_price": "6.50" },
            "stop_loss": { "stop_price": "2.40" },
            "client_order_id": "sw-oco-fillrep-stale-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::CREATED);
    let entry_id2 = resp2.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    broker2
        .simulate_partial_or_full_fill(&entry_id2, 2, "4.00")
        .await;
    let _ = poll_plugin_once(&state2, &plugin2).await;
    broker2
        .set_live_position_price("NVDA261218C00150000", "2.20")
        .await;
    reconcile_exit_plans_for_plugin(&state2, &plugin2).await;

    {
        let mut store = state2.exit_plans.lock().await;
        let mut plan = store.list_all().into_iter().next().unwrap();
        plan.last_stop_reprice_at_utc =
            Some((Utc::now() - chrono::Duration::seconds(35)).to_rfc3339());
        store.upsert(plan).unwrap();
    }
    broker2
        .set_live_position_price("NVDA261218C00150000", "1.80")
        .await;
    broker2
        .set_fill_replacement_and_cancel_old_then_fail_count(1)
        .await;
    reconcile_exit_plans_for_plugin(&state2, &plugin2).await;

    // Simulate stale broker positions snapshot still showing `qty = 2` on Poll N.
    broker2
        .seed_position("NVDA261218C00150000", AssetClass::UsOption, 2, "1.80")
        .await;
    reconcile_exit_plans_for_plugin(&state2, &plugin2).await;
    let plan_stale_wait = state2.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_stale_wait.status, GatewayExitPlanStatus::RetryPending);
    let exit_count_before_settle = broker2.exit_orders().await.len();

    // Position settles to 0 and backoff elapses -> Step 3 marks `Completed` with zero oversell!
    broker2
        .set_live_position_qty("NVDA261218C00150000", 0)
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
    reconcile_exit_plans_for_plugin(&state2, &plugin2).await;
    let plan_settled = state2.exit_plans.lock().await.list_all().pop().unwrap();
    assert_eq!(plan_settled.status, GatewayExitPlanStatus::Completed);
    assert_eq!(broker2.exit_orders().await.len(), exit_count_before_settle);
}
