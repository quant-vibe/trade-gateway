//! Stateless, WASM-compatible Alpaca Trading API v2 wire builders, parsers, `BRK.B` normalization,
//! and broker-layer additive order validation backed by [`alpaca_markets`].
//!
//! Shared directly between the native [`crate::AlpacaPlugin`] and Cloudflare Workers (`wasm32`).

use crate::config::to_alpaca_env;
use alpaca_markets::AlpacaError;
use chrono::{DateTime, SecondsFormat, Utc};
use gateway_core::types::mask_account_label;
use gateway_core::{
    canonicalize_symbol, merge_broker_clock_with_schedule, Account, Asset, AssetClass,
    ExecutionEnvironment, Fill, FixedDecimal, GatewayError, MarketClock, Order, OrderClass,
    OrderRequest, OrderSide, OrderStatus, OrderType, Position, PositionIntent, ReplaceOrderRequest,
    ScheduleMode, TimeInForce,
};

/// Maximum Alpaca `client_order_id` length.
pub const ALPACA_MAX_CLIENT_ORDER_ID_LEN: usize = alpaca_markets::MAX_CLIENT_ORDER_ID_LEN;

pub type AlpacaAccountWire = alpaca_markets::Account;
pub type AlpacaPositionWire = alpaca_markets::Position;
pub type AlpacaAssetWire = alpaca_markets::Asset;
pub type AlpacaClockWire = alpaca_markets::Clock;
pub type AlpacaTakeProfitWire = alpaca_markets::TakeProfitSpec;
pub type AlpacaStopLossWire = alpaca_markets::StopLossSpec;
pub type AlpacaCreateOrderWire = alpaca_markets::CreateOrderRequest;
pub type AlpacaReplaceOrderWire = alpaca_markets::ReplaceOrderRequest;
pub type AlpacaOrderWire = alpaca_markets::Order;
pub type AlpacaFillActivityWire = alpaca_markets::FillActivity;

fn to_alpaca_asset_class(asset_class: &AssetClass) -> alpaca_markets::AssetClass {
    match asset_class {
        AssetClass::UsEquity => alpaca_markets::AssetClass::UsEquity,
        AssetClass::UsOption => alpaca_markets::AssetClass::UsOption,
        AssetClass::Crypto => alpaca_markets::AssetClass::Crypto,
        AssetClass::Other(raw) => alpaca_markets::AssetClass::from_raw(raw),
    }
}

fn to_alpaca_order_side(side: OrderSide) -> alpaca_markets::OrderSide {
    match side {
        OrderSide::Buy => alpaca_markets::OrderSide::Buy,
        OrderSide::Sell => alpaca_markets::OrderSide::Sell,
    }
}

fn to_alpaca_order_type(order_type: OrderType) -> alpaca_markets::OrderType {
    match order_type {
        OrderType::Market => alpaca_markets::OrderType::Market,
        OrderType::Limit => alpaca_markets::OrderType::Limit,
        OrderType::Stop => alpaca_markets::OrderType::Stop,
        OrderType::StopLimit => alpaca_markets::OrderType::StopLimit,
        OrderType::TrailingStop => alpaca_markets::OrderType::TrailingStop,
    }
}

fn to_alpaca_tif(tif: TimeInForce) -> alpaca_markets::TimeInForce {
    match tif {
        TimeInForce::Day => alpaca_markets::TimeInForce::Day,
        TimeInForce::Gtc => alpaca_markets::TimeInForce::Gtc,
        TimeInForce::Opg => alpaca_markets::TimeInForce::Opg,
        TimeInForce::Cls => alpaca_markets::TimeInForce::Cls,
        TimeInForce::Ioc => alpaca_markets::TimeInForce::Ioc,
        TimeInForce::Fok => alpaca_markets::TimeInForce::Fok,
    }
}

fn to_alpaca_order_class(order_class: OrderClass) -> alpaca_markets::OrderClass {
    match order_class {
        OrderClass::Simple => alpaca_markets::OrderClass::Simple,
        OrderClass::Bracket => alpaca_markets::OrderClass::Bracket,
        OrderClass::Oco => alpaca_markets::OrderClass::Oco,
        OrderClass::Oto => alpaca_markets::OrderClass::Oto,
    }
}

fn to_alpaca_position_intent(intent: PositionIntent) -> alpaca_markets::PositionIntent {
    match intent {
        PositionIntent::BuyToOpen => alpaca_markets::PositionIntent::BuyToOpen,
        PositionIntent::BuyToClose => alpaca_markets::PositionIntent::BuyToClose,
        PositionIntent::SellToOpen => alpaca_markets::PositionIntent::SellToOpen,
        PositionIntent::SellToClose => alpaca_markets::PositionIntent::SellToClose,
    }
}

fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// Normalize an equity/option symbol strictly for Alpaca's Trading API v2 wire format:
/// - US share-class equities (`BRK-B`, `BF-B`) -> dotted (`BRK.B`, `BF.B`).
/// - OCC options -> compact root uppercase (`BRK.B261218C00450000` -> `BRKB261218C00450000`).
pub fn to_alpaca_wire_symbol(symbol: &str, asset_class: Option<&AssetClass>) -> String {
    let mapped_class = asset_class.map(to_alpaca_asset_class);
    alpaca_markets::to_alpaca_wire_symbol(symbol, mapped_class.as_ref())
}

/// Additive Alpaca broker-layer validation running strictly AFTER common-layer policy enforcement.
///
/// Enforces Alpaca-specific broker constraints:
/// - `client_order_id` <= 128 chars
/// - Account not `trade_suspended_by_user` / blocked
/// - Extended-hours orders strictly `UsEquity` + `Limit` + `Day` + whole-share `qty`
/// - Options orders disallow notional and disallow extended-hours / GTC (Alpaca requires DAY for options)
pub fn validate_alpaca_broker_order(
    request: &OrderRequest,
    account: &Account,
    asset: Option<&Asset>,
) -> Result<OrderRequest, GatewayError> {
    if request.client_order_id.len() > ALPACA_MAX_CLIENT_ORDER_ID_LEN {
        return Err(GatewayError::Validation(format!(
            "Alpaca client_order_id exceeds {ALPACA_MAX_CLIENT_ORDER_ID_LEN} characters"
        )));
    }
    if account.trade_suspended_by_user || account.trading_blocked || account.account_blocked {
        return Err(GatewayError::Auth(
            "Alpaca account is suspended or blocked for order submission".to_string(),
        ));
    }

    let is_option = matches!(request.asset_class, Some(AssetClass::UsOption))
        || alpaca_markets::is_occ_option_symbol(&request.symbol)
        || asset.is_some_and(|a| a.asset_class == AssetClass::UsOption);

    if is_option {
        if request.time_in_force != TimeInForce::Day {
            return Err(GatewayError::Validation(
                "Alpaca options orders require time_in_force=day".to_string(),
            ));
        }
        if request.extended_hours {
            return Err(GatewayError::Validation(
                "Alpaca does not support extended_hours on options orders".to_string(),
            ));
        }
        if request.order_class != OrderClass::Simple {
            return Err(GatewayError::Validation(
                "Alpaca options orders require order_class=simple".to_string(),
            ));
        }
    }

    if request.order_class == OrderClass::Bracket {
        if request.extended_hours {
            return Err(GatewayError::Validation(
                "Alpaca bracket orders do not support extended_hours=true".to_string(),
            ));
        }
        if !matches!(request.time_in_force, TimeInForce::Day | TimeInForce::Gtc) {
            return Err(GatewayError::Validation(
                "Alpaca bracket orders require time_in_force=day or gtc".to_string(),
            ));
        }
        if !request
            .qty
            .is_some_and(|q| q.is_positive() && q.is_whole_integer())
            || request.notional.is_some()
        {
            return Err(GatewayError::Validation(
                "Alpaca bracket orders require whole-share integer qty >= 1 (no fractional or notional orders)"
                    .to_string(),
            ));
        }
        if request.take_profit.is_none() || request.stop_loss.is_none() {
            return Err(GatewayError::Validation(
                "Alpaca bracket orders require both take_profit and stop_loss legs".to_string(),
            ));
        }
    }

    if request.extended_hours {
        if request.order_class != OrderClass::Simple {
            return Err(GatewayError::Validation(format!(
                "Alpaca order_class={} does not support extended_hours=true",
                request.order_class.as_str()
            )));
        }
        if request.order_type != OrderType::Limit || request.time_in_force != TimeInForce::Day {
            return Err(GatewayError::Validation(
                "Alpaca extended_hours orders require order_type=limit and time_in_force=day"
                    .to_string(),
            ));
        }
        if !request
            .qty
            .is_some_and(|q| q.is_positive() && q.is_whole_integer())
        {
            return Err(GatewayError::Validation(
                "Alpaca extended_hours orders require whole-share integer qty".to_string(),
            ));
        }
    }

    if request.notional.is_some()
        && (!matches!(request.order_type, OrderType::Market)
            || request.time_in_force != TimeInForce::Day)
    {
        return Err(GatewayError::Validation(
            "Alpaca notional orders require order_type=market and time_in_force=day".to_string(),
        ));
    }

    Ok(request.clone())
}

fn parse_decimal(field: &str, raw: &str) -> Result<FixedDecimal, GatewayError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(FixedDecimal::ZERO);
    }
    FixedDecimal::from_str_rounded(trimmed).map_err(|e| {
        GatewayError::Parse(format!(
            "invalid Alpaca decimal for `{field}` ({trimmed:?}): {e}"
        ))
    })
}

fn parse_opt_decimal(field: &str, raw: Option<&str>) -> Result<Option<FixedDecimal>, GatewayError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) => Ok(Some(parse_decimal(field, v)?)),
    }
}

fn parse_side(field: &str, raw: &str) -> Result<OrderSide, GatewayError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "buy" => Ok(OrderSide::Buy),
        "sell" | "sell_short" | "sell_short_exempt" => Ok(OrderSide::Sell),
        other => Err(GatewayError::Parse(format!(
            "unknown Alpaca side for `{field}`: {other:?}"
        ))),
    }
}

fn parse_order_type(raw: &str) -> OrderType {
    match raw.trim().to_ascii_lowercase().as_str() {
        "market" => OrderType::Market,
        "limit" => OrderType::Limit,
        "stop" => OrderType::Stop,
        "stop_limit" => OrderType::StopLimit,
        "trailing_stop" => OrderType::TrailingStop,
        _ => OrderType::Limit,
    }
}

fn parse_order_class(raw: Option<&str>) -> OrderClass {
    match raw.unwrap_or("simple").trim().to_ascii_lowercase().as_str() {
        "bracket" => OrderClass::Bracket,
        "oco" => OrderClass::Oco,
        "oto" => OrderClass::Oto,
        _ => OrderClass::Simple,
    }
}

fn parse_tif(raw: Option<&str>) -> TimeInForce {
    match raw.unwrap_or("day").trim().to_ascii_lowercase().as_str() {
        "gtc" => TimeInForce::Gtc,
        "opg" => TimeInForce::Opg,
        "cls" => TimeInForce::Cls,
        "ioc" => TimeInForce::Ioc,
        "fok" => TimeInForce::Fok,
        _ => TimeInForce::Day,
    }
}

fn parse_position_intent(raw: Option<&str>) -> Option<PositionIntent> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "buy_to_open" => Some(PositionIntent::BuyToOpen),
        "buy_to_close" => Some(PositionIntent::BuyToClose),
        "sell_to_open" => Some(PositionIntent::SellToOpen),
        "sell_to_close" => Some(PositionIntent::SellToClose),
        _ => None,
    }
}

/// Build an Alpaca `/v2/orders` wire payload normalizing `BRK-B` -> `BRK.B` deterministically.
pub fn build_alpaca_create_order_wire(request: &OrderRequest) -> AlpacaCreateOrderWire {
    let wire_symbol = to_alpaca_wire_symbol(&request.symbol, request.asset_class.as_ref());
    let order_class_opt = if request.order_class == OrderClass::Simple {
        None
    } else {
        Some(to_alpaca_order_class(request.order_class))
    };
    let attach_legs = request.order_class != OrderClass::Simple;
    AlpacaCreateOrderWire {
        symbol: wire_symbol,
        side: to_alpaca_order_side(request.side),
        order_type: to_alpaca_order_type(request.order_type),
        time_in_force: to_alpaca_tif(request.time_in_force),
        order_class: order_class_opt,
        qty: request.qty.map(|v| v.to_string()),
        notional: request.notional.map(|v| v.to_string()),
        limit_price: request.limit_price.map(|v| v.to_string()),
        stop_price: request.stop_price.map(|v| v.to_string()),
        trail_percent: request.trail_percent.map(|v| v.to_string()),
        trail_price: request.trail_price.map(|v| v.to_string()),
        extended_hours: if request.extended_hours {
            Some(true)
        } else {
            None
        },
        client_order_id: Some(request.client_order_id.clone()),
        position_intent: request.position_intent.map(to_alpaca_position_intent),
        take_profit: if attach_legs {
            request.take_profit.as_ref().map(|tp| AlpacaTakeProfitWire {
                limit_price: tp.limit_price.to_string(),
            })
        } else {
            None
        },
        stop_loss: if attach_legs {
            request.stop_loss.as_ref().map(|sl| AlpacaStopLossWire {
                stop_price: sl.stop_price.to_string(),
                limit_price: sl.limit_price.map(|lp| lp.to_string()),
            })
        } else {
            None
        },
        prediction_market: false,
    }
}

/// Serialize an Alpaca `/v2/orders` JSON string (WASM-friendly for Cloudflare Workers).
pub fn build_alpaca_create_order_json(request: &OrderRequest) -> Result<String, GatewayError> {
    serde_json::to_string(&build_alpaca_create_order_wire(request))
        .map_err(|e| GatewayError::Parse(format!("failed serializing Alpaca order wire JSON: {e}")))
}

pub fn build_alpaca_replace_order_wire(request: &ReplaceOrderRequest) -> AlpacaReplaceOrderWire {
    AlpacaReplaceOrderWire {
        qty: request.qty.map(|v| v.to_string()),
        time_in_force: request.time_in_force.map(to_alpaca_tif),
        limit_price: request.effective_limit_price().map(|v| v.to_string()),
        stop_price: request.stop_price.map(|v| v.to_string()),
        trail: request.trail.map(|v| v.to_string()),
        client_order_id: request.client_order_id.clone(),
    }
}

/// Verify fail-closed Alpaca account health and `PA*` paper vs live partitioning.
pub fn verify_alpaca_account_health(
    acct: &AlpacaAccountWire,
    environment: ExecutionEnvironment,
    base_url: &str,
) -> Result<(), GatewayError> {
    acct.verify_health(to_alpaca_env(environment), base_url)
        .map_err(|err| match err {
            AlpacaError::LiveExecutionLocked(m) => GatewayError::LiveExecutionLocked(m),
            other => GatewayError::Auth(other.to_string()),
        })
}

pub fn map_alpaca_account(
    wire: AlpacaAccountWire,
    plugin_id: &str,
    environment: ExecutionEnvironment,
    base_url: &str,
) -> Result<Account, GatewayError> {
    verify_alpaca_account_health(&wire, environment, base_url)?;
    let acct_id = if !wire.account_number.trim().is_empty() {
        wire.account_number.trim().to_string()
    } else {
        wire.id.trim().to_string()
    };
    Ok(Account {
        plugin_id: plugin_id.to_string(),
        environment,
        account_label: mask_account_label(&acct_id),
        account_id: acct_id,
        status: wire.status,
        currency: if wire.currency.trim().is_empty() {
            "USD".to_string()
        } else {
            wire.currency
        },
        cash: parse_decimal("account.cash", &wire.cash)?,
        buying_power: parse_decimal("account.buying_power", &wire.buying_power)?,
        equity: parse_decimal("account.equity", &wire.equity)?,
        non_marginable_buying_power: parse_opt_decimal(
            "account.non_marginable_buying_power",
            wire.non_marginable_buying_power.as_deref(),
        )?,
        last_equity: parse_opt_decimal("account.last_equity", wire.last_equity.as_deref())?,
        options_trading_level: wire.options_trading_level.unwrap_or(0),
        shorting_enabled: wire.shorting_enabled,
        trading_blocked: wire.trading_blocked,
        account_blocked: wire.account_blocked,
        trade_suspended_by_user: wire.trade_suspended_by_user,
        pattern_day_trader: wire.pattern_day_trader,
        daytrade_count: u32::try_from(wire.daytrade_count.max(0)).unwrap_or(u32::MAX),
    })
}

pub fn parse_alpaca_account_json(
    raw_json: &str,
    plugin_id: &str,
    environment: ExecutionEnvironment,
    base_url: &str,
) -> Result<Account, GatewayError> {
    let wire: AlpacaAccountWire = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca account JSON: {e}")))?;
    map_alpaca_account(wire, plugin_id, environment, base_url)
}

pub fn map_alpaca_positions(raw: Vec<AlpacaPositionWire>) -> Result<Vec<Position>, GatewayError> {
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        let broker_symbol = p.symbol.trim().to_ascii_uppercase();
        out.push(Position {
            symbol: canonicalize_symbol(&broker_symbol),
            broker_symbol,
            asset_class: AssetClass::parse_str(p.asset_class.as_str()),
            qty: parse_decimal("position.qty", &p.qty)?,
            avg_entry_price: parse_decimal("position.avg_entry_price", &p.avg_entry_price)?,
            current_price: parse_decimal(
                "position.current_price",
                p.current_price.as_deref().unwrap_or(""),
            )?,
            market_value: parse_decimal(
                "position.market_value",
                p.market_value.as_deref().unwrap_or(""),
            )?,
            unrealized_pl: parse_decimal(
                "position.unrealized_pl",
                p.unrealized_pl.as_deref().unwrap_or(""),
            )?,
            cost_basis: parse_opt_decimal("position.cost_basis", p.cost_basis.as_deref())?,
        });
    }
    Ok(out)
}

pub fn parse_alpaca_positions_json(raw_json: &str) -> Result<Vec<Position>, GatewayError> {
    let raw: Vec<AlpacaPositionWire> = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca positions JSON: {e}")))?;
    map_alpaca_positions(raw)
}

pub fn map_alpaca_order(wire: AlpacaOrderWire, plugin_id: &str) -> Result<Order, GatewayError> {
    map_alpaca_order_with_parent(wire, plugin_id, None)
}

fn map_alpaca_order_with_parent(
    wire: AlpacaOrderWire,
    plugin_id: &str,
    inherited_parent_id: Option<&str>,
) -> Result<Order, GatewayError> {
    let broker_symbol = wire.symbol.trim().to_ascii_uppercase();
    let canonical = canonicalize_symbol(&broker_symbol);
    let raw_status = wire.status.clone();
    let status = OrderStatus::from_broker_str(&raw_status);
    let qty = parse_opt_decimal("order.qty", wire.qty.as_deref())?;
    let cumulative = parse_opt_decimal("order.filled_qty", wire.filled_qty.as_deref())?;
    let filled_avg_price =
        parse_opt_decimal("order.filled_avg_price", wire.filled_avg_price.as_deref())?;
    if matches!(
        status,
        OrderStatus::Canceled | OrderStatus::Expired | OrderStatus::Rejected
    ) {
        let quantity = FixedDecimal::from_str_exact(wire.filled_qty.as_deref().unwrap_or("").trim())
            .map_err(|_| GatewayError::Parse("terminal order requires exact cumulative fill quantity".into()))?;
        if quantity.is_negative()
            || qty.is_some_and(|total| quantity > total)
            || filled_avg_price.is_some_and(|px| px.is_negative())
            || (quantity.is_zero()
                && (wire.filled_at.is_some()
                    || filled_avg_price.is_some_and(|px| px.is_positive())))
        {
            return Err(GatewayError::Parse(
                "inconsistent terminal order fill".into(),
            ));
        }
    }
    let order_id = wire.id;
    let parent_order_id = wire
        .parent_order_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| inherited_parent_id.map(str::to_string));
    let mut legs = Vec::new();
    if let Some(raw_legs) = wire.legs {
        for leg in raw_legs {
            legs.push(map_alpaca_order_with_parent(
                leg,
                plugin_id,
                Some(&order_id),
            )?);
        }
    }
    let asset_class = wire
        .asset_class
        .as_ref()
        .map(|ac| AssetClass::parse_str(ac.as_str()))
        .unwrap_or(AssetClass::UsEquity);
    let tif_opt = (!wire.time_in_force.trim().is_empty()).then_some(wire.time_in_force.as_str());
    Ok(Order {
        id: order_id,
        client_order_id: wire.client_order_id,
        plugin_id: plugin_id.to_string(),
        symbol: canonical,
        broker_symbol,
        asset_class,
        side: parse_side("order.side", &wire.side)?,
        order_type: parse_order_type(&wire.order_type),
        order_class: parse_order_class(wire.order_class.as_deref()),
        time_in_force: parse_tif(tif_opt),
        qty,
        notional: parse_opt_decimal("order.notional", wire.notional.as_deref())?,
        filled_qty: cumulative.unwrap_or(FixedDecimal::ZERO),
        filled_avg_price,
        limit_price: parse_opt_decimal("order.limit_price", wire.limit_price.as_deref())?,
        stop_price: parse_opt_decimal("order.stop_price", wire.stop_price.as_deref())?,
        extended_hours: wire.extended_hours,
        status,
        raw_status,
        position_intent: parse_position_intent(wire.position_intent.as_deref()),
        submitted_at_utc: wire.submitted_at.map(format_utc_rfc3339),
        filled_at_utc: wire.filled_at.map(format_utc_rfc3339),
        parent_order_id,
        legs,
    })
}

pub fn parse_alpaca_order_json(raw_json: &str, plugin_id: &str) -> Result<Order, GatewayError> {
    let wire: AlpacaOrderWire = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca order JSON: {e}")))?;
    map_alpaca_order(wire, plugin_id)
}

pub fn parse_alpaca_orders_json(
    raw_json: &str,
    plugin_id: &str,
) -> Result<Vec<Order>, GatewayError> {
    let raw: Vec<AlpacaOrderWire> = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca orders JSON: {e}")))?;
    raw.into_iter()
        .map(|w| map_alpaca_order(w, plugin_id))
        .collect()
}

pub fn map_alpaca_asset(wire: AlpacaAssetWire) -> Asset {
    let overnight_tradable = wire.is_overnight_tradable();
    let broker_symbol = wire.symbol.trim().to_ascii_uppercase();
    let asset_class = AssetClass::parse_str(wire.asset_class.as_str());
    Asset {
        symbol: canonicalize_symbol(&broker_symbol),
        broker_symbol,
        asset_class,
        name: wire.name,
        exchange: wire.exchange,
        status: wire.status,
        tradable: wire.tradable,
        marginable: wire.marginable,
        shortable: wire.shortable,
        easy_to_borrow: wire.easy_to_borrow,
        fractionable: wire.fractionable,
        overnight_tradable,
    }
}

pub fn parse_alpaca_asset_json(raw_json: &str) -> Result<Asset, GatewayError> {
    let wire: AlpacaAssetWire = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca asset JSON: {e}")))?;
    Ok(map_alpaca_asset(wire))
}

/// Merge Alpaca `GET /v2/clock` with deterministic 23/5 extended/overnight schedule.
pub fn map_alpaca_clock(wire: AlpacaClockWire) -> Result<MarketClock, GatewayError> {
    merge_broker_clock_with_schedule(
        &wire.timestamp,
        wire.is_open,
        wire.next_open.as_deref(),
        wire.next_close.as_deref(),
        ScheduleMode::Mode23_5,
    )
}

pub fn parse_alpaca_clock_json(raw_json: &str) -> Result<MarketClock, GatewayError> {
    let wire: AlpacaClockWire = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca clock JSON: {e}")))?;
    map_alpaca_clock(wire)
}

pub fn map_alpaca_fills(
    raw: Vec<AlpacaFillActivityWire>,
    plugin_id: &str,
    symbol_filter: Option<&str>,
) -> Result<Vec<Fill>, GatewayError> {
    let target = symbol_filter.map(canonicalize_symbol);
    let mut out = Vec::with_capacity(raw.len());
    for a in raw {
        let broker_symbol = a.symbol.trim().to_ascii_uppercase();
        let canonical = canonicalize_symbol(&broker_symbol);
        if target.as_ref().is_some_and(|t| t != &canonical) {
            continue;
        }
        out.push(Fill {
            id: a.id,
            order_id: a.order_id,
            client_order_id: None,
            plugin_id: plugin_id.to_string(),
            symbol: canonical,
            broker_symbol,
            side: parse_side("fill.side", &a.side)?,
            qty: parse_decimal("fill.qty", &a.qty)?,
            price: parse_decimal("fill.price", &a.price)?,
            executed_at_utc: a.transaction_time,
        });
    }
    Ok(out)
}

pub fn parse_alpaca_fills_json(
    raw_json: &str,
    plugin_id: &str,
    symbol_filter: Option<&str>,
) -> Result<Vec<Fill>, GatewayError> {
    let raw: Vec<AlpacaFillActivityWire> = serde_json::from_str(raw_json)
        .map_err(|e| GatewayError::Parse(format!("invalid Alpaca fills JSON: {e}")))?;
    map_alpaca_fills(raw, plugin_id, symbol_filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpaca_wire_handles_short_fills_null_fields_transfers_blocked_and_dotted_occ() {
        // 1. Short-sale fill sides (`sell_short`, `sell_short_exempt`) MUST map to OrderSide::Sell!
        let fills_json = r#"[
            {"id":"f1","order_id":"o1","symbol":"BRK.B","side":"sell_short","qty":"5","price":"450.25","transaction_time":"2026-12-06T16:00:00Z"},
            {"id":"f2","order_id":"o2","symbol":"BRK.B","side":"sell_short_exempt","qty":"2","price":"451.00","transaction_time":"2026-12-06T16:01:00Z"},
            {"id":"f3","order_id":"o3","symbol":"BRK.B","side":"buy","qty":"3","price":"449.00","transaction_time":"2026-12-06T16:02:00Z"}
        ]"#;
        let fills = parse_alpaca_fills_json(fills_json, "alpaca", Some("BRK-B")).unwrap();
        assert_eq!(fills.len(), 3);
        assert_eq!(fills[0].side, OrderSide::Sell);
        assert_eq!(fills[1].side, OrderSide::Sell);
        assert_eq!(fills[2].side, OrderSide::Buy);

        // 2. Explicit JSON `null` values on positions must NOT crash deserialization.
        let pos_json = r#"[{
            "symbol":"BRK.B","asset_class":"us_equity","qty":"10",
            "avg_entry_price":"440.00","current_price":null,
            "market_value":null,"unrealized_pl":null,"cost_basis":null
        }]"#;
        let positions = parse_alpaca_positions_json(pos_json).unwrap();
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0].symbol, "BRK-B");
        assert_eq!(positions[0].current_price, FixedDecimal::ZERO);

        // 3. `transfers_blocked: true` on an ACTIVE, non-suspended Alpaca account remains tradable.
        let acct_json = r#"{
            "id":"acct-1","account_number":"LV123456","status":"ACTIVE","currency":null,
            "cash":"50000","buying_power":"100000","equity":"100000","last_equity":"100000",
            "shorting_enabled":true,"trading_blocked":false,"account_blocked":false,
            "transfers_blocked":true,"trade_suspended_by_user":false,"daytrade_count":null
        }"#;
        let acct = parse_alpaca_account_json(
            acct_json,
            "alpaca",
            ExecutionEnvironment::Live,
            "https://api.alpaca.markets",
        )
        .unwrap();
        assert_eq!(acct.currency, "USD");
        assert_eq!(acct.daytrade_count, 0);

        // 4. Dotted OCC option root compacts to Alpaca OCC wire format (`BRKB261218C00450000`).
        assert_eq!(
            to_alpaca_wire_symbol("BRK.B261218C00450000", Some(&AssetClass::UsOption)),
            "BRKB261218C00450000"
        );
        assert_eq!(
            to_alpaca_wire_symbol("BRK-B", Some(&AssetClass::UsEquity)),
            "BRK.B"
        );
    }

    #[test]
    fn alpaca_asset_overnight_tradable_and_clock_merge() {
        // Explicit boolean overnight_tradable=true
        let a1 = parse_alpaca_asset_json(
            r#"{"symbol":"BRK.B","class":"us_equity","name":"Berkshire","exchange":"NYSE","status":"active","tradable":true,"marginable":true,"shortable":true,"easy_to_borrow":true,"fractionable":true,"overnight_tradable":true}"#,
        )
        .unwrap();
        assert_eq!(a1.symbol, "BRK-B");
        assert!(a1.overnight_tradable);

        // Fallback to attributes containing "overnight_tradable"
        let a2 = parse_alpaca_asset_json(
            r#"{"symbol":"SPY","class":"us_equity","name":"SPDR","exchange":"ARCA","status":"active","tradable":true,"attributes":["fractional_eh_enabled","overnight_tradable"]}"#,
        )
        .unwrap();
        assert!(a2.overnight_tradable);

        // Explicit overnight_tradable=false takes precedence
        let a3 = parse_alpaca_asset_json(
            r#"{"symbol":"TINY","class":"us_equity","name":"Tiny Corp","exchange":"NASDAQ","status":"active","tradable":true,"overnight_tradable":false}"#,
        )
        .unwrap();
        assert!(!a3.overnight_tradable);

        // Alpaca "overnight_halted" attribute MUST force overnight_tradable=false fail-closed!
        let a4 = parse_alpaca_asset_json(
            r#"{"symbol":"NVDA","class":"us_equity","name":"NVIDIA","exchange":"NASDAQ","status":"active","tradable":true,"overnight_tradable":true,"attributes":["overnight_tradable","overnight_halted"]}"#,
        )
        .unwrap();
        assert!(!a4.overnight_tradable);

        // Options and non-tradable assets MUST NEVER be overnight_tradable!
        let a5 = parse_alpaca_asset_json(
            r#"{"symbol":"NVDA261218C00140000","class":"us_option","name":"NVDA Call","exchange":"OPRA","status":"active","tradable":true,"overnight_tradable":true}"#,
        )
        .unwrap();
        assert!(!a5.overnight_tradable);

        // Sunday 21:41 ET Alpaca /v2/clock merges with deterministic 23/5 -> overnight equities tradable!
        let clock = parse_alpaca_clock_json(
            r#"{"timestamp":"2026-12-06T21:41:50-05:00","is_open":false,"next_open":"2026-12-07T09:30:00-05:00","next_close":"2026-12-07T16:00:00-05:00"}"#,
        )
        .unwrap();
        assert_eq!(clock.timestamp_utc, "2026-12-07T02:41:50Z");
        assert!(!clock.is_open);
        assert_eq!(clock.session_phase, "overnight");
        assert!(clock.can_trade_equities);
        assert!(!clock.can_trade_options);
        assert!(clock.is_extended_hours);
        assert_eq!(clock.schedule_mode, "23_5");
        assert_eq!(clock.next_open_utc, "2026-12-07T14:30:00Z");
        assert_eq!(clock.next_close_utc, "2026-12-07T21:00:00Z");
    }

    #[test]
    fn terminal_cancellations_preserve_explicit_partial_fills_and_reject_ambiguous_legs() {
        for status in ["canceled", "expired", "rejected"] {
            let mut order = serde_json::json!({
                "id":"child", "symbol":"SPY", "side":"sell", "qty":"3", "status":status
            });
            for invalid in [serde_json::Value::Null, " ".into(), "-1".into(), "4".into(), "0.0000000001".into()] {
                order["filled_qty"] = invalid;
                assert!(parse_alpaca_order_json(&order.to_string(), "alpaca").is_err());
            }
            order["filled_qty"] = "0".into();
            let zero = parse_alpaca_order_json(&order.to_string(), "alpaca").unwrap();
            assert_eq!(zero.filled_qty, FixedDecimal::ZERO);
            order["filled_avg_price"] = "-1".into();
            assert!(parse_alpaca_order_json(&order.to_string(), "alpaca").is_err());
            order["filled_avg_price"] = "100".into();
            let parent = serde_json::json!({
                "id":"parent","symbol":"SPY","side":"buy","status":"new","legs":[order]
            });
            assert!(
                parse_alpaca_orders_json(&serde_json::json!([parent]).to_string(), "alpaca")
                    .is_err()
            );
            order["filled_qty"] = "1".into();
            let partial = parse_alpaca_order_json(&order.to_string(), "alpaca").unwrap();
            let proto = gateway_core::proto::ProtoOrder::from(partial);
            assert_eq!(proto.filled_qty.unwrap().units, 1);
        }
    }

    #[test]
    fn alpaca_validate_order_rejects_oto_and_oco_with_extended_hours() {
        let acct = Account {
            plugin_id: "alpaca".to_string(),
            account_id: "PA1".to_string(),
            account_label: "***PA1".to_string(),
            environment: gateway_core::ExecutionEnvironment::Paper,
            currency: "USD".to_string(),
            cash: FixedDecimal::from_i64(10_000).unwrap(),
            buying_power: FixedDecimal::from_i64(10_000).unwrap(),
            equity: FixedDecimal::from_i64(10_000).unwrap(),
            non_marginable_buying_power: Some(FixedDecimal::from_i64(10_000).unwrap()),
            last_equity: Some(FixedDecimal::from_i64(10_000).unwrap()),
            options_trading_level: 2,
            shorting_enabled: true,
            status: "ACTIVE".to_string(),
            pattern_day_trader: false,
            daytrade_count: 0,
            trading_blocked: false,
            account_blocked: false,
            trade_suspended_by_user: false,
        };
        for cls in [OrderClass::Oto, OrderClass::Oco] {
            let req = OrderRequest {
                plugin_id: None,
                symbol: "AAPL".to_string(),
                asset_class: Some(AssetClass::UsEquity),
                side: OrderSide::Sell,
                order_type: OrderType::Limit,
                order_class: cls,
                time_in_force: TimeInForce::Day,
                qty: Some(FixedDecimal::from_i64(5).unwrap()),
                notional: None,
                limit_price: Some(FixedDecimal::from_i64(210).unwrap()),
                stop_price: None,
                trail_percent: None,
                trail_price: None,
                extended_hours: true,
                client_order_id: format!("ext-{}-1", cls.as_str()),
                position_intent: Some(PositionIntent::SellToClose),
                take_profit: None,
                stop_loss: None,
                reference_price: Some(FixedDecimal::from_i64(200).unwrap()),
                extra: std::collections::BTreeMap::new(),
            };
            let err = validate_alpaca_broker_order(&req, &acct, None).unwrap_err();
            assert!(
                err.to_string().contains("extended_hours=true"),
                "expected extended_hours rejection for {cls:?}, got {err}"
            );
        }
    }
}
